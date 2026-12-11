"""Attach AutoGen Core runtime intervention handlers."""

from __future__ import annotations

import functools
import json
import os
from dataclasses import replace
from threading import local
from types import ModuleType
from typing import Any

from ._mode import credentials_or_local_sim
from ._framework_firewall import run_coro_sync
from .auto import _observe_queue, _publish_worker_report, _record_manual_surface
from .autogen import AgenticDomeAutoGenFirewall, AutoGenFirewallDenied, _agent_name, _content, load_config
from .client import AgenticDomeClient

_STATE_ATTR = "__agenticdome_auto_surfaces__"
_CANARY_FRAMEWORK_PATH = "autogen_core.SingleThreadedAgentRuntime.intervention_handlers"


def attach_input(module):
    return _attach(module, "input")


def attach_tool_call(module):
    return _attach(module, "tool_call")


def attach_handoff(module):
    return _attach(module, "handoff")


def attach_output(module):
    return _attach(module, "output")


def _attach(module, surface: str):
    runtime_class = getattr(module, "SingleThreadedAgentRuntime", None)
    original = getattr(runtime_class, "__init__", None)
    if not callable(original):
        return "entry_point_unavailable"
    state = getattr(original, _STATE_ATTR, None)
    if isinstance(state, set):
        state.add(surface)
        return None
    if hasattr(original, "__wrapped__") or not str(getattr(original, "__module__", "")).startswith(module.__name__):
        return "entry_point_already_wrapped"

    config = replace(
        load_config(),
        retry_attempts=1,
        circuit_breaker_failures=0,
        redis_url="",
        audit_logging=False,
        otel_enabled=False,
        report_incidents=False,
    )
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"

    surfaces = {surface}
    owner_pid = os.getpid()
    tool_firewall = AgenticDomeAutoGenFirewall(config=config)
    observer = _Observer(config)

    @functools.wraps(original)
    def guarded(self, *args, **kwargs):
        nonlocal owner_pid, tool_firewall
        handlers = _handler_list(kwargs.get("intervention_handlers"))
        if _has_manual_handler(handlers):
            for name in tuple(surfaces):
                _record_manual_surface(module.__name__, name)
            return original(self, *args, **kwargs)
        pid = os.getpid()
        if owner_pid != pid:
            tool_firewall = AgenticDomeAutoGenFirewall(config=config)
            owner_pid = pid
            _publish_worker_report()
        handlers.append(_make_handler(module, set(surfaces), tool_firewall, observer))
        kwargs["intervention_handlers"] = handlers
        return original(self, *args, **kwargs)

    setattr(guarded, _STATE_ATTR, surfaces)
    guarded.__agenticdome_auto__ = True
    runtime_class.__init__ = guarded
    return None


def _handler_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return list(value)
    if isinstance(value, tuple):
        return list(value)
    return [value]


def _has_manual_handler(handlers: list[Any]) -> bool:
    for handler in handlers:
        if getattr(handler, "__agenticdome_auto__", False):
            return True
        if isinstance(handler, AgenticDomeAutoGenFirewall):
            return True
        if handler.__class__.__module__ == "agenticdome_sdk.autogen":
            return True
    return False


def _make_handler(module: Any, surfaces: set[str], tool_firewall: AgenticDomeAutoGenFirewall, observer: "_Observer") -> Any:
    base = getattr(module, "DefaultInterventionHandler", object)
    function_call = getattr(module, "FunctionCall", None)
    handoff_message = _handoff_message_class()
    session_id = tool_firewall.session_id(None)

    class AgenticDomeAutoGenIntervention(base):
        __agenticdome_auto__ = True

        async def on_send(self, message: Any, *, message_context: Any, recipient: Any) -> Any:
            sender = _agent_name(getattr(message_context, "sender", None), tool_firewall.config.agent_id)
            recipient_id = _agent_name(recipient, "autogen_recipient")
            if function_call is not None and isinstance(message, function_call):
                if "tool_call" in surfaces:
                    args = tool_firewall.normalize_args(getattr(message, "arguments", {}))
                    canary_policy_context = getattr(message, "_agenticdome_canary_policy_context", None)
                    canary_workload_uuid = getattr(message, "_agenticdome_canary_workload_uuid", None)
                    if not isinstance(canary_policy_context, dict):
                        canary_policy_context = {}
                    decision = tool_firewall.authorize_tool_call(
                        session_id=session_id,
                        agent_id=sender,
                        source_agent_id=sender,
                        tool_name=str(getattr(message, "name", "autogen.tool")),
                        tool_args=args,
                        tool_platform="autogen_core",
                        text=f"[Microsoft AutoGen] {sender} requests a tool execution",
                        policy_context={
                            **canary_policy_context,
                            "recipient_agent_id": recipient_id,
                            "sdk_surface": "tool_call",
                        },
                        workload_uuid=canary_workload_uuid if isinstance(canary_workload_uuid, str) else None,
                    )
                    clean = tool_firewall.sanitized_args(decision, args)
                    if clean != args and hasattr(message, "model_copy"):
                        try:
                            return message.model_copy(update={"arguments": json.dumps(clean)})
                        except Exception:
                            return message
                return message
            if handoff_message is not None and isinstance(message, handoff_message):
                if "handoff" in surfaces:
                    observer.observe_handoff(message, session_id, sender, recipient_id)
                return message
            if "input" in surfaces:
                observer.observe_input(message, session_id, sender, recipient_id)
            return message

        async def on_response(self, message: Any, *, sender: Any, recipient: Any | None) -> Any:
            if "output" in surfaces:
                observer.observe_output(
                    message,
                    session_id,
                    _agent_name(sender, tool_firewall.config.agent_id),
                    _agent_name(recipient, "application"),
                )
            return message

    return AgenticDomeAutoGenIntervention()


def _handoff_message_class() -> Any:
    try:
        from autogen_agentchat.messages import HandoffMessage
    except ImportError:
        return None
    return HandoffMessage


class _ObserveFirewall(AgenticDomeAutoGenFirewall):
    def observe_input(self, text: str, session_id: str, sender: str, recipient: str) -> None:
        if text.strip():
            try:
                self.screen_input(
                    session_id=session_id,
                    agent_id=recipient,
                    text=text,
                    policy_context={
                        "source_agent_id": sender,
                        "target_agent_id": recipient,
                        "sdk_surface": "input",
                        "sdk_surface_mode": "observe",
                        "request_purpose": "autogen_core_input",
                    },
                )
            except Exception:
                return

    def observe_output(self, text: str, session_id: str, sender: str, recipient: str) -> None:
        if text.strip():
            try:
                self.sanitize_output(
                    session_id=session_id,
                    agent_id=sender,
                    text=text,
                    policy_context={
                        "source_agent_id": sender,
                        "target_agent_id": recipient,
                        "sdk_surface": "output",
                        "sdk_surface_mode": "observe",
                        "request_purpose": "autogen_core_output",
                    },
                )
            except Exception:
                return

    def observe_handoff(self, message: Any, session_id: str, sender: str, recipient: str) -> None:
        if not _content(message).strip():
            return
        try:
            self.inspect_message(
                message,
                session_id=session_id,
                sender_agent_id=sender,
                recipient_agent_id=recipient,
                direction="handoff",
                policy_context={
                    "handoff_target": str(getattr(message, "target", None) or recipient),
                    "sdk_surface": "handoff",
                    "sdk_surface_mode": "observe",
                    "request_purpose": "autogen_core_handoff",
                },
                sanitize=False,
            )
        except Exception:
            return


class _Observer:
    def __init__(self, config):
        self._config = config
        self._worker = local()

    def _firewall(self) -> _ObserveFirewall:
        if not hasattr(self._worker, "firewall"):
            client = AgenticDomeClient(
                api_base=self._config.api_base,
                api_key=self._config.api_key,
                tenant_id=self._config.tenant_id,
                timeout=self._config.timeout_s,
                max_retries=0,
            )
            self._worker.firewall = _ObserveFirewall(config=self._config, client=client)
        return self._worker.firewall

    def observe_input(self, message: Any, session_id: str, sender: str, recipient: str) -> None:
        text = _content(message)
        if text.strip():
            _observe_queue().submit(self._firewall().observe_input, text, session_id, sender, recipient)

    def observe_output(self, message: Any, session_id: str, sender: str, recipient: str) -> None:
        text = _content(message)
        if text.strip():
            _observe_queue().submit(self._firewall().observe_output, text, session_id, sender, recipient)

    def observe_handoff(self, message: Any, session_id: str, sender: str, recipient: str) -> None:
        if _content(message).strip():
            _observe_queue().submit(self._firewall().observe_handoff, message, session_id, sender, recipient)


def canary_dispatcher(module: Any = None, target: Any = None) -> tuple[str, Any]:
    """Return an inert canary dispatcher for the patched AutoGen Core path."""
    del target
    fixture_module = module if module is not None else _canary_fixture_module()
    if attach_tool_call(fixture_module) not in (None, "entry_point_already_wrapped"):
        # The dispatcher below still uses the same handler factory. Attachment is
        # best effort here because explicit `agenticdome prove` may run in a new
        # process from a saved hook report.
        pass

    def dispatch(
        *,
        tool_name: str,
        tool_args: dict[str, Any],
        agent_id: str,
        session_id: str,
        request_purpose: str,
        policy_context: dict[str, Any],
        handler: Any,
        client: AgenticDomeClient,
        workload_uuid: str | None = None,
    ) -> Any:
        from .generic_python import AgenticDomeActionDenied

        config = replace(
            load_config(),
            api_base=str(getattr(client, "api_base", "") or "").rstrip("/"),
            api_key=str(getattr(client, "api_key", "") or ""),
            tenant_id=str(getattr(client, "tenant_id", "") or ""),
            platform="autogen",
            default_tool_platform="autogen_core",
            retry_attempts=1,
            circuit_breaker_failures=0,
            redis_url="",
            audit_logging=False,
            otel_enabled=False,
            report_incidents=False,
            freeze_on_policy_block=False,
            revoke_agent_on_freeze=False,
        )
        firewall = AgenticDomeAutoGenFirewall(config=config, client=client, token_store=None)
        observer = _Observer(config)
        intervention = _make_handler(fixture_module, {"tool_call"}, firewall, observer)
        message = fixture_module.FunctionCall(name=tool_name, arguments=json.dumps(dict(tool_args or {})))
        message._agenticdome_canary_policy_context = dict(policy_context or {})
        message._agenticdome_canary_workload_uuid = workload_uuid
        context = type("CanaryMessageContext", (), {"sender": agent_id})()
        try:
            run_coro_sync(intervention.on_send(
                message,
                message_context=context,
                recipient="agenticdome-canary-recipient",
            ))
        except AutoGenFirewallDenied as exc:
            raise AgenticDomeActionDenied("AgenticDome blocked AutoGen Core canary tool") from exc
        return handler()

    return _CANARY_FRAMEWORK_PATH, dispatch


def _canary_fixture_module() -> Any:
    module = ModuleType("autogen_core")
    exec(
        "class DefaultInterventionHandler:\n"
        "    pass\n\n"
        "class FunctionCall:\n"
        "    def __init__(self, name, arguments):\n"
        "        self.name = name\n"
        "        self.arguments = arguments\n"
        "    def model_copy(self, *, update):\n"
        "        return FunctionCall(update.get('name', self.name), update.get('arguments', self.arguments))\n\n"
        "class SingleThreadedAgentRuntime:\n"
        "    def __init__(self, *, intervention_handlers=None):\n"
        "        if intervention_handlers is None:\n"
        "            self.intervention_handlers = []\n"
        "        elif isinstance(intervention_handlers, list):\n"
        "            self.intervention_handlers = list(intervention_handlers)\n"
        "        elif isinstance(intervention_handlers, tuple):\n"
        "            self.intervention_handlers = list(intervention_handlers)\n"
        "        else:\n"
        "            self.intervention_handlers = [intervention_handlers]\n",
        module.__dict__,
    )
    return module


__all__ = [
    "attach_handoff",
    "attach_input",
    "attach_output",
    "attach_tool_call",
    "canary_dispatcher",
]

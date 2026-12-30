"""Review CrewAI tool calls after the framework's registered before-tool hooks."""

import functools
import inspect
import json
import logging
import os
import threading
from dataclasses import replace
from types import SimpleNamespace

import requests

from ._framework_firewall import FrameworkFirewallBase, FrameworkFirewallConfig
from ._mode import credentials_or_local_sim
from ._observe_surfaces import bounded_snapshot
from .auto import _observe_queue, _publish_worker_report, _surface_mode
from .client import AgenticDomeClient, AgenticDomeHTTPError


class _Denied(PermissionError):
    pass


class _InputBlocked(_Denied):
    pass


class _ToolFirewall(FrameworkFirewallBase):
    def _failure(self, context, exc, fallback):
        unreachable = isinstance(exc, (requests.ConnectionError, requests.Timeout)) or (
            isinstance(exc, AgenticDomeHTTPError) and exc.status_code in {502, 503, 504}
        )
        if unreachable and not self.config.fail_closed:
            return fallback
        raise _Denied from None


class _InputFirewall(_ToolFirewall):
    def _failure(self, context, exc, fallback):
        if isinstance(exc, _InputBlocked):
            # The runtime returned a decision. Observe mode leaves the input unchanged.
            return {"verdict": "BLOCKED"}
        return super()._failure(context, exc, fallback)


def _config():
    return FrameworkFirewallConfig(
        api_base=os.getenv("AGENTICDOME_API_BASE", ""),
        api_key=os.getenv("AGENTICDOME_API_KEY", ""),
        tenant_id=os.getenv("AGENTICDOME_TENANT_ID", ""),
        platform="crewai",
        agent_id=os.getenv("AGENTICDOME_AGENT_ID", ""),
        fail_closed=os.getenv("AGENTICDOME_FAIL_CLOSED", "").strip().lower() in {"1", "true", "yes", "on"},
        require_explicit_session_id=os.getenv("AGENTICDOME_REQUIRE_SESSION_ID", "").strip().lower() in {"1", "true", "yes", "on"},
        retry_attempts=1,
        circuit_breaker_failures=0,
        audit_logging=False,
        otel_enabled=False,
        report_incidents=False,
    )


def attach(module):
    original = getattr(module, "run_before_tool_call_hooks", None)
    registered_hooks = getattr(module, "get_before_tool_call_hooks", None)
    if not callable(original) or not callable(registered_hooks):
        return "entry_point_unavailable"
    if getattr(original, "__agenticdome_auto__", False):
        return None
    if hasattr(original, "__wrapped__") or original.__module__ != module.__name__:
        return "entry_point_already_wrapped"
    if tuple(inspect.signature(original).parameters) != ("context",):
        return "unsupported_entry_point_signature"

    config = _config()
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"
    worker = threading.local()

    @functools.wraps(original)
    def guarded(context):
        if original(context):
            return True
        if any(
            getattr(hook, "__module__", None) == "agenticdome_sdk.crewai"
            and getattr(hook, "__name__", None) == "agenticdome_before_tool_call"
            for hook in registered_hooks()
        ):
            return False

        try:
            pid = os.getpid()
            canary_client = getattr(context, "agenticdome_canary_client", None)
            if canary_client is not None:
                firewall = _ToolFirewall(
                    config, client=canary_client, token_store=None, denied_error=_Denied, configuration_error=_Denied,
                    label="CrewAI", logger=logging.getLogger(__name__),
                )
            elif getattr(worker, "pid", None) != pid:
                worker.firewall = _ToolFirewall(
                    config, client=None, token_store=None, denied_error=_Denied, configuration_error=_Denied,
                    label="CrewAI", logger=logging.getLogger(__name__),
                )
                worker.pid = pid
                _publish_worker_report()
                firewall = worker.firewall
            else:
                firewall = worker.firewall
            agent_id = config.agent_id or str(getattr(context.agent, "id", None) or "crewai-agent")
            from .specialists import observe as inventory
            inventory("framework", agent_id, "crewai", tool=getattr(context, "tool_name", None))
            session_id = firewall.session_id(
                getattr(context, "session_id", None) or getattr(context.task, "id", None), context
            )
            raw = context.tool_input
            if not isinstance(raw, dict):
                return True
            arguments = json.loads(json.dumps(raw, allow_nan=False))
            policy_context = {"source_agent_id": agent_id}
            extra_policy = getattr(context, "agenticdome_policy_context", None)
            if isinstance(extra_policy, dict):
                policy_context.update(extra_policy)
            decision = firewall.authorize_tool_call(
                session_id=session_id, agent_id=agent_id, tool_name=context.tool_name, tool_args=arguments,
                text=f"CrewAI tool execution: {context.tool_name}",
                policy_context=policy_context,
                workload_uuid=getattr(context, "workload_uuid", None) or os.getenv("AGENTICDOME_WORKLOAD_UUID") or None,
            )
            verdict = firewall.verdict(decision)
            envelope = firewall.envelope(decision)
            replacement = next(
                (envelope[key] for key in ("sanitized_tool_args", "sanitized_args") if isinstance(envelope.get(key), dict)),
                None,
            )
            if verdict != "ALLOWED" and not (verdict == "REDACTED" and replacement is not None):
                return True
            admitted = firewall.strip_private_args(arguments if replacement is None else replacement)
            if admitted != raw:
                # Some native executors use a separate empty dict for the hook.
                if not raw:
                    return True
                raw.clear()
                raw.update(admitted)
        except Exception:
            return True

        return False

    guarded.__agenticdome_auto__ = True
    module.run_before_tool_call_hooks = guarded
    return None


def canary_dispatcher(module, target=None):
    guarded = getattr(module, "run_before_tool_call_hooks", None)
    if not callable(guarded) or not getattr(guarded, "__agenticdome_auto__", False):
        return None

    framework_path = f"{module.__name__}.run_before_tool_call_hooks"

    def dispatch(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
        del request_purpose
        context = SimpleNamespace(
            agent=SimpleNamespace(id=agent_id),
            task=SimpleNamespace(id=session_id),
            session_id=session_id,
            tool_name=tool_name,
            tool_input=dict(tool_args),
            agenticdome_policy_context=dict(policy_context or {}),
            agenticdome_canary_client=client,
            workload_uuid=workload_uuid,
        )
        if guarded(context):
            from .generic_python import AgenticDomeActionDenied

            raise AgenticDomeActionDenied("AgenticDome blocked CrewAI canary tool")
        return handler()

    return framework_path, dispatch


def _manual_result(hooks):
    return any(getattr(hook, "__module__", None) == "agenticdome_sdk.crewai"
               and getattr(hook, "__name__", None) in {"agenticdome_after_tool_call", "after_tool_call"}
               for hook in hooks)


def _observer_firewall(config, firewall_type=_ToolFirewall, denied_error=_Denied):
    client = AgenticDomeClient(api_base=config.api_base, api_key=config.api_key, tenant_id=config.tenant_id,
                                timeout=config.timeout_s, max_retries=0)
    return firewall_type(config, client=client, token_store=None, denied_error=denied_error,
                         configuration_error=_Denied, label="CrewAI", logger=logging.getLogger(__name__))


def _mode_firewall(worker, config, mode, observe_type, observe_denied):
    if not hasattr(worker, "firewalls"):
        worker.firewalls = {}
    if mode not in worker.firewalls:
        firewall_type, denied = (observe_type, observe_denied) if mode == "observe" else (_ToolFirewall, _Denied)
        worker.firewalls[mode] = _observer_firewall(config, firewall_type, denied)
    return worker.firewalls[mode]


def _dispatch_owner(context):
    return getattr(context, "crew", None) or getattr(context, "flow", None) or getattr(context, "executor", None)


def _dispatch_agent(config, context):
    owner = _dispatch_owner(context)
    agent = getattr(context, "agent", None)
    return config.agent_id or str(
        getattr(agent, "id", None)
        or getattr(agent, "role", None)
        or getattr(context, "agent_role", None)
        or getattr(owner, "id", None)
        or "crewai-agent"
    )


def _dispatch_session(firewall, context):
    owner = _dispatch_owner(context)
    session = (
        getattr(context, "session_id", None)
        or getattr(owner, "session_id", None)
        or getattr(getattr(context, "task", None), "id", None)
    )
    return firewall.session_id(str(session) if session else None)


def _dispatch_payload_text(payload, max_chars):
    snapshot = bounded_snapshot(payload, max_chars)
    if snapshot is None:
        return ""
    if isinstance(snapshot, str):
        return snapshot
    return json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _output_text(context, max_chars):
    payload = getattr(context, "payload", None)
    output = getattr(context, "output", None)
    value = output if output is not None else payload
    raw = getattr(value, "raw", None)
    if isinstance(raw, str):
        return raw[:max_chars]
    return _dispatch_payload_text(value, max_chars)


def _replace_output_text(context, text):
    output = getattr(context, "output", None)
    payload = getattr(context, "payload", None)
    target = output if output is not None else payload
    if hasattr(target, "raw"):
        target.raw = text
        return
    if output is not None:
        try:
            context.output = text
        except Exception:
            pass
    try:
        context.payload = text
    except Exception:
        pass


def _manual_model_call(hooks):
    return any(getattr(hook, "__module__", None) == "agenticdome_sdk.crewai"
               and getattr(hook, "__name__", None) in {"agenticdome_before_llm_call", "before_llm_call"}
               for hook in hooks)


def _register_dispatch_observer(
    module, *, surface, point_name, marker, evaluate, firewall_type=_ToolFirewall, denied_error=_Denied,
):
    register = getattr(module, "register", None)
    registered = getattr(module, "get_global_hook_list", None)
    point = getattr(getattr(module, "InterceptionPoint", None), point_name, None)
    if not callable(register) or not callable(registered) or point is None:
        return "entry_point_unavailable"
    hooks = registered(point)
    if surface == "model_call" and _manual_model_call(hooks):
        return "manual_integration_present"
    if any(getattr(hook, marker, False) for hook in hooks):
        return None
    config = replace(_config(), fail_closed=True)
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"

    worker = threading.local()

    def observe(context):
        mode = _surface_mode(surface, approved=True)
        firewall = _mode_firewall(worker, config, mode, firewall_type, denied_error)
        try:
            evaluate(config, firewall, context, mode)
        except _Denied as exc:
            if mode == "enforce":
                hook_aborted = getattr(module, "HookAborted", None)
                if callable(hook_aborted):
                    raise hook_aborted(str(exc) or f"AgenticDome blocked CrewAI {surface}.", source=observe) from None
                raise
            return None
        except Exception:
            return None
        return None

    setattr(observe, marker, True)
    _observe_queue()
    register(point, observe)
    return None


def attach_input(module):
    register = getattr(module, "register", None)
    registered = getattr(module, "get_global_hook_list", None)
    point = getattr(getattr(module, "InterceptionPoint", None), "INPUT", None)
    if not callable(register) or not callable(registered) or point is None:
        return "entry_point_unavailable"
    if any(getattr(hook, "__agenticdome_input_observer__", False) for hook in registered(point)):
        return None
    config = replace(_config(), fail_closed=True)
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"

    worker = threading.local()

    def evaluate(snapshot, agent, session, mode):
        firewall = _mode_firewall(worker, config, mode, _InputFirewall, _InputBlocked)
        firewall.screen_input(session_id=firewall.session_id(session), agent_id=agent,
                              text=json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"), allow_nan=False),
                              policy_context={"source_agent_id": agent, "sdk_surface": "input", "sdk_surface_mode": mode})

    def observe(context):
        payload = context.payload
        if not payload or type(payload) is not dict:
            return None
        owner = context.crew if context.crew is not None else context.flow
        agent = config.agent_id or str(getattr(context.agent, "id", None) or getattr(owner, "id", None) or "crewai-agent")
        session = getattr(context, "session_id", None) or getattr(owner, "session_id", None)
        snapshot = bounded_snapshot(payload, config.max_input_chars)
        if snapshot:
            mode = _surface_mode("input", approved=True)
            if mode == "observe":
                _observe_queue().submit(evaluate, snapshot, agent, str(session) if session else None, mode)
            else:
                try:
                    evaluate(snapshot, agent, str(session) if session else None, mode)
                except _Denied as exc:
                    hook_aborted = getattr(module, "HookAborted", None)
                    if callable(hook_aborted):
                        raise hook_aborted(str(exc) or "AgenticDome blocked CrewAI input.", source=observe) from None
                    raise
        return None

    observe.__agenticdome_input_observer__ = True
    _observe_queue()
    register(point, observe)
    return None


def attach_model_call(module):
    def evaluate(config, firewall, context, mode):
        text = _dispatch_payload_text(getattr(context, "messages", None), config.max_input_chars)
        if not text:
            return
        agent = _dispatch_agent(config, context)
        session = _dispatch_session(firewall, context)
        policy_context = {"source_agent_id": agent, "sdk_surface": "model_call", "sdk_surface_mode": mode}

        def deliver():
            firewall.screen_input(session_id=session, agent_id=agent, text=text, policy_context=policy_context)

        if mode == "observe":
            _observe_queue().submit(deliver)
        else:
            deliver()

    return _register_dispatch_observer(
        module, surface="model_call", point_name="PRE_MODEL_CALL",
        marker="__agenticdome_model_observer__", evaluate=evaluate,
        firewall_type=_InputFirewall, denied_error=_InputBlocked,
    )


def attach_output(module):
    def evaluate(config, firewall, context, mode):
        text = _output_text(context, config.max_output_chars)
        if not text:
            return
        agent = _dispatch_agent(config, context)
        session = _dispatch_session(firewall, context)
        policy_context = {"source_agent_id": agent, "sdk_surface": "output", "sdk_surface_mode": mode}

        def deliver():
            sanitized = firewall.sanitize_output(session_id=session, agent_id=agent, text=text, policy_context=policy_context)
            if mode == "enforce" and sanitized != text:
                _replace_output_text(context, sanitized)

        if mode == "observe":
            _observe_queue().submit(deliver)
        else:
            deliver()

    return _register_dispatch_observer(
        module, surface="output", point_name="OUTPUT",
        marker="__agenticdome_output_observer__", evaluate=evaluate,
    )


def attach_tool_result(module):
    register = getattr(module, "register_after_tool_call_hook", None)
    registered = getattr(module, "get_after_tool_call_hooks", None)
    if not callable(register) or not callable(registered):
        return "entry_point_unavailable"
    hooks = registered()
    if _manual_result(hooks):
        return "manual_integration_present"
    if any(getattr(hook, "__agenticdome_result_observer__", False) for hook in hooks):
        return None
    # Observe delivery failures surface to the queue's counter. The app already received its result.
    config = replace(_config(), fail_closed=True)
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"

    worker = threading.local()

    def evaluate(result, agent, session, tool_name, mode):
        if not hasattr(worker, "firewall"):
            worker.firewall = _observer_firewall(config)
        firewall = worker.firewall
        return firewall.review_value(result, session_id=firewall.session_id(session), agent_id=agent,
                                     policy_context={
                                         "source_agent_id": agent,
                                         "sdk_surface": "tool_result",
                                         "sdk_surface_mode": mode,
                                         "tool_name": tool_name,
                                     })

    def observe(context):
        result = context.tool_result
        if not isinstance(result, str) or not result:
            return None
        if _manual_result(registered()) or any(_manual_result(getattr(owner, "after_tool_call_hooks", None) or ())
                                              for owner in (context.agent, context.crew)):
            return None
        agent = config.agent_id or str(getattr(context.agent, "id", None) or "crewai-agent")
        session = getattr(context, "session_id", None) or getattr(context.task, "id", None)
        tool_name = str(getattr(context, "tool_name", "") or "")
        bounded_result = result[:config.max_output_chars]
        mode = _surface_mode("tool_result", approved=True)
        if mode == "observe":
            _observe_queue().submit(evaluate, bounded_result, agent, str(session) if session else None, tool_name, mode)
            return None
        reviewed = evaluate(bounded_result, agent, str(session) if session else None, tool_name, mode)
        if reviewed != result:
            try:
                context.tool_result = reviewed
            except Exception:
                pass
            return reviewed
        return None

    observe.__agenticdome_result_observer__ = True
    _observe_queue()
    if register(observe) is False:
        return "attachment_failed"
    return None

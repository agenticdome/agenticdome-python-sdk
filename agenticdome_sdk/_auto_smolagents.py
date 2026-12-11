"""Attach native smolagents tool and agent-run boundaries."""

from __future__ import annotations

import functools
import os
from dataclasses import replace
from threading import local
from typing import Any

from ._mode import credentials_or_local_sim
from ._observe_surfaces import bounded_snapshot
from .auto import _observe_queue, _publish_worker_report, _record_manual_surface
from .client import AgenticDomeClient
from .generic_python import AgenticDomeActionDenied
from .smolagents import AgenticDomeSmolagentsFirewall, SmolagentsFirewallDenied, _env, _env_bool, load_config

_STATE_ATTR = "__agenticdome_auto_surfaces__"


class _ResultFirewall(AgenticDomeSmolagentsFirewall):
    def observe(self, snapshot: Any, *, session_id: str, agent_id: str, tool_name: str) -> None:
        self.review_value(
            snapshot,
            session_id=session_id,
            agent_id=agent_id,
            policy_context={
                "request_purpose": "smolagents_tool_output",
                "sdk_surface": "tool_result",
                "sdk_surface_mode": "observe",
                "tool_name": tool_name,
            },
        )


class _LifecycleFirewall(AgenticDomeSmolagentsFirewall):
    def observe(self, snapshot: Any, *, surface: str, session_id: str, agent_id: str) -> None:
        if surface == "input":
            self.screen_input(
                session_id=session_id,
                agent_id=agent_id,
                text=str(snapshot),
                policy_context={
                    "request_purpose": "smolagents_task_input",
                    "sdk_surface": "input",
                    "sdk_surface_mode": "observe",
                },
            )
            return
        self.review_value(
            snapshot,
            session_id=session_id,
            agent_id=agent_id,
            policy_context={
                "request_purpose": "smolagents_final_output",
                "sdk_surface": "output",
                "sdk_surface_mode": "observe",
            },
        )


def attach(module):
    return _attach(module, "tool_call")


def attach_tool_result(module):
    return _attach(module, "tool_result")


def attach_input(module):
    return _attach_agent_run(module, "input")


def attach_output(module):
    return _attach_agent_run(module, "output")


def _attach(module, surface: str):
    tool_class = getattr(module, "Tool", None)
    original = getattr(tool_class, "__call__", None)
    if not callable(original):
        return "entry_point_unavailable"
    state = getattr(original, _STATE_ATTR, None)
    if isinstance(state, set):
        state.add(surface)
        return None
    if hasattr(original, "__wrapped__") or original.__module__ != module.__name__:
        return "entry_point_already_wrapped"

    config = replace(
        load_config(),
        fail_closed=_env_bool("AGENTICDOME_FAIL_CLOSED", False),
        retry_attempts=1,
        circuit_breaker_failures=0,
        redis_url="",
        audit_logging=False,
        otel_enabled=False,
        report_incidents=False,
    )
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"

    firewall = AgenticDomeSmolagentsFirewall(config)
    owner_pid = os.getpid()
    surfaces = {surface}
    observer = _result_observer(config)

    @functools.wraps(original)
    def guarded(self, *args, sanitize_inputs_outputs: bool = False, **kwargs):
        nonlocal firewall, owner_pid
        if _has_manual_wrapper(self):
            for name in tuple(surfaces):
                _record_manual_surface(module.__name__, name)
            return original(self, *args, sanitize_inputs_outputs=sanitize_inputs_outputs, **kwargs)
        pid = os.getpid()
        if owner_pid != pid:
            firewall = AgenticDomeSmolagentsFirewall(config)
            owner_pid = pid
            _publish_worker_report()

        call_args = _tool_args(self, args, kwargs)
        canary_context = getattr(self, "_agenticdome_canary", None)
        active_firewall = firewall
        active_policy_context = None
        active_session_id = None
        active_workload_uuid = None
        if isinstance(canary_context, dict) and canary_context.get("client") is not None:
            active_firewall = AgenticDomeSmolagentsFirewall(
                config=config,
                client=canary_context["client"],
                token_store=None,
            )
            active_policy_context = dict(canary_context.get("policy_context") or {})
            active_session_id = str(canary_context.get("session_id") or "")
            active_workload_uuid = canary_context.get("workload_uuid")
        if "tool_call" in surfaces:
            tool_name = _tool_name(self)
            active_agent_id = _agent_id(self, active_firewall)
            decision = active_firewall.authorize_tool_call(
                session_id=active_firewall.session_id(active_session_id, self),
                agent_id=active_agent_id,
                tool_name=tool_name,
                tool_args=call_args,
                text=f"[smolagents] {active_agent_id} calls {tool_name}",
                tool_platform=getattr(self, "tool_platform", None),
                policy_context=active_policy_context,
                workload_uuid=active_workload_uuid,
            )
            clean = active_firewall.sanitized_args(decision, call_args)
            result = original(self, sanitize_inputs_outputs=sanitize_inputs_outputs, **clean)
        else:
            result = original(self, *args, sanitize_inputs_outputs=sanitize_inputs_outputs, **kwargs)
        if "tool_result" in surfaces:
            observer(result, self, firewall)
        return result

    setattr(guarded, _STATE_ATTR, surfaces)
    guarded.__agenticdome_auto__ = True
    tool_class.__call__ = guarded
    return None


def canary_dispatcher(module, target=None):
    tool_class = getattr(module, "Tool", None)
    call_tool = getattr(tool_class, "__call__", None)
    if tool_class is None or not callable(call_tool) or not getattr(call_tool, "__agenticdome_auto__", False):
        return None
    framework_path = f"{module.__name__}.Tool.__call__"

    def dispatch(
        *,
        tool_name,
        tool_args,
        agent_id,
        session_id,
        request_purpose,
        policy_context,
        handler,
        client,
        workload_uuid=None,
    ):
        del request_purpose
        tool = tool_class.__new__(tool_class)
        tool.name = tool_name
        tool.agent_id = agent_id
        tool.tool_platform = "smolagents"
        tool.inputs = {key: {} for key in dict(tool_args or {})}
        tool._agenticdome_canary = {
            "client": client,
            "policy_context": {**dict(policy_context or {}), "request_purpose": "smolagents_tool_call"},
            "session_id": session_id,
            "workload_uuid": workload_uuid,
        }
        tool.forward = lambda **kwargs: handler()
        try:
            return call_tool(tool, **dict(tool_args or {}))
        except SmolagentsFirewallDenied as exc:
            raise AgenticDomeActionDenied("AgenticDome blocked smolagents canary tool") from exc

    return framework_path, dispatch


def _attach_agent_run(module, surface: str):
    agent_class = getattr(module, "MultiStepAgent", None)
    original = getattr(agent_class, "run", None)
    if not callable(original):
        return "entry_point_unavailable"
    state = getattr(original, _STATE_ATTR, None)
    if isinstance(state, set):
        state.add(surface)
        return None
    if hasattr(original, "__wrapped__") or original.__module__ != module.__name__:
        return "entry_point_already_wrapped"

    config = replace(
        load_config(),
        fail_closed=_env_bool("AGENTICDOME_FAIL_CLOSED", False),
        retry_attempts=1,
        circuit_breaker_failures=0,
        redis_url="",
        audit_logging=False,
        otel_enabled=False,
        report_incidents=False,
    )
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"

    owner_pid = os.getpid()
    surfaces = {surface}
    observer = _lifecycle_observer(config)

    @functools.wraps(original)
    def guarded(self, task: str, *args, **kwargs):
        nonlocal owner_pid
        pid = os.getpid()
        if owner_pid != pid:
            owner_pid = pid
            _publish_worker_report()
        session_id = _agent_session_id(self)
        agent_id = _run_agent_id(self)
        if "input" in surfaces:
            observer(task, surface="input", session_id=session_id, agent_id=agent_id)
        result = original(self, task, *args, **kwargs)
        if "output" in surfaces and not kwargs.get("stream", False):
            observer(_run_output(result), surface="output", session_id=session_id, agent_id=agent_id)
        return result

    setattr(guarded, _STATE_ATTR, surfaces)
    guarded.__agenticdome_auto__ = True
    agent_class.run = guarded
    return None


def _tool_name(tool: Any) -> str:
    return str(getattr(tool, "name", None) or tool.__class__.__name__)


def _has_manual_wrapper(tool: Any) -> bool:
    return getattr(tool, "native_tool", None) is not None and getattr(tool, "firewall", None) is not None


def _agent_id(tool: Any, firewall: AgenticDomeSmolagentsFirewall) -> str:
    return str(_env("AGENTICDOME_AGENT_ID") or getattr(tool, "agent_id", None) or firewall.config.agent_id)


def _run_agent_id(agent: Any) -> str:
    return str(_env("AGENTICDOME_AGENT_ID") or getattr(agent, "name", None) or _env("AGENTICDOME_SMOLAGENTS_AGENT_ID", "smolagent"))


def _agent_session_id(agent: Any) -> str:
    session = getattr(agent, "_agenticdome_session_id", None) or _env("AGENTICDOME_SESSION_ID")
    return str(session or f"smolagents-{os.getpid()}")


def _run_output(result: Any) -> Any:
    return getattr(result, "output", result)


def _tool_args(tool: Any, args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    if len(args) == 1 and not kwargs and isinstance(args[0], dict):
        inputs = getattr(tool, "inputs", {}) or {}
        if all(key in inputs for key in args[0]):
            return dict(args[0])
    call_args = dict(kwargs)
    input_names = list((getattr(tool, "inputs", {}) or {}).keys())
    for index, value in enumerate(args):
        key = input_names[index] if index < len(input_names) else f"arg{index}"
        call_args.setdefault(key, value)
    return call_args


def _result_observer(config):
    worker = local()
    max_chars = min(config.max_output_chars, 50_000) if config.max_output_chars > 0 else 50_000

    def evaluate(snapshot, session_id, agent_id, tool_name):
        if not hasattr(worker, "firewall"):
            client = AgenticDomeClient(
                api_base=config.api_base,
                api_key=config.api_key,
                tenant_id=config.tenant_id,
                timeout=config.timeout_s,
                max_retries=0,
            )
            worker.firewall = _ResultFirewall(config, client=client)
        worker.firewall.observe(snapshot, session_id=session_id, agent_id=agent_id, tool_name=tool_name)

    def enqueue(result, tool, firewall):
        snapshot = bounded_snapshot(result, max_chars)
        if snapshot is None:
            return
        _observe_queue().submit(
            evaluate,
            snapshot,
            firewall.session_id(None, tool),
            _agent_id(tool, firewall),
            _tool_name(tool),
        )

    _observe_queue()
    return enqueue


def _lifecycle_observer(config):
    worker = local()
    max_input = min(config.max_input_chars, 50_000) if config.max_input_chars > 0 else 50_000
    max_output = min(config.max_output_chars, 50_000) if config.max_output_chars > 0 else 50_000

    def evaluate(snapshot, surface, session_id, agent_id):
        if not hasattr(worker, "firewall"):
            client = AgenticDomeClient(
                api_base=config.api_base,
                api_key=config.api_key,
                tenant_id=config.tenant_id,
                timeout=config.timeout_s,
                max_retries=0,
            )
            worker.firewall = _LifecycleFirewall(config, client=client)
        worker.firewall.observe(snapshot, surface=surface, session_id=session_id, agent_id=agent_id)

    def enqueue(value, *, surface, session_id, agent_id):
        limit = max_input if surface == "input" else max_output
        snapshot = bounded_snapshot(value, limit)
        if snapshot is None:
            return
        _observe_queue().submit(evaluate, snapshot, surface, session_id, agent_id)

    _observe_queue()
    return enqueue

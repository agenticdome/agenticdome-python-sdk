"""Attach native Claude Agent SDK option hooks on newly created options."""

from __future__ import annotations

import functools
import os
from dataclasses import replace
from threading import local
from typing import Any

from ._mode import credentials_or_local_sim
from ._observe_surfaces import bounded_snapshot
from .auto import _observe_queue, _publish_worker_report, _record_manual_surface
from .claude import AgenticDomeClaudeFirewall, _env_bool, load_config

_STATE_ATTR = "__agenticdome_auto_surfaces__"


def attach_input(module):
    return _attach(module, "input")


def attach_tool_call(module):
    return _attach(module, "tool_call")


def attach_tool_result(module):
    return _attach(module, "tool_result")


def attach_handoff(module):
    return _attach(module, "handoff")


def _attach(module, surface: str):
    options_class = getattr(module, "ClaudeAgentOptions", None)
    original = getattr(options_class, "__init__", None)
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

    observer = _Observer(config)
    owner_pid = os.getpid()
    surfaces = {surface}

    @functools.wraps(original)
    def guarded(self, *args, **kwargs):
        nonlocal owner_pid
        pid = os.getpid()
        if owner_pid != pid:
            owner_pid = pid
            _publish_worker_report()
        result = original(self, *args, **kwargs)
        if _has_manual_agenticdome_hooks(getattr(self, "hooks", None)):
            for name in tuple(surfaces):
                _record_manual_surface(module.__name__, name)
            return result
        hooks = dict(getattr(self, "hooks", None) or {})
        if "input" in surfaces:
            _append_matcher(hooks, "UserPromptSubmit", observer.input_matcher())
        if "tool_call" in surfaces:
            _append_matcher(hooks, "PreToolUse", observer.tool_call_matcher())
        if "tool_result" in surfaces:
            _append_matcher(hooks, "PostToolUse", observer.tool_result_matcher())
        if "handoff" in surfaces:
            _append_matcher(hooks, "SubagentStart", observer.handoff_matcher("SubagentStart"))
            _append_matcher(hooks, "SubagentStop", observer.handoff_matcher("SubagentStop"))
        self.hooks = hooks
        return result

    setattr(guarded, _STATE_ATTR, surfaces)
    guarded.__agenticdome_auto__ = True
    options_class.__init__ = guarded
    return None


def _append_matcher(hooks: dict[str, list[Any]], event: str, matcher: Any) -> None:
    installed = hooks.setdefault(event, [])
    key = getattr(matcher, "_agenticdome_hook_key", None)
    if key is not None and any(getattr(item, "_agenticdome_hook_key", None) == key for item in installed):
        return
    if any(_same_matcher(item, matcher) for item in installed):
        return
    installed.append(matcher)


def _same_matcher(left: Any, right: Any) -> bool:
    return (
        left is right
        or getattr(left, "_agenticdome_auto_surface", None) == getattr(right, "_agenticdome_auto_surface", object())
    )


def _has_manual_agenticdome_hooks(hooks: Any) -> bool:
    if not isinstance(hooks, dict):
        return False
    for matchers in hooks.values():
        for matcher in matchers or []:
            if getattr(matcher, "_agenticdome_hook_key", None) is not None:
                return True
            if getattr(matcher, "_agenticdome_auto_surface", None):
                return True
    return False


class _Observer:
    def __init__(self, config):
        self._config = config
        self._worker = local()

    def _firewall(self) -> AgenticDomeClaudeFirewall:
        if not hasattr(self._worker, "firewall"):
            self._worker.firewall = AgenticDomeClaudeFirewall(config=self._config)
        return self._worker.firewall

    def input_matcher(self):
        from claude_agent_sdk import HookMatcher

        async def hook(input_data: dict[str, Any], tool_use_id: str | None, context: dict[str, Any]):
            del tool_use_id, context
            snapshot = dict(input_data or {})
            _observe_queue().submit(self._run_input, snapshot)
            return {}

        matcher = HookMatcher(matcher=None, hooks=[hook])
        matcher._agenticdome_auto_surface = "input"
        return matcher

    def tool_result_matcher(self):
        from claude_agent_sdk import HookMatcher

        async def hook(input_data: dict[str, Any], tool_use_id: str | None, context: dict[str, Any]):
            del tool_use_id, context
            snapshot = dict(input_data or {})
            _observe_queue().submit(self._run_tool_result, snapshot)
            return {}

        matcher = HookMatcher(matcher=None, hooks=[hook])
        matcher._agenticdome_auto_surface = "tool_result"
        return matcher

    def handoff_matcher(self, event_name: str):
        from claude_agent_sdk import HookMatcher

        async def hook(input_data: dict[str, Any], tool_use_id: str | None, context: dict[str, Any]):
            del tool_use_id, context
            snapshot = _as_dict(input_data)
            _observe_queue().submit(self._run_handoff, event_name, snapshot)
            return {}

        matcher = HookMatcher(matcher=None, hooks=[hook])
        matcher._agenticdome_auto_surface = "handoff"
        return matcher

    def tool_call_matcher(self):
        from claude_agent_sdk import HookMatcher

        async def hook(input_data: dict[str, Any], tool_use_id: str | None, context: dict[str, Any]):
            del tool_use_id, context
            firewall = self._firewall()
            tool_name = str((input_data or {}).get("tool_name") or "unknown_tool")
            tool_input = firewall.normalize_args((input_data or {}).get("tool_input"))
            active_agent_id, active_policy_context, source_agent_id = firewall._hook_actor(
                input_data or {}, firewall.config.agent_id, None
            )
            try:
                decision = firewall.authorize_tool_call(
                    session_id=firewall.session_id((input_data or {}).get("session_id"), input_data or {}),
                    agent_id=active_agent_id,
                    tool_name=tool_name,
                    tool_args=tool_input,
                    text=f"[Claude Agent SDK] {active_agent_id} calls {tool_name}",
                    policy_context=active_policy_context,
                    source_agent_id=source_agent_id,
                )
                clean = firewall.sanitized_args(decision, tool_input)
                output: dict[str, Any] = {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "allow",
                        "permissionDecisionReason": "Allowed by AgenticDome",
                    }
                }
                if clean != tool_input:
                    output["hookSpecificOutput"]["updatedInput"] = clean
                return output
            except firewall.denied_error as exc:
                return {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": str(exc),
                    }
                }

        matcher = HookMatcher(matcher=None, hooks=[hook])
        matcher._agenticdome_auto_surface = "tool_call"
        return matcher

    def _run_input(self, input_data: dict[str, Any]) -> None:
        firewall = self._firewall()
        try:
            firewall.screen_input(
                session_id=firewall.session_id(input_data.get("session_id"), input_data),
                agent_id=firewall.config.agent_id,
                text=str(input_data.get("prompt") or ""),
                policy_context={
                    "request_purpose": "claude_prompt_input",
                    "sdk_surface": "input",
                    "sdk_surface_mode": "observe",
                },
            )
        except firewall.denied_error:
            return

    def _run_handoff(self, event_name: str, input_data: dict[str, Any]) -> None:
        firewall = self._firewall()
        event = event_name or str(input_data.get("hook_event_name") or "SubagentStart")
        session_id = firewall.session_id(input_data.get("session_id"), input_data)
        specialist = _subagent_id(input_data, event)
        snapshot = bounded_snapshot(input_data, min(firewall.config.max_tool_arg_chars, 20_000))
        tool_args = firewall.normalize_args(snapshot)
        try:
            firewall.authorize_manager_handoff(
                session_id=session_id,
                manager_agent_id=firewall.config.agent_id,
                specialist_agent_id=specialist,
                tool_name=f"claude.{event}",
                tool_args=tool_args,
                text=f"[Claude Agent SDK] {firewall.config.agent_id} observes {event} for {specialist}",
                tool_platform=firewall.config.default_tool_platform,
                policy_context={
                    "request_purpose": "claude_subagent_handoff",
                    "sdk_surface": "handoff",
                    "sdk_surface_mode": "observe",
                    "claude_hook_event": event,
                },
            )
        except firewall.denied_error:
            return

    def _run_tool_result(self, input_data: dict[str, Any]) -> None:
        firewall = self._firewall()
        active_agent_id, active_policy_context, _ = firewall._hook_actor(
            input_data, firewall.config.agent_id, {"request_purpose": "claude_tool_output"}
        )
        try:
            firewall.review_value(
                input_data.get("tool_response"),
                session_id=firewall.session_id(input_data.get("session_id"), input_data),
                agent_id=active_agent_id,
                policy_context={
                    **active_policy_context,
                    "tool_name": input_data.get("tool_name"),
                    "sdk_surface": "tool_result",
                    "sdk_surface_mode": "observe",
                },
            )
        except firewall.denied_error:
            return


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return dict(value)
    if hasattr(value, "model_dump"):
        try:
            dumped = value.model_dump()
            if isinstance(dumped, dict):
                return dumped
        except Exception:
            pass
    if hasattr(value, "__dict__"):
        return dict(getattr(value, "__dict__", {}) or {})
    return {"value": str(value)}


def _subagent_id(input_data: dict[str, Any], event_name: str) -> str:
    for key in ("agent_id", "subagent_id", "subagent_name", "agent_name", "name"):
        value = str(input_data.get(key) or "").strip()
        if value:
            return value
    return event_name.lower().replace(" ", "_")

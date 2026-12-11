"""Attach native Agno hook lists on newly constructed agents."""

from __future__ import annotations

import functools
import inspect
import json
import os
from dataclasses import replace
from threading import local
from types import ModuleType
from typing import Any

from ._mode import credentials_or_local_sim
from ._observe_surfaces import bounded_snapshot
from .auto import _observe_queue, _publish_worker_report, _record_manual_surface
from .agno import (
    AgenticDomeAgnoDenied,
    AgenticDomeAgnoFirewall,
    InMemoryDecisionTokenStore,
    _env_bool,
    _extract_output_text,
    load_config,
)
from .client import AgenticDomeClient
from .generic_python import AgenticDomeActionDenied

_STATE_ATTR = "__agenticdome_auto_surfaces__"
_RETRIEVER_ATTR = "__agenticdome_auto_retrieval__"
_CANARY_KWARG = "_agenticdome_canary"


class _ObserveFirewall(AgenticDomeAgnoFirewall):
    def observe_input(self, agent: Any, kwargs: dict[str, Any]) -> None:
        session_id = self._session_id(agent, kwargs)
        agent_id = self._agent_id(agent)
        text = self._extract_text(kwargs)
        if not text.strip():
            return
        self._client_call(
            self.client.guardrail_validate,
            text=self._bounded_text(text, limit=self.config.max_input_chars, label="AGNO INPUT"),
            agent_id=agent_id,
            direction="input",
            session_id=session_id,
            platform=self.config.platform,
            source_platform=self.config.platform,
            policy_context=self._policy_context(
                kwargs,
                agent_id=agent_id,
                session_id=session_id,
                request_purpose="agno_prompt_input",
                extra={"sdk_surface": "input", "sdk_surface_mode": "observe"},
            ),
        )

    def observe_output(self, run_output: Any, agent: Any, kwargs: dict[str, Any]) -> None:
        session_id = self._session_id(agent, kwargs)
        agent_id = self._agent_id(agent)
        text = _extract_output_text(run_output)
        if not str(text).strip():
            return
        self._client_call(
            self.client.mesh_validate,
            agent_id=agent_id,
            session_id=session_id,
            direction="output",
            text=self._bounded_text(text, limit=self.config.max_output_chars, label="AGNO OUTPUT"),
            platform=self.config.platform,
            redact_pii=self.config.redact_pii,
            redact_secrets=self.config.redact_secrets,
            block_on_sensitive_output=False,
            policy_context=self._policy_context(
                kwargs,
                agent_id=agent_id,
                session_id=session_id,
                request_purpose="agno_output_review",
                extra={"sdk_surface": "output", "sdk_surface_mode": "observe"},
            ),
        )

    def observe_retrieval(self, text: str, agent: Any, kwargs: dict[str, Any]) -> None:
        session_id = self._session_id(agent, kwargs)
        agent_id = self._agent_id(agent)
        if not text.strip():
            return
        self.sanitize_retrieved_text(
            text=text,
            agent_id=agent_id,
            session_id=session_id,
            policy_context=self._policy_context(
                kwargs,
                agent_id=agent_id,
                session_id=session_id,
                request_purpose="agno_retrieved_context_review",
                extra={"sdk_surface": "retrieval", "sdk_surface_mode": "observe"},
            ),
        )


def attach_input(module):
    return _attach(module, "input")


def attach_tool_call(module):
    return _attach(module, "tool_call")


def attach_output(module):
    return _attach(module, "output")


def attach_retrieval(module):
    return _attach(module, "retrieval")


def _attach(module, surface: str):
    agent_class = getattr(module, "Agent", None)
    original = getattr(agent_class, "__init__", None)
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
    firewall = AgenticDomeAgnoFirewall(config=config)
    observer = _observer(config)
    surfaces = {surface}

    @functools.wraps(original)
    def guarded(self, *args, **kwargs):
        nonlocal firewall, owner_pid
        pid = os.getpid()
        if owner_pid != pid:
            firewall = AgenticDomeAgnoFirewall(config=config)
            owner_pid = pid
            _publish_worker_report()
        canary_context = kwargs.pop(_CANARY_KWARG, None)
        if _has_manual_hooks(kwargs):
            for name in tuple(surfaces):
                _record_manual_surface(module.__name__, name)
            return original(self, *args, **kwargs)
        active_tool_hook = firewall.tool_hook
        if isinstance(canary_context, dict) and canary_context.get("client") is not None:
            active_firewall = AgenticDomeAgnoFirewall(
                config=config,
                client=canary_context["client"],
                token_store=InMemoryDecisionTokenStore(config.tenant_id),
            )
            active_tool_hook = active_firewall.tool_hook
        if "input" in surfaces:
            kwargs["pre_hooks"] = _append_unique(kwargs.get("pre_hooks"), observer.input_hook)
        if "tool_call" in surfaces:
            kwargs["tool_hooks"] = _append_unique(kwargs.get("tool_hooks"), active_tool_hook)
        if "output" in surfaces:
            kwargs["post_hooks"] = _append_unique(kwargs.get("post_hooks"), observer.output_hook)
        agent_ref = {"agent": self}
        init_kwargs = dict(kwargs)
        if "retrieval" in surfaces and callable(kwargs.get("knowledge_retriever")):
            kwargs["knowledge_retriever"] = _wrap_retriever(
                kwargs["knowledge_retriever"],
                observer,
                agent_ref,
                init_kwargs,
            )
        return original(self, *args, **kwargs)

    setattr(guarded, _STATE_ATTR, surfaces)
    guarded.__agenticdome_auto__ = True
    agent_class.__init__ = guarded
    return None


def canary_dispatcher(module=None, target=None):
    del target
    fixture_module = module if module is not None else _canary_fixture_module()
    agent_class = getattr(fixture_module, "Agent", None)
    if agent_class is None:
        return None
    status = attach_tool_call(fixture_module)
    if status:
        return None
    framework_path = f"{fixture_module.__name__}.Agent.tool_hooks"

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
        agent = agent_class(
            id=agent_id,
            session_id=session_id,
            **{_CANARY_KWARG: {"client": client}},
        )
        hooks = getattr(agent, "tool_hooks", None)
        hook = hooks[-1] if isinstance(hooks, list) and hooks else None
        if not callable(hook):
            raise RuntimeError("Agno canary dispatcher did not receive an AgenticDome tool hook")
        try:
            hook(
                agent,
                session_id=session_id,
                tool_name=tool_name,
                tool_args=dict(tool_args or {}),
                text="Agno auto first-block canary tool call",
                workload_uuid=workload_uuid,
                policy_context={**dict(policy_context or {}), "request_purpose": "agno_tool_call"},
            )
        except AgenticDomeAgnoDenied as exc:
            raise AgenticDomeActionDenied("AgenticDome blocked Agno auto canary tool") from exc
        return handler()

    return framework_path, dispatch


def _canary_fixture_module() -> ModuleType:
    module = ModuleType("agno.agent.agent")

    def __init__(self, *args, **kwargs):
        del args
        self.id = kwargs.get("id") or "agenticdome-agno-canary"
        self.session_id = kwargs.get("session_id") or "agenticdome-agno-canary-session"
        hooks = kwargs.get("tool_hooks")
        self.tool_hooks = list(hooks) if isinstance(hooks, (list, tuple)) else ([] if hooks is None else [hooks])

    __init__.__module__ = module.__name__
    agent_class = type("Agent", (), {"__init__": __init__})
    agent_class.__module__ = module.__name__
    module.Agent = agent_class
    return module


def _append_unique(existing: Any, hook: Any) -> list[Any]:
    hooks = list(existing) if isinstance(existing, (list, tuple)) else ([] if existing is None else [existing])
    if all(not _same_callable(item, hook) for item in hooks):
        hooks.append(hook)
    return hooks


def _same_callable(left: Any, right: Any) -> bool:
    return (
        left is right
        or (
            getattr(left, "__self__", None) is getattr(right, "__self__", object())
            and getattr(left, "__func__", None) is getattr(right, "__func__", object())
        )
        or getattr(left, "__name__", None) == getattr(right, "__name__", object()) == "cybersec_pre_hook"
        or getattr(left, "__name__", None) == getattr(right, "__name__", object()) == "cybersec_post_hook"
        or getattr(left, "__name__", None) == getattr(right, "__name__", object()) == "cybersec_tool_hook"
    )


def _has_manual_hooks(kwargs: dict[str, Any]) -> bool:
    for key in ("pre_hooks", "post_hooks", "tool_hooks"):
        hooks = kwargs.get(key) or []
        if not isinstance(hooks, (list, tuple)):
            hooks = [hooks]
        for hook in hooks:
            owner = getattr(hook, "__self__", None)
            if isinstance(owner, AgenticDomeAgnoFirewall):
                return True
            module = getattr(hook, "__module__", "")
            name = getattr(hook, "__name__", "")
            if module == "agenticdome_sdk.agno" and name.startswith("cybersec_"):
                return True
    return False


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

    def input_hook(self, agent=None, *args, **kwargs):
        hook_kwargs = dict(kwargs)
        if args and "input" not in hook_kwargs:
            hook_kwargs["input"] = args[0]
        if agent is None:
            agent = hook_kwargs.get("agent") or {}
        _observe_queue().submit(self._firewall().observe_input, agent, hook_kwargs)
        return True

    def output_hook(self, run_output=None, agent=None, *args, **kwargs):
        if run_output is None and args:
            run_output = args[0]
        if agent is None:
            agent = kwargs.get("agent") or {}
        _observe_queue().submit(self._firewall().observe_output, run_output, agent, dict(kwargs))
        return run_output

    def retrieval_hook(self, retrieved: Any, agent: Any, kwargs: dict[str, Any]) -> None:
        text = _snapshot_text(retrieved, self._config.max_output_chars)
        if text.strip():
            _observe_queue().submit(self._firewall().observe_retrieval, text, agent, kwargs)


def _observer(config):
    return _Observer(config)


def _wrap_retriever(retriever: Any, observer: _Observer, agent_ref: dict[str, Any], init_kwargs: dict[str, Any]) -> Any:
    if getattr(retriever, _RETRIEVER_ATTR, False):
        return retriever

    def submit(value: Any, call_kwargs: dict[str, Any]) -> Any:
        metadata = dict(init_kwargs)
        metadata.update(call_kwargs)
        observer.retrieval_hook(value, agent_ref.get("agent") or {}, metadata)
        return value

    if inspect.iscoroutinefunction(retriever):
        @functools.wraps(retriever)
        async def async_wrapped(*args, **kwargs):
            value = await retriever(*args, **kwargs)
            return submit(value, dict(kwargs))

        setattr(async_wrapped, _RETRIEVER_ATTR, True)
        return async_wrapped

    @functools.wraps(retriever)
    def wrapped(*args, **kwargs):
        value = retriever(*args, **kwargs)
        if inspect.isawaitable(value):
            return _observe_awaitable(value, observer, agent_ref, init_kwargs, dict(kwargs))
        return submit(value, dict(kwargs))

    setattr(wrapped, _RETRIEVER_ATTR, True)
    return wrapped


async def _observe_awaitable(awaitable: Any, observer: _Observer, agent_ref: dict[str, Any],
                             init_kwargs: dict[str, Any], call_kwargs: dict[str, Any]) -> Any:
    value = await awaitable
    metadata = dict(init_kwargs)
    metadata.update(call_kwargs)
    observer.retrieval_hook(value, agent_ref.get("agent") or {}, metadata)
    return value


def _snapshot_text(value: Any, max_chars: int) -> str:
    snapshot = bounded_snapshot(value, max_chars)
    if snapshot is None:
        return ""
    if isinstance(snapshot, str):
        return snapshot
    try:
        return json.dumps(snapshot, sort_keys=True, default=str)[:max_chars]
    except (TypeError, ValueError):
        return str(snapshot)[:max_chars]

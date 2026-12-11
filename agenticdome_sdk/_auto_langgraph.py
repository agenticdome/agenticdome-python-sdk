"""Authorize LangGraph tools and observe native tool messages."""

import asyncio
import functools
import inspect
import os
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from dataclasses import replace
from itertools import islice
from threading import local

import requests

from ._mode import credentials_or_local_sim
from ._observe_surfaces import bounded_snapshot
from .auto import _observe_queue, _publish_worker_report, _record_manual_surface, _surface_mode
from .client import AgenticDomeClient, AgenticDomeHTTPError
from .langgraph import (
    DEFAULT_CONFIG,
    AgenticDomeDenied,
    AgenticDomeLangChainMiddleware,
    AgenticDomeLangGraphFirewall,
    _content_to_text,
    _env,
    _env_bool,
    _extract_sanitized_tool_args,
    _manual_tool_node,
    _message_text,
    _state_ns,
    _verdict,
)
from .generic_python import AgenticDomeActionDenied

_CANARY_CLIENT = local()


class _ToolFirewall(AgenticDomeLangGraphFirewall):
    async def _to_thread(self, fn, *args, **kwargs):
        policy_context = kwargs.get("policy_context")
        if isinstance(policy_context, dict) and policy_context.get("agenticdome_canary") is True:
            canary_client = getattr(_CANARY_CLIENT, "client", None)
            if canary_client is not None and getattr(fn, "__name__", "") in {"guardrail_validate", "guardrailValidate"}:
                fn = getattr(canary_client, "guardrail_validate", fn)
            return fn(*args, **kwargs)
        return await super()._to_thread(fn, *args, **kwargs)

    def _fail_or_allow(self, message, exc=None):
        unreachable = isinstance(exc, (requests.ConnectionError, requests.Timeout)) or (
            isinstance(exc, AgenticDomeHTTPError) and exc.status_code in {502, 503, 504}
        )
        return unreachable and not self.config.fail_closed

    async def _client_call(self, method_names, *args, **kwargs):
        response = await super()._client_call(method_names, *args, **kwargs)
        if "guardrail_validate" in method_names:
            verdict = _verdict(response)
            if verdict != "ALLOWED" and not (
                verdict == "REDACTED" and _extract_sanitized_tool_args(response) is not None
            ):
                raise AgenticDomeDenied("AgenticDome denied the tool call.")
        return response


def _sync_check(check, request):
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(check(request))
    # Synchronous tools can still be entered from applications running an event
    # loop. Move only the policy coroutine, keeping the tool on its own thread.
    context = copy_context()
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(context.run, lambda: asyncio.run(check(request))).result()


def attach(module):
    return _attach(module, "tool_call")


def attach_tool_result(module):
    return _attach(module, "tool_result")


def attach_graph_input(module):
    return _attach_graph(module, "input")


def attach_graph_output(module):
    return _attach_graph(module, "output")


def _runtime_config():
    return replace(
        DEFAULT_CONFIG,
        api_base=_env("AGENTICDOME_API_BASE", "").rstrip("/"),
        api_key=_env("AGENTICDOME_API_KEY", ""),
        tenant_id=_env("AGENTICDOME_TENANT_ID", ""),
        fail_closed=_env_bool("AGENTICDOME_FAIL_CLOSED", False),
        require_explicit_session_id=_env_bool("AGENTICDOME_REQUIRE_SESSION_ID", False),
        redis_url="",
        retry_attempts=0,
        circuit_breaker_failures=0,
        audit_logging=False,
        otel_enabled=False,
        report_incidents=False,
    )


def canary_dispatcher(module, target=None):
    node = getattr(module, "ToolNode", None)
    if node is None:
        return None
    framework_path = f"{module.__name__}.ToolNode.wrap_tool_call"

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
        class _Runtime:
            config = {
                "configurable": {
                    "thread_id": session_id,
                },
            }

        class _Request:
            def __init__(self, tool_call, state=None):
                self.tool = object()
                self.tool_call = tool_call
                self.runtime = _Runtime()
                self.state = dict(state or {})

            def override(self, **updates):
                return _Request(
                    updates.get("tool_call", self.tool_call),
                    updates.get("state", self.state),
                )

        prior_client = getattr(_CANARY_CLIENT, "client", None)
        _CANARY_CLIENT.client = client
        try:
            instance = node([])
            wrapped = getattr(instance, "_agenticdome_canary_wrap_tool_call", None)
        finally:
            if prior_client is None:
                try:
                    del _CANARY_CLIENT.client
                except AttributeError:
                    pass
            else:
                _CANARY_CLIENT.client = prior_client
        if not callable(wrapped):
            raise RuntimeError("LangGraph canary dispatcher could not reach patched ToolNode wrapper")
        state = {
            "session_id": session_id,
            "policy_context": {
                **dict(policy_context or {}),
                "request_purpose": "langgraph_tool_call",
            },
        }
        if workload_uuid:
            state["workload_uuid"] = workload_uuid
        normalized_tool_args = dict(tool_args or {})
        request = _Request(
            {
                "name": tool_name,
                "args": normalized_tool_args,
                "id": f"agenticdome-canary-{normalized_tool_args.get('case', 'case')}",
            },
            state,
        )

        def execute(checked_request):
            return handler()

        prior_client = getattr(_CANARY_CLIENT, "client", None)
        _CANARY_CLIENT.client = client
        try:
            result = wrapped(request, execute)
        finally:
            if prior_client is None:
                try:
                    del _CANARY_CLIENT.client
                except AttributeError:
                    pass
            else:
                _CANARY_CLIENT.client = prior_client
        if getattr(result, "status", None) == "error":
            raise AgenticDomeActionDenied(getattr(result, "content", "AgenticDome denied the tool call."))
        return result

    return framework_path, dispatch


def _returned_messages(result, message_type, command_type, messages_key):
    items = result if type(result) is list else (result,)
    for item in islice(items, 128):
        if type(item) is message_type:
            yield item
        elif type(item) is command_type:
            update = item.update
            if type(update) is dict:
                update = update.get(messages_key)
            if type(update) is message_type or type(update) is dict:
                yield update
            elif type(update) in (list, tuple):
                yield from islice(update, 128)


class _ResultFirewall(AgenticDomeLangGraphFirewall):
    async def _to_thread(self, fn, *args, **kwargs):
        return fn(*args, **kwargs)

    async def observe(self, snapshot, agent_id, session_id, tool_name, tool_call_id):
        text = _content_to_text(snapshot)
        if not text.strip():
            return
        state = {"session_id": session_id, "policy_context": {
            "sdk_surface": "tool_result", "sdk_surface_mode": "observe",
            "tool_name": tool_name, "tool_call_id": tool_call_id,
        }}
        result = await self._validate_output_text(
            state, text, agent_id=agent_id, session_id=self._resolve_session_id(state),
            request_purpose="tool_output_review",
        )
        if _verdict(result) not in {"ALLOWED", "BLOCKED", "REDACTED", "APPROVAL_REQUIRED"}:
            raise ValueError("Invalid LangGraph result observation verdict")


def _result_observer(message_type, command_type, config):
    worker = local()
    limit = min(config.max_output_chars, 50_000) if config.max_output_chars > 0 else 50_000

    def evaluate(snapshot, agent_id, session_id, tool_name, tool_call_id):
        if not hasattr(worker, "firewall"):
            client = AgenticDomeClient(
                api_base=config.api_base, api_key=config.api_key, tenant_id=config.tenant_id,
                timeout=config.timeout_s, max_retries=0,
            )
            worker.firewall = _ResultFirewall(config=config, client=client)
        asyncio.run(worker.firewall.observe(snapshot, agent_id, session_id, tool_name, tool_call_id))

    def enqueue(result, messages_key, request, agent_id, session_id):
        call = request.tool_call
        call_id = call.get("id")
        if type(call_id) is not str or not call_id:
            return
        for message in islice(_returned_messages(result, message_type, command_type, messages_key), 128):
            if type(message) is message_type:
                if message.tool_call_id != call_id or message.status == "error":
                    continue
                content = message.content
            elif type(message) is dict and (message.get("role") or message.get("type")) == "tool":
                if message.get("tool_call_id") != call_id or message.get("status") == "error":
                    continue
                content = message.get("content")
            else:
                continue
            snapshot = bounded_snapshot(content, limit)
            if snapshot:
                _observe_queue().submit(evaluate, snapshot, agent_id, session_id, call["name"][:256], call_id[:256])
            return

    _observe_queue()
    return enqueue


class _LifecycleFirewall(AgenticDomeLangGraphFirewall):
    async def _to_thread(self, fn, *args, **kwargs):
        return fn(*args, **kwargs)

    def _base_state(self, value, session_id, surface):
        if type(value) is dict:
            state = dict(value)
        else:
            state = {"messages": [("user" if surface == "input" else "assistant", _content_to_text(value))]}
        if session_id and "session_id" not in state:
            state["session_id"] = session_id
        policy = dict(state.get("policy_context") or {})
        policy.update({"sdk_surface": surface, "sdk_surface_mode": _surface_mode(surface, approved=True)})
        state["policy_context"] = policy
        return state

    async def observe_or_enforce(self, value, *, surface, agent_id, session_id):
        state = self._base_state(value, session_id, surface)
        if surface == "input":
            checked = await self.screen_input(state, agent_id=agent_id)
        else:
            checked = await self.sanitize_output(state, agent_id=agent_id, request_purpose="langgraph_graph_output")
        return checked


def _lifecycle_session(input_value, config):
    if type(config) is dict:
        configurable = config.get("configurable")
        if type(configurable) is dict and configurable.get("thread_id"):
            return str(configurable.get("thread_id"))
    if type(input_value) is dict and input_value.get("session_id"):
        return str(input_value.get("session_id"))
    return None


def _blocked_result(state):
    ns = _state_ns(state)
    return {
        "messages": [("system", ns.get("reason") or "AgenticDome blocked the LangGraph run.")],
        "AgenticDome": dict(ns),
    }


def _checked_output_result(result, checked):
    state = checked.get("AgenticDome")
    if isinstance(state, Mapping) and state.get("blocked"):
        return _blocked_result(checked)
    if isinstance(result, Mapping) and checked.get("messages") != _graph_output_snapshot(result).get("messages"):
        merged = dict(result)
        merged.update(checked)
        return merged
    return result


def _graph_output_snapshot(value):
    if isinstance(value, Mapping):
        messages = value.get("messages")
        session_id = value.get("session_id")
    elif callable(getattr(value, "get", None)):
        messages = value.get("messages")
        session_id = value.get("session_id")
    else:
        return value
    if not isinstance(messages, list) or not messages:
        return value
    text = _message_text(messages[-1])
    if not text.strip():
        return value
    state = {"messages": [("assistant", text)]}
    if session_id:
        state["session_id"] = str(session_id)
    return state


def _lifecycle_observer(config):
    worker = local()
    limits = {"input": config.max_input_chars, "output": config.max_output_chars}

    def firewall():
        if not hasattr(worker, "firewall"):
            client = AgenticDomeClient(
                api_base=config.api_base, api_key=config.api_key, tenant_id=config.tenant_id,
                timeout=config.timeout_s, max_retries=0,
            )
            worker.firewall = _LifecycleFirewall(config=config, client=client)
        return worker.firewall

    def evaluate(value, surface, agent_id, session_id):
        asyncio.run(firewall().observe_or_enforce(value, surface=surface, agent_id=agent_id, session_id=session_id))

    async def aevaluate(value, surface, agent_id, session_id):
        return await firewall().observe_or_enforce(value, surface=surface, agent_id=agent_id, session_id=session_id)

    def submit(value, surface, agent_id, session_id):
        if surface == "output":
            value = _graph_output_snapshot(value)
        snapshot = bounded_snapshot(value, min(limits[surface], 50_000) if limits[surface] > 0 else 50_000)
        if snapshot is None:
            return
        if _surface_mode(surface, approved=True) == "observe":
            _observe_queue().submit(evaluate, snapshot, surface, agent_id, session_id)
        else:
            return _sync_check(lambda _: aevaluate(snapshot, surface, agent_id, session_id), None)
        return None

    async def asubmit(value, surface, agent_id, session_id):
        if surface == "output":
            value = _graph_output_snapshot(value)
        snapshot = bounded_snapshot(value, min(limits[surface], 50_000) if limits[surface] > 0 else 50_000)
        if snapshot is None:
            return None
        if _surface_mode(surface, approved=True) == "observe":
            _observe_queue().submit(evaluate, snapshot, surface, agent_id, session_id)
            return None
        return await aevaluate(snapshot, surface, agent_id, session_id)

    _observe_queue()
    return submit, asubmit


def _attach_graph(module, surface):
    graph = getattr(module, "Pregel", None)
    if graph is None:
        return "entry_point_unavailable"
    original_invoke = getattr(graph, "invoke", None)
    original_ainvoke = getattr(graph, "ainvoke", None)
    if not callable(original_invoke) or not callable(original_ainvoke):
        return "entry_point_unavailable"
    install = getattr(original_invoke, "__agenticdome_langgraph_graph_install__", None)
    if install is not None:
        return install(surface)
    if getattr(original_invoke, "__agenticdome_auto__", False):
        return None
    if hasattr(original_invoke, "__wrapped__") or getattr(original_invoke, "__module__", None) != module.__name__:
        return "entry_point_already_wrapped"
    if "input" not in inspect.signature(original_invoke).parameters:
        return "unsupported_entry_point_signature"

    config = _runtime_config()
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"

    agent_id = _env("AGENTICDOME_AGENT_ID", config.orchestrator_agent_id)
    final_agent_id = _env("AGENTICDOME_LANGGRAPH_FINAL_ID", config.final_agent_id)
    enabled = set()
    observe, aobserve = _lifecycle_observer(config)
    owner_pid = os.getpid()

    def install(surface):
        enabled.add(surface)
        return None

    def before_input(input_value, runtime_config):
        if "input" not in enabled:
            return None
        checked = observe(input_value, "input", agent_id, _lifecycle_session(input_value, runtime_config))
        if checked is not None and _state_ns(checked).get("blocked"):
            return _blocked_result(checked)
        return None

    async def abefore_input(input_value, runtime_config):
        if "input" not in enabled:
            return None
        checked = await aobserve(input_value, "input", agent_id, _lifecycle_session(input_value, runtime_config))
        if checked is not None and _state_ns(checked).get("blocked"):
            return _blocked_result(checked)
        return None

    def after_output(result, input_value, runtime_config):
        if "output" in enabled:
            checked = observe(result, "output", final_agent_id, _lifecycle_session(input_value, runtime_config))
            if checked is not None:
                return _checked_output_result(result, checked)
        return result

    async def aafter_output(result, input_value, runtime_config):
        if "output" in enabled:
            checked = await aobserve(result, "output", final_agent_id, _lifecycle_session(input_value, runtime_config))
            if checked is not None:
                return _checked_output_result(result, checked)
        return result

    def publish_after_fork():
        nonlocal owner_pid
        pid = os.getpid()
        if owner_pid != pid:
            owner_pid = pid
            _publish_worker_report()

    @functools.wraps(original_invoke)
    def invoke(self, input, config=None, *args, **kwargs):
        publish_after_fork()
        blocked = before_input(input, config)
        if blocked is not None:
            return blocked
        return after_output(original_invoke(self, input, config, *args, **kwargs), input, config)

    @functools.wraps(original_ainvoke)
    async def ainvoke(self, input, config=None, *args, **kwargs):
        publish_after_fork()
        blocked = await abefore_input(input, config)
        if blocked is not None:
            return blocked
        return await aafter_output(await original_ainvoke(self, input, config, *args, **kwargs), input, config)

    invoke.__agenticdome_auto__ = True
    invoke.__agenticdome_langgraph_graph_install__ = install
    ainvoke.__agenticdome_auto__ = True
    install(surface)
    graph.invoke = invoke
    graph.ainvoke = ainvoke
    return None


def _request_session(request):
    runtime_config = request.runtime.config or {}
    session = request.state.get("session_id") if type(request.state) is dict else None
    return session or (runtime_config.get("configurable") or {}).get("thread_id")


def _attach(module, surface):
    node = getattr(module, "ToolNode", None)
    request_cls = getattr(module, "ToolCallRequest", None)
    message_cls = getattr(module, "ToolMessage", None)
    if node is None or not callable(getattr(request_cls, "override", None)) or message_cls is None:
        return "entry_point_unavailable"

    original = node.__init__
    install = getattr(original, "__agenticdome_langgraph_install__", None)
    if install is not None:
        return install(surface)
    if hasattr(original, "__wrapped__") or original.__module__ != module.__name__:
        return "entry_point_already_wrapped"
    signature = inspect.signature(original)
    if not {"wrap_tool_call", "awrap_tool_call"}.issubset(signature.parameters):
        return "unsupported_entry_point_signature"

    config = _runtime_config()
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"

    def build_middleware():
        return AgenticDomeLangChainMiddleware(
            firewall=_ToolFirewall(config=config, client=getattr(_CANARY_CLIENT, "client", None)),
            agent_id=_env("AGENTICDOME_AGENT_ID", config.orchestrator_agent_id),
            sanitize_tool_output=False,
        )

    agent_id = _env("AGENTICDOME_AGENT_ID", config.orchestrator_agent_id)
    middleware = None
    observe_result = None
    owner_pid = os.getpid()

    def install(surface):
        nonlocal middleware, observe_result
        if surface == "tool_call" and middleware is None:
            middleware = build_middleware()
        if surface == "tool_result" and observe_result is None:
            observe_result = _result_observer(message_cls, getattr(module, "Command", None), config)
        return None

    async def check(request):
        nonlocal middleware, owner_pid
        if request.tool is None:
            return request, None
        pid = os.getpid()
        if owner_pid != pid:
            middleware = build_middleware()
            owner_pid = pid
            _publish_worker_report()

        # A tool call may also be present in the graph's messages. Keep any
        # replacements local to the admitted request, rather than those messages.
        call = request.tool_call
        candidate = request.override(tool_call={**call, "args": dict(call["args"])})
        state = middleware._state_from_tool_request(candidate)
        configurable = (candidate.runtime.config or {}).get("configurable") or {}
        session_id = state.get("session_id") or configurable.get("thread_id")
        if session_id:
            state["session_id"] = str(session_id)
        try:
            checked = await middleware.firewall.authorize_transition(state, agent_id=middleware.agent_id)
        except AgenticDomeDenied:
            return None
        if _state_ns(checked).get("blocked"):
            return None
        middleware._apply_checked_tool_call(candidate, checked)
        return candidate, checked.get("session_id")

    def blocked(request):
        return message_cls(
            content="AgenticDome denied the tool call.",
            name=request.tool_call["name"],
            tool_call_id=request.tool_call["id"],
            status="error",
        )

    def manual_context(scope):
        context = _manual_tool_node.get()
        if context is not None and context[0] is scope:
            return context
        return None

    def observed(messages_key, request, result, session_id, manual):
        if observe_result is None:
            return result
        try:
            if manual is not None and manual[1]:
                _record_manual_surface(module.__name__, "tool_result")
            elif manual is not None:
                observe_result(result, messages_key, request, manual[2], manual[3])
            else:
                session = session_id or _request_session(request)
                observe_result(result, messages_key, request, agent_id, str(session) if session else None)
        except Exception:
            # Observation must never change successful tool execution.
            pass
        return result

    def wrap(scope, messages_key, request, execute):
        manual = manual_context(scope)
        session_id = None
        if middleware is not None and manual is None:
            checked = _sync_check(check, request)
            if checked is None:
                return blocked(request)
            request, session_id = checked
        return observed(messages_key, request, execute(request), session_id, manual)

    async def awrap(scope, messages_key, request, execute):
        manual = manual_context(scope)
        session_id = None
        if middleware is not None and manual is None:
            checked = await check(request)
            if checked is None:
                return blocked(request)
            request, session_id = checked
        return observed(messages_key, request, await execute(request), session_id, manual)

    @functools.wraps(original)
    def initialize(self, *args, **kwargs):
        if kwargs.get("wrap_tool_call") is not None or kwargs.get("awrap_tool_call") is not None:
            return original(self, *args, **kwargs)
        scope = object()
        messages_key = kwargs.get("messages_key", "messages")
        wrapped_tool_call = functools.partial(wrap, scope, messages_key)
        wrapped_async_tool_call = functools.partial(awrap, scope, messages_key)
        original(self, *args, **{
            **kwargs, "wrap_tool_call": wrapped_tool_call,
            "awrap_tool_call": wrapped_async_tool_call,
        })
        self._agenticdome_auto_scope = scope
        self._agenticdome_canary_wrap_tool_call = wrapped_tool_call
        self._agenticdome_canary_awrap_tool_call = wrapped_async_tool_call

    initialize.__agenticdome_auto__ = True
    initialize.__agenticdome_langgraph_install__ = install
    install(surface)
    node.__init__ = initialize
    return None

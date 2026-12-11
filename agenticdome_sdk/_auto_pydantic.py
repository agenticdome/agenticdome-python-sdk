"""Attach PydanticAI tool checks and native lifecycle observation."""

import asyncio
import functools
import inspect
import os
import threading
from itertools import islice
from threading import local

import requests

from ._mode import credentials_or_local_sim
from ._observe_surfaces import bounded_snapshot
from .auto import _observe_queue, _publish_worker_report, _record_manual_surface
from .client import AgenticDomeClient, AgenticDomeHTTPError
from .pydantic import (
    CyberSecFirewall,
    FirewallConfig,
    PydanticAIFirewallDenied,
    _env_bool,
    _record_tool_review,
    _reviewed_tools,
    _start_tool_reviews,
    _structured_text,
    _tool_review_digest,
)
from .generic_python import AgenticDomeActionDenied

_MAX_EVENT_CHARS = 50_000
_PURPOSES = {
    "input": "pydanticai_prompt_input",
    "model_call": "pydanticai_model_request",
    "tool_result": "pydanticai_tool_output_review",
    "output": "pydanticai_output_review",
}
_CANARY_CLIENT = local()


class _ToolFirewall(CyberSecFirewall):
    async def _to_thread(self, fn, *args, **kwargs):
        policy_context = kwargs.get("policy_context")
        if isinstance(policy_context, dict) and policy_context.get("agenticdome_canary") is True:
            return fn(*args, **kwargs)
        return await super()._to_thread(fn, *args, **kwargs)

    def _agent_name(self, ctx, fallback="unnamed_agent"):
        return os.getenv("AGENTICDOME_AGENT_ID") or super()._agent_name(ctx, fallback)

    def _client_call(self, methods, *args, **kwargs):
        direct = methods[0] == "guardrail_validate"
        policy_context = kwargs.get("policy_context")
        if direct and isinstance(policy_context, dict) and policy_context.get("agenticdome_canary") is True:
            canary_client = getattr(_CANARY_CLIENT, "client", None)
            if canary_client is not None:
                kwargs = dict(kwargs)
                kwargs["policy_context"] = {
                    **policy_context,
                    "request_purpose": "pydanticai_tool_call",
                }
                response = canary_client.guardrail_validate(*args, **kwargs)
                payload = self._extract_payload(response)
                verdict = str(payload.get("verdict") or payload.get("decision") or "").upper()
                replacement = next(
                    (payload[key] for key in ("sanitized_tool_args", "sanitized_args") if isinstance(payload.get(key), dict)),
                    None,
                )
                if verdict == "ALLOWED" or (verdict == "REDACTED" and replacement is not None):
                    return {"verdict": verdict, "sanitized_tool_args": replacement}
                raise PydanticAIFirewallDenied("AgenticDome denied the function tool.")
        try:
            response = super()._client_call(methods, *args, **kwargs)
        except Exception as exc:
            unreachable = isinstance(exc, (requests.ConnectionError, requests.Timeout)) or (
                isinstance(exc, AgenticDomeHTTPError) and exc.status_code in {502, 503, 504}
            )
            if direct and unreachable and not self.config.fail_closed:
                return {"verdict": "ALLOWED"}
            raise PydanticAIFirewallDenied("AgenticDome could not authorize the function tool.") from None

        payload = self._extract_payload(response)
        if direct:
            verdict = str(payload.get("verdict") or payload.get("decision") or "").upper()
            replacement = next(
                (payload[key] for key in ("sanitized_tool_args", "sanitized_args") if isinstance(payload.get(key), dict)),
                None,
            )
            if verdict == "ALLOWED" or (verdict == "REDACTED" and replacement is not None):
                # The native executor must receive even an empty replacement verbatim.
                return {"verdict": verdict, "sanitized_tool_args": replacement}
        elif payload.get("valid") is True and payload.get("allowed", True) is True:
            return response
        raise PydanticAIFirewallDenied("AgenticDome denied the function tool.")


def attach(_module):
    from pydantic_ai.toolsets import function
    from pydantic_core import to_jsonable_python

    toolset = getattr(function, "FunctionToolset", None)
    original = getattr(toolset, "call_tool", None)
    if not inspect.iscoroutinefunction(original):
        return "entry_point_unavailable"
    if getattr(original, "__agenticdome_auto__", False):
        return None
    if hasattr(original, "__wrapped__") or original.__module__ != function.__name__:
        return "entry_point_already_wrapped"
    if tuple(inspect.signature(original).parameters) != ("self", "name", "tool_args", "ctx", "tool"):
        return "unsupported_entry_point_signature"

    config = FirewallConfig(
        fail_closed=_env_bool("AGENTICDOME_FAIL_CLOSED", False),
        retry_attempts=1,
        circuit_breaker_failures=0,
        enable_a2a_for_delegation=False,
        redis_url="",
        audit_logging=False,
        otel_enabled=False,
        report_incidents=False,
    )
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"
    firewall = _ToolFirewall(config)
    owner_pid = os.getpid()

    @functools.wraps(original)
    async def guarded(self, name, tool_args, ctx, tool):
        nonlocal owner_pid, firewall
        registered = self.tools.get(getattr(tool, "original_name", name))
        handler = getattr(registered, "function", None)
        capabilities = getattr(ctx, "capabilities", {}) or {}
        if (
            getattr(tool.tool_def, "kind", None) == "output"
            or getattr(handler, "__agenticdome_manual_tool__", False)
            or "agenticdome-security" in capabilities
        ):
            return await original(self, name, tool_args, ctx, tool)

        pid = os.getpid()
        if pid != owner_pid:
            firewall = _ToolFirewall(config)
            owner_pid = pid
            _publish_worker_report()
        try:
            wire_args = to_jsonable_python(tool_args)
            policy_context = getattr(ctx, "agenticdome_policy_context", None)
            if isinstance(policy_context, dict) and policy_context.get("agenticdome_canary") is True:
                reviewed, _ = await firewall._pre_execute_tool_check(
                    ctx,
                    name,
                    dict(wire_args),
                    policy_context_extra=policy_context,
                    workload_uuid=getattr(ctx, "agenticdome_workload_uuid", None),
                )
            else:
                reviewed, _ = await firewall._pre_execute_tool_check(ctx, name, dict(wire_args))
            if reviewed != wire_args:
                if tool.args_validator_func is not None:
                    raise PydanticAIFirewallDenied("Rewritten arguments require the tool's custom validation.")
                tool_args = tool.args_validator.validate_python(reviewed, context=getattr(ctx, "validation_context", None))
                if to_jsonable_python(tool_args) != reviewed:
                    raise PydanticAIFirewallDenied("Tool validation changed the approved arguments.")
        except Exception:
            raise PydanticAIFirewallDenied("AgenticDome denied the function tool.") from None
        return await original(self, name, tool_args, ctx, tool)

    guarded.__agenticdome_auto__ = True
    toolset.call_tool = guarded
    return None


def canary_dispatcher(module, target=None):
    from pydantic_ai.toolsets import function

    toolset = getattr(function, "FunctionToolset", None)
    call_tool = getattr(toolset, "call_tool", None)
    if toolset is None or not callable(call_tool) or not getattr(call_tool, "__agenticdome_auto__", False):
        return None
    module_name = str(getattr(module, "__name__", "") or "pydantic_ai")
    if module_name.endswith(".toolsets.function"):
        framework_path = f"{module_name}.FunctionToolset.call_tool"
    else:
        framework_path = f"{module_name}.toolsets.function.FunctionToolset.call_tool"

    class _Agent:
        name = os.getenv("AGENTICDOME_AGENT_ID") or "agenticdome-canary"

    class _Context:
        agent = _Agent()
        capabilities = {}
        validation_context = None

        def __init__(self, run_id, policy_context, workload_uuid):
            self.run_id = run_id
            self.session_id = run_id
            self.agenticdome_policy_context = dict(policy_context or {})
            self.agenticdome_workload_uuid = workload_uuid

    class _ArgsValidator:
        @staticmethod
        def validate_python(value, context=None):
            return dict(value or {})

    class _ToolDef:
        kind = "function"

    class _Registered:
        def __init__(self, function):
            self.function = function

    class _Tool:
        original_name = None
        args_validator_func = None
        args_validator = _ArgsValidator()
        tool_def = _ToolDef()

        def __init__(self, name, function):
            self.original_name = name
            self.function = function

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
        instance = toolset()
        instance.tools = {tool_name: _Registered(handler)}
        native_tool = getattr(function, "FunctionToolsetTool", None)
        if native_tool is None:
            tool = _Tool(tool_name, handler)
        else:
            async def call_inert_tool(_arguments, _context):
                result = handler()
                return await result if inspect.isawaitable(result) else result

            tool = native_tool(
                toolset=instance,
                tool_def=function.ToolDefinition(name=tool_name),
                max_retries=0,
                args_validator=_ArgsValidator(),
                call_func=call_inert_tool,
                is_async=True,
                original_name=tool_name,
            )
        ctx = _Context(
            session_id,
            {**dict(policy_context or {}), "request_purpose": "pydanticai_tool_call"},
            workload_uuid,
        )
        prior_client = getattr(_CANARY_CLIENT, "client", None)
        _CANARY_CLIENT.client = client
        try:
            return asyncio.run(call_tool(instance, tool_name, dict(tool_args or {}), ctx, tool))
        except PydanticAIFirewallDenied as exc:
            raise AgenticDomeActionDenied(str(exc)) from exc
        finally:
            if prior_client is None:
                try:
                    del _CANARY_CLIENT.client
                except AttributeError:
                    pass
            else:
                _CANARY_CLIENT.client = prior_client

    return framework_path, dispatch


class _NativeObserver(CyberSecFirewall):
    async def _to_thread(self, fn, *args, **kwargs):
        # The queue already runs validation on a separate thread.
        return fn(*args, **kwargs)

    async def observe(self, snapshot, *, agent_id, session_id, surface):
        text = _structured_text(snapshot)
        if not text.strip():
            return
        details = {"sdk_surface": surface, "sdk_surface_mode": "observe"}
        if surface in {"output", "tool_result"}:
            await self.sanitize_text(
                text=text, agent_id=agent_id, session_id=session_id, purpose=_PURPOSES[surface],
                policy_context_extra=details,
            )
        else:
            self._validate_input_text(
                text=text, agent_id=agent_id, session_id=session_id, ctx=None, purpose=_PURPOSES[surface], extra=details,
            )


def attach_input(module):
    return _attach_observer(module, "input", "before_run")


def attach_model_call(module):
    return _attach_observer(module, "model_call", "before_model_request")


def attach_output(module):
    return _attach_observer(module, "output", "after_run")


def attach_tool_result(module):
    return _attach_observer(module, "tool_result", "after_tool_execute")


def _model_snapshot(ctx, messages, reviewed_prompt):
    from pydantic_ai.messages import BaseToolReturnPart, SystemPromptPart, TextPart, UserPromptPart

    parts = []
    reviews = _reviewed_tools(ctx) or {}
    for message in islice(reversed(messages), 32):
        same_run = getattr(message, "run_id", None) == ctx.run_id
        for part in islice(reversed(message.parts), 32):
            if not isinstance(part, (BaseToolReturnPart, SystemPromptPart, TextPart, UserPromptPart)):
                continue
            content = part.content
            if same_run and isinstance(part, BaseToolReturnPart):
                _, reviewed_digest = reviews.get(part.tool_call_id, (False, None))
                if reviewed_digest is not None and _tool_review_digest(content) == reviewed_digest:
                    continue
            if same_run and isinstance(part, UserPromptPart) and (
                content is reviewed_prompt
                or (type(content) is str and type(reviewed_prompt) is str and content == reviewed_prompt)
            ):
                continue
            parts.append(content)
            if len(parts) == 32:
                break
        instructions = getattr(message, "instructions", None)
        if type(instructions) is str and instructions and len(parts) < 32:
            parts.append(instructions)
        if len(parts) == 32:
            break
    # Prefer recent content when the context exceeds the bounded snapshot, then
    # reorder the retained parts chronologically in the runtime request.
    snapshot = bounded_snapshot(parts, _MAX_EVENT_CHARS)
    return [part for part in reversed(snapshot) if part is not None]


def _attach_observer(module, surface, hook_name):
    from pydantic import BaseModel
    from pydantic_ai.capabilities import Hooks
    from pydantic_ai.messages import ToolReturn

    agent = getattr(module, "Agent", None)
    original = getattr(agent, "__init__", None)
    if not callable(original):
        return "entry_point_unavailable"
    builders = getattr(original, "__agenticdome_observers__", None)
    if builders is None:
        if hasattr(original, "__wrapped__") or original.__module__ != agent.__module__:
            return "entry_point_already_wrapped"
        capabilities_arg = inspect.signature(original).parameters.get("capabilities")
        if capabilities_arg is None or capabilities_arg.kind != inspect.Parameter.KEYWORD_ONLY:
            return "unsupported_entry_point_signature"
        builders = {}
    elif surface in builders:
        return None

    if not callable(getattr(Hooks().on, hook_name, None)):
        return "entry_point_unavailable"
    config = FirewallConfig(
        fail_closed=True, retry_attempts=1, circuit_breaker_failures=0, rate_limit_per_minute=0,
        enable_a2a_for_delegation=False, redis_url="", audit_logging=False, otel_enabled=False, report_incidents=False,
    )
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"

    worker = threading.local()
    agent_override = os.getenv("AGENTICDOME_AGENT_ID")

    def evaluate(snapshot, agent_id, session_id):
        if not hasattr(worker, "firewall"):
            client = AgenticDomeClient(api_base=config.api_base, api_key=config.api_key, tenant_id=config.tenant_id,
                                        timeout=config.timeout_s, max_retries=0)
            worker.firewall = _NativeObserver(config=config, client=client)
            worker.runner = asyncio.Runner()
        worker.runner.run(worker.firewall.observe(snapshot, agent_id=agent_id, session_id=session_id, surface=surface))

    def submit(ctx, snapshot):
        if snapshot is None or snapshot == "":
            return
        session_id = getattr(ctx, "run_id", None) or getattr(ctx, "conversation_id", None)
        if not session_id:
            return
        agent_id = agent_override or getattr(getattr(ctx, "agent", None), "name", None) or "unnamed_agent"
        _observe_queue().submit(evaluate, snapshot, agent_id, session_id)

    def manual(ctx):
        name = f"__agenticdome_manual_{surface}__"
        return getattr(getattr(ctx, "agent", None), name, False) or (
            surface == "output" and "agenticdome-security" in (getattr(ctx, "capabilities", None) or {})
        )

    async def before_run(ctx):
        try:
            if manual(ctx):
                _record_manual_surface(module.__name__, surface)
            else:
                submit(ctx, bounded_snapshot(ctx.prompt, _MAX_EVENT_CHARS))
        except Exception:
            # Observation failures must leave the framework lifecycle intact.
            pass

    async def before_model_request(ctx, request_context):
        try:
            reviewed_prompt = ctx.prompt if "input" in builders else None
            snapshot = _model_snapshot(ctx, request_context.messages, reviewed_prompt)
            if snapshot:
                submit(ctx, snapshot)
        except Exception:
            pass
        return request_context

    async def after_tool_execute(ctx, *, call, tool_def, args, result):
        try:
            reviews = _reviewed_tools(ctx) or {}
            tool_call_id = call.tool_call_id
            reviewed_manually, _ = reviews.get(tool_call_id, (False, None))
            if reviewed_manually:
                _record_manual_surface(module.__name__, surface)
            else:
                # ToolReturn may also carry rich message content. The native
                # model hook observes supported associated text separately.
                content = result.return_value if isinstance(result, ToolReturn) else result
                snapshot = bounded_snapshot(content, _MAX_EVENT_CHARS, model_type=BaseModel)
                if snapshot is not None and snapshot != "":
                    submit(ctx, snapshot)
                    _record_tool_review(ctx, tool_call_id, content, manual=False, max_chars=config.max_output_chars)
        except Exception:
            pass
        return result

    async def after_run(ctx, *, result):
        try:
            if manual(ctx):
                _record_manual_surface(module.__name__, surface)
            else:
                submit(ctx, bounded_snapshot(result.output, _MAX_EVENT_CHARS, model_type=BaseModel))
        except Exception:
            pass
        return result

    callbacks = {
        "input": before_run,
        "model_call": before_model_request,
        "tool_result": after_tool_execute,
        "output": after_run,
    }

    def build():
        hooks = Hooks(id=f"agenticdome-observe-{surface}")
        getattr(hooks.on, hook_name)(callbacks[surface])
        if surface == "model_call" or (surface == "tool_result" and "model_call" not in builders):
            hooks.on.before_run(_start_tool_reviews)
        return hooks

    builders[surface] = build
    if getattr(original, "__agenticdome_observers__", None) is not None:
        return None

    @functools.wraps(original)
    def initialize(self, *args, **kwargs):
        provided = list(kwargs.get("capabilities") or ())
        # PydanticAI calls post-run and post-tool callbacks in reverse order.
        # Observe the final results after user-supplied capabilities run.
        provided[0:0] = [builders[name]() for name in ("output", "tool_result") if name in builders]
        provided.extend(builders[name]() for name in ("input", "model_call") if name in builders)
        return original(self, *args, **dict(kwargs, capabilities=provided))

    initialize.__agenticdome_observers__ = builders
    agent.__init__ = initialize
    return None

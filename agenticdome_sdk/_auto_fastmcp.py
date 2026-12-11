"""Authorize the validated arguments at a Python FastMCP tool handler."""

import asyncio
import functools
import inspect
import json
import os
import uuid
from dataclasses import replace
from types import SimpleNamespace
from threading import local

import requests
from pydantic_core import to_jsonable_python

from ._mode import credentials_or_local_sim
from ._observe_surfaces import bounded_snapshot
from .auto import _observe_queue, _publish_worker_report
from .client import AgenticDomeClient, AgenticDomeHTTPError
from .mcp_host import AgenticDomeMCPHostFirewall, MCPToolBlocked, _env_bool, load_config

_DENIED = "AgenticDome denied the FastMCP tool call."


def _wire(arguments):
    return json.dumps(to_jsonable_python(arguments), sort_keys=True, separators=(",", ":"), allow_nan=False)


def _firewall(config):
    client = AgenticDomeClient(api_base=config.api_base, api_key=config.api_key, tenant_id=config.tenant_id,
                             timeout=config.timeout_s, max_retries=0)
    for adapter in set(client.session.adapters.values()):
        adapter.max_retries = adapter.max_retries.new(raise_on_status=False)
    return AgenticDomeMCPHostFirewall(config=config, client=client)


class _CanaryFastMCPFirewall(AgenticDomeMCPHostFirewall):
    async def _to_thread(self, fn, *args, **kwargs):
        return fn(*args, **kwargs)


def _runtime_context(context, pid):
    canary = getattr(context, "_agenticdome_canary", None)
    if isinstance(canary, dict):
        return {
            "session_id": str(canary.get("session_id") or f"mcp-server-{uuid.uuid4()}"),
            "mcp_method": "tools/call",
            "extra_policy_context": dict(canary.get("policy_context") or {}),
            "workload_uuid": canary.get("workload_uuid"),
        }
    try:
        request = context.request_context if context is not None else None
    except ValueError:
        request = None
    if request is None:
        return {"session_id": f"mcp-server-{uuid.uuid4()}", "mcp_method": "tools/call"}
    session = request.session
    identity = getattr(session, "_agenticdome_server_session", None)
    if identity is None or identity[0] != pid:
        identity = pid, f"mcp-server-{uuid.uuid4()}"
        try:
            session._agenticdome_server_session = identity
        except AttributeError:
            pass
    return {"session_id": identity[1], "mcp_method": "tools/call", "jsonrpc_request_id": str(request.request_id)}


def attach(module):
    return _attach(module, "tool_call")


def attach_tool_result(module):
    return _attach(module, "tool_result")


def _result_observer(config):
    worker = local()
    max_chars = min(config.max_output_chars, 50_000) if config.max_output_chars > 0 else 50_000

    def firewall():
        if not hasattr(worker, "firewall"):
            worker.firewall = _firewall(replace(config, audit_logging=False, report_incidents=False))
        return worker.firewall

    def evaluate(payload, context):
        firewall().observe_mcp_result(tool_output=payload, context=context)

    def enqueue(result, context, tool_name):
        try:
            serializable = to_jsonable_python(result)
        except Exception:
            serializable = str(result)
        snapshot = bounded_snapshot({"tool_name": tool_name, "result": serializable}, max_chars)
        if snapshot is None:
            return
        extra = {
            "tool_name": tool_name[:256] if type(tool_name) is str else None,
            "mcp_method": "tools/call",
            "sdk_surface": "tool_result",
            "sdk_surface_mode": "observe",
        }
        _observe_queue().submit(evaluate, snapshot, {**context, "extra_policy_context": extra})

    _observe_queue()
    return enqueue


def _attach(module, surface):
    tool_type = getattr(module, "Tool", None)
    run = getattr(tool_type, "run", None)
    if not inspect.iscoroutinefunction(run) or not callable(getattr(tool_type, "model_copy", None)):
        return "entry_point_unavailable"
    install = getattr(run, "__agenticdome_fastmcp_install__", None)
    if install is not None:
        return install(surface)
    if getattr(run, "__agenticdome_auto__", False):
        return None
    if hasattr(run, "__wrapped__") or run.__module__ != module.__name__:
        return "entry_point_already_wrapped"
    if tuple(inspect.signature(run).parameters) != ("self", "arguments", "context", "convert_result"):
        return "unsupported_entry_point_signature"

    config = replace(load_config(), fail_closed=True, redis_url="", audit_logging=False, report_incidents=False)
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"
    fail_closed = _env_bool("AGENTICDOME_FAIL_CLOSED", False)
    runtime = None
    check_call = False
    observe_result = None
    owner_pid = os.getpid()

    def install(surface):
        nonlocal runtime, check_call, observe_result
        if surface == "tool_call":
            if runtime is None:
                runtime = _firewall(config)
            check_call = True
            return None
        if surface == "tool_result":
            if observe_result is None:
                observe_result = _result_observer(config)
            return None
        return "surface_unavailable"

    @functools.wraps(run)
    async def guarded_run(self, arguments, context=None, convert_result=False):
        nonlocal runtime, owner_pid
        if getattr(self.fn, "__agenticdome_guarded_executor__", False):
            return await run(self, arguments, context, convert_result)

        pid = os.getpid()
        if pid != owner_pid:
            if check_call:
                runtime = _firewall(config)
            owner_pid = pid
            _publish_worker_report()

        async def authorize_and_invoke(**validated):
            declared = dict(validated)
            if self.context_kwarg is not None and declared.get(self.context_kwarg) is context:
                declared.pop(self.context_kwarg, None)
            try:
                wire = json.loads(_wire(declared))
                if runtime._strip_internal_args(wire) != wire:
                    raise MCPToolBlocked(_DENIED)
                active_runtime = runtime
                canary = getattr(context, "_agenticdome_canary", None)
                if isinstance(canary, dict) and canary.get("client") is not None:
                    active_runtime = _CanaryFastMCPFirewall(config=config, client=canary["client"], token_store=None)
                decision = await active_runtime.authorize_mcp_tool_call(tool_name=self.name, tool_args=wire,
                                                                        context=_runtime_context(context, pid))
            except MCPToolBlocked as exc:
                cause = exc.__cause__
                unavailable = (
                    isinstance(cause, AgenticDomeHTTPError) and cause.status_code in {502, 503, 504}
                    or isinstance(cause, (requests.ConnectionError, requests.Timeout))
                    and not isinstance(cause, requests.exceptions.SSLError)
                )
                if fail_closed or not unavailable:
                    raise MCPToolBlocked(_DENIED) from None
                decision = {"verdict": "ALLOWED"}
            except (TypeError, ValueError):
                raise MCPToolBlocked(_DENIED) from None

            verdict = runtime._verdict(decision)
            reviewed = runtime._sanitized_args(decision, explicit_only=True)
            if verdict != "ALLOWED" and not (verdict == "REDACTED" and reviewed is not None):
                raise MCPToolBlocked(_DENIED)
            if reviewed is not None:
                try:
                    shape = self.fn_metadata.arg_model.model_validate(reviewed).model_dump_one_level()
                    if _wire(shape) != _wire(reviewed):
                        raise MCPToolBlocked(_DENIED)
                except (TypeError, ValueError):
                    raise MCPToolBlocked(_DENIED) from None
                if self.context_kwarg is not None:
                    shape[self.context_kwarg] = context
                validated = shape
            if self.is_async:
                return await self.fn(**validated)
            return self.fn(**validated)

        # The native runner still owns argument validation, context injection,
        # error conversion and output validation. Preserve the registered tool.
        guarded = self.model_copy(update={"fn": authorize_and_invoke if check_call else self.fn, "is_async": True if check_call else self.is_async})
        result = await run(guarded, arguments, context, convert_result)
        if observe_result is not None:
            try:
                observe_result(result, _runtime_context(context, pid), self.name)
            except Exception:
                pass
        return result

    status = install(surface)
    if status is not None:
        return status
    guarded_run.__agenticdome_auto__ = True
    guarded_run.__agenticdome_fastmcp_install__ = install
    tool_type.run = guarded_run
    return None


def canary_dispatcher(module, target=None):
    tool_type = getattr(module, "Tool", None)
    run = getattr(tool_type, "run", None)
    if tool_type is None or not callable(run) or not getattr(run, "__agenticdome_auto__", False):
        return None
    framework_path = f"{module.__name__}.Tool.run"

    class _Metadata:
        async def call_fn_with_arg_validation(self, fn, is_async, arguments, context):
            value = fn(**dict(arguments or {}))
            if inspect.isawaitable(value):
                return await value
            return value

        def convert_result(self, result):
            return result

    def _copy_tool(tool, *, update=None):
        copied = tool_type.__new__(tool_type)
        copied.__dict__.update(vars(tool))
        for key, value in dict(update or {}).items():
            setattr(copied, key, value)
        copied.model_copy = lambda *, update=None: _copy_tool(copied, update=update)
        return copied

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
        del agent_id, request_purpose
        tool = tool_type.__new__(tool_type)
        tool.name = tool_name
        tool.fn = lambda **_kwargs: handler()
        tool.is_async = False
        tool.context_kwarg = None
        tool.fn_metadata = _Metadata()
        tool.model_copy = lambda *, update=None: _copy_tool(tool, update=update)
        context = SimpleNamespace(
            _agenticdome_canary={
                "client": client,
                "session_id": session_id,
                "policy_context": {**dict(policy_context or {}), "request_purpose": "fastmcp_tool_call"},
                "workload_uuid": workload_uuid,
            },
        )
        try:
            return asyncio.run(run(tool, dict(tool_args or {}), context, False))
        except MCPToolBlocked as exc:
            from .generic_python import AgenticDomeActionDenied

            raise AgenticDomeActionDenied(str(exc)) from exc

    return framework_path, dispatch

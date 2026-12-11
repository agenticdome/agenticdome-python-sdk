"""Use the SDK's MCP action policy at the native outbound tool boundary."""

import functools
import inspect
import os
import uuid
from dataclasses import replace
from threading import local

import requests

from . import mcp_host
from .canary import CANARY_TOOL_NAME
from ._mode import credentials_or_local_sim
from ._observe_surfaces import bounded_snapshot
from .auto import _observe_queue, _publish_worker_report, _record_manual_surface
from .client import AgenticDomeClient, AgenticDomeHTTPError
from .mcp_host import AgenticDomeMCPHostFirewall, MCPToolBlocked, _env_bool, _manual_tool_call, load_config


_CANARY_SESSION_MARKER = object()


class _CanaryMCPHostFirewall(AgenticDomeMCPHostFirewall):
    async def _to_thread(self, fn, *args, **kwargs):
        return fn(*args, **kwargs)


def attach(module):
    return _attach(module, "tool_call")


def attach_tool_result(module):
    return _attach(module, "tool_result")


def _result_observer(result_type, config):
    from pydantic import BaseModel

    worker = local()
    max_chars = min(config.max_output_chars, 50_000) if config.max_output_chars > 0 else 50_000

    def evaluate(payload, context):
        if not hasattr(worker, "firewall"):
            client = AgenticDomeClient(
                api_base=config.api_base, api_key=config.api_key, tenant_id=config.tenant_id,
                timeout=config.timeout_s, max_retries=0,
            )
            worker.firewall = AgenticDomeMCPHostFirewall(config, client=client)
        worker.firewall.observe_mcp_result(tool_output=payload, context=context)

    def enqueue(result, context, tool_name):
        if type(result) is result_type:
            payload = bounded_snapshot(
                {"isError": result.isError, "content": result.content, "structuredContent": result.structuredContent},
                max_chars,
                model_type=BaseModel,
            )
            context = {
                **context,
                "extra_policy_context": {
                    "tool_name": tool_name[:256] if type(tool_name) is str else None,
                    "mcp_method": "tools/call",
                    "sdk_surface": "tool_result", "sdk_surface_mode": "observe",
                },
            }
            _observe_queue().submit(evaluate, payload, context)

    _observe_queue()
    return enqueue


def _attach(module, surface):
    session_class = getattr(module, "ClientSession", None)
    original = getattr(session_class, "call_tool", None)
    if not inspect.iscoroutinefunction(original):
        return "entry_point_unavailable"
    install = getattr(original, "__agenticdome_mcp_install__", None)
    if install is not None:
        return install(surface)
    if hasattr(original, "__wrapped__") or getattr(original, "__module__", None) != module.__name__:
        return "entry_point_already_wrapped"

    signature = inspect.signature(original)
    if not {"self", "name", "arguments"}.issubset(signature.parameters):
        return "unsupported_entry_point_signature"

    config = load_config()
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"

    fail_closed = _env_bool("AGENTICDOME_FAIL_CLOSED", False)
    # Only the automatic wrapper handles transport fallback. It does not use delegated tokens.
    config = replace(config, fail_closed=True, redis_url="")
    runtime = None
    owner_pid = os.getpid()
    check_call = False
    observe_result = None

    def install(surface):
        nonlocal check_call, observe_result, runtime
        if surface == "tool_call" and not check_call:
            runtime = AgenticDomeMCPHostFirewall(config)
            check_call = True
        if surface == "tool_result" and observe_result is None:
            result_type = getattr(getattr(module, "types", None), "CallToolResult", None)
            if not isinstance(result_type, type):
                return "result_type_unavailable"
            observe_result = _result_observer(result_type, replace(config, audit_logging=False, report_incidents=False))
        return None

    @functools.wraps(original)
    async def guarded(*args, **kwargs):
        nonlocal runtime, owner_pid
        bound = signature.bind(*args, **kwargs)
        session = bound.arguments["self"]
        name = bound.arguments["name"]
        arguments = bound.arguments.get("arguments")
        canary_context = getattr(session, "_agenticdome_canary", None)
        if (
            not isinstance(canary_context, dict)
            or name != CANARY_TOOL_NAME
            or canary_context.get("marker") is not _CANARY_SESSION_MARKER
        ):
            canary_context = None
        else:
            canary_handler = getattr(session, "_agenticdome_canary_handler", None)
            if not check_call or not callable(canary_handler) or canary_context.get("client") is None:
                raise MCPToolBlocked("AgenticDome MCP canary requires an authorized local tool check.")
        manual_call = _manual_tool_call.get() if canary_context is None else None
        if manual_call is not None and not manual_call.consume(name, arguments or {}):
            manual_call = None
        manual_admission = manual_call is not None and manual_call.authorized

        pid = os.getpid()
        if owner_pid != pid:
            if check_call:
                runtime = AgenticDomeMCPHostFirewall(config)
            owner_pid = pid
            _publish_worker_report()
        session_identity = getattr(session, "_agenticdome_session_identity", None)
        if session_identity is None or session_identity[0] != pid:
            session_identity = (pid, f"mcp-{uuid.uuid4()}")
            session._agenticdome_session_identity = session_identity
        context = {"session_id": session_identity[1], "mcp_method": "tools/call"}
        if canary_context is not None:
            context.update({
                "session_id": str(canary_context.get("session_id") or session_identity[1]),
                "extra_policy_context": dict(canary_context.get("policy_context") or {}),
                "workload_uuid": canary_context.get("workload_uuid"),
            })

        if check_call and manual_admission:
            _record_manual_surface(module.__name__, "tool_call")
        elif check_call:
            if arguments is not None and not isinstance(arguments, dict):
                raise TypeError("MCP tool arguments must be a dictionary")
            try:
                active_runtime = runtime
                if canary_context is not None:
                    canary_client = canary_context["client"]
                    active_runtime = _CanaryMCPHostFirewall(config=config, client=canary_client, token_store=None)
                decision = await active_runtime.authorize_mcp_tool_call(tool_name=name, tool_args=arguments or {}, context=context)
            except MCPToolBlocked as error:
                cause = error.__cause__
                unreachable = isinstance(cause, (requests.ConnectionError, requests.Timeout)) or (
                    isinstance(cause, AgenticDomeHTTPError) and cause.status_code in {502, 503, 504}
                )
                if canary_context is not None or fail_closed or not unreachable:
                    raise MCPToolBlocked("AgenticDome could not authorize the MCP tool call.") from None
            else:
                verdict = runtime._verdict(decision)
                sanitized = runtime._sanitized_args(decision, explicit_only=True)
                if verdict != "ALLOWED" and not (verdict == "REDACTED" and sanitized is not None):
                    raise MCPToolBlocked("AgenticDome denied the MCP tool call.")
                if sanitized is not None:
                    bound.arguments["arguments"] = sanitized
                    args, kwargs = bound.args, bound.kwargs

        if canary_context is not None:
            # The reserved startup canary has a local handler and no upstream transport.
            return canary_handler()
        result = await original(*args, **kwargs)
        if observe_result is not None:
            try:
                if manual_call is not None and manual_call.reviews_result:
                    _record_manual_surface(module.__name__, "tool_result")
                else:
                    if manual_admission:
                        context["session_id"] = manual_call.session_id or session_identity[1]
                        context["host_id"] = manual_call.host_id
                    observe_result(result, context, name)
            except Exception:
                # Observation must preserve the native result even if enqueueing fails.
                pass
        return result

    status = install(surface)
    if status is None:
        guarded.__agenticdome_auto__ = True
        guarded.__agenticdome_mcp_install__ = install
        session_class.call_tool = guarded
        mcp_host._native_client_attached = True
    return status


def canary_dispatcher(module, target=None):
    session_class = getattr(module, "ClientSession", None)
    call_tool = getattr(session_class, "call_tool", None)
    if session_class is None or not callable(call_tool) or not getattr(call_tool, "__agenticdome_auto__", False):
        return None
    framework_path = f"{module.__name__}.ClientSession.call_tool"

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
        if tool_name != CANARY_TOOL_NAME:
            raise ValueError("The MCP canary dispatcher only accepts the reserved canary tool.")
        session = session_class.__new__(session_class)
        session._agenticdome_canary = {
            "marker": _CANARY_SESSION_MARKER,
            "client": client,
            "policy_context": {**dict(policy_context or {}), "request_purpose": "mcp_tool_call"},
            "session_id": session_id,
            "workload_uuid": workload_uuid,
        }
        session._agenticdome_canary_handler = handler

        async def run():
            try:
                return await call_tool(session, tool_name, dict(tool_args or {}))
            except MCPToolBlocked as exc:
                from .generic_python import AgenticDomeActionDenied

                raise AgenticDomeActionDenied("AgenticDome blocked MCP canary tool") from exc

        try:
            import asyncio

            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(run())
        raise RuntimeError("MCP canary dispatcher requires a synchronous startup context")

    return framework_path, dispatch

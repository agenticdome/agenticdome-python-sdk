"""Authorize ADK FunctionTool invocations after native argument validation."""

import asyncio
import functools
import hashlib
import inspect
import json
import os
from contextvars import ContextVar
from dataclasses import replace
from itertools import islice
from threading import local

import requests
from pydantic_core import to_jsonable_python

from ._mode import credentials_or_local_sim
from ._observe_surfaces import bounded_snapshot
from .auto import _observe_queue, _publish_worker_report, _record_manual_surface
from .client import AgenticDomeClient, AgenticDomeHTTPError
from .generic_python import AgenticDomeActionDenied
from .google_adk import (
    AgenticDomeGoogleADKFirewall,
    GoogleADKDenied,
    _canary_guardrail_validate,
    _env_bool,
    load_config,
)

_scope = ContextVar("agenticdome_adk_function_call", default=None)
_admission_attr = "_agenticdome_adk_admission"
_canary_policy_attr = "_agenticdome_canary_policy_context"
_canary_workload_attr = "_agenticdome_canary_workload_uuid"
_denied = "AgenticDome denied the Google ADK function tool."
_CANARY_CLIENT = local()


def _json(value):
    return json.dumps(to_jsonable_python(value), sort_keys=True, separators=(",", ":"), allow_nan=False)


def _manual_admission(firewall, tool, context, args):
    call_id = getattr(context, "function_call_id", None)
    if not call_id:
        return None
    config = firewall.config
    approved = [
        config.api_base, config.tenant_id, config.api_key, config.platform, config.default_tool_platform,
        firewall._agent_id(context), firewall._session_id(context), firewall._identity_context(context),
        tool.name, args,
    ]
    return (id(tool), id(tool.func), call_id, hashlib.sha256(_json(approved).encode()).digest())


def record_manual_admission(firewall, tool, context, args, decision):
    """Record an explicit manual callback verdict for this exact native call."""
    if not isinstance(args, dict) or not getattr(getattr(tool, "_invoke_callable", None), "__agenticdome_auto__", False):
        return
    view = firewall._decision_view(decision)
    verdict = str(view.get("verdict") or view.get("decision") or "").upper()
    if firewall._is_blocked(decision) or verdict not in {"ALLOWED", "REDACTED"}:
        return
    if verdict == "REDACTED" and firewall._sanitized_args(decision) is None:
        return
    try:
        setattr(context, _admission_attr, _manual_admission(firewall, tool, context, args))
    except (AttributeError, TypeError, ValueError):
        # If a context cannot hold a receipt, the native hook reviews the call.
        pass


def _wire_arguments(tool, args, context):
    fields = dict(args)
    if tool._spec.has_signature:
        signature = tool._spec.signature
        bound = signature.bind(**args)
        bound.apply_defaults()
        for name, parameter in signature.parameters.items():
            if parameter.kind is inspect.Parameter.VAR_KEYWORD:
                fields.update(bound.arguments[name])
            elif parameter.kind is not inspect.Parameter.VAR_POSITIONAL:
                fields[name] = bound.arguments[name]
    # Exclude only the values injected by the framework, never caller input.
    if context is not None and fields.get(tool._context_param_name) is context:
        fields.pop(tool._context_param_name, None)
    active = getattr(getattr(context, "_invocation_context", None), "active_streaming_tools", None) or {}
    stream = getattr(active.get(tool.name), "stream", None)
    if stream is not None and fields.get("input_stream") is stream:
        fields.pop("input_stream")
    return json.loads(_json(fields))


class _Firewall(AgenticDomeGoogleADKFirewall):
    def __init__(self, config):
        client = AgenticDomeClient(
            api_base=config.api_base, api_key=config.api_key, tenant_id=config.tenant_id,
            timeout=config.timeout_s, max_retries=0,
        )
        for adapter in set(client.session.adapters.values()):
            # Preserve the HTTP status for the fail-mode check even with no retries.
            adapter.max_retries = adapter.max_retries.new(raise_on_status=False)
        super().__init__(config=config, client=client)

    async def _to_thread(self, fn, *args, **kwargs):
        policy_context = kwargs.get("policy_context")
        if isinstance(policy_context, dict) and policy_context.get("agenticdome_canary") is True:
            return fn(*args, **kwargs)
        return await super()._to_thread(fn, *args, **kwargs)

    async def _client_call(self, fn, *args, **kwargs):
        policy_context = kwargs.get("policy_context")
        if (
            getattr(fn, "__name__", "") == "guardrail_validate"
            and isinstance(policy_context, dict)
            and policy_context.get("agenticdome_canary") is True
        ):
            canary_client = getattr(_CANARY_CLIENT, "client", None)
            if canary_client is not None:
                kwargs = dict(kwargs)
                kwargs["policy_context"] = {
                    **policy_context,
                    "request_purpose": "google_adk_tool_call",
                }
                decision = _canary_guardrail_validate(canary_client, *args, **kwargs)
                view = self._decision_view(decision)
                verdict = str(view.get("verdict") or view.get("decision") or "").upper()
                if verdict == "ALLOWED" or (
                    verdict == "REDACTED" and self._sanitized_args(decision) is not None
                ):
                    return decision
                raise GoogleADKDenied(_denied)
        try:
            decision = await super()._client_call(fn, *args, **kwargs)
        except (requests.ConnectionError, requests.Timeout, AgenticDomeHTTPError) as exc:
            unavailable = (
                isinstance(exc, AgenticDomeHTTPError) and exc.status_code in {502, 503, 504}
                or isinstance(exc, (requests.ConnectionError, requests.Timeout))
                and not isinstance(exc, requests.exceptions.SSLError)
            )
            if unavailable and not self.config.fail_closed:
                return {"verdict": "ALLOWED"}
            raise
        view = self._decision_view(decision)
        verdict = str(view.get("verdict") or view.get("decision") or "").upper()
        if self._is_blocked(decision) or verdict not in {"ALLOWED", "REDACTED"} or (
            verdict == "REDACTED" and self._sanitized_args(decision) is None
        ):
            raise GoogleADKDenied(_denied)
        return decision

    async def _handle_error(self, exc, context):
        raise GoogleADKDenied(_denied) from None


def _snapshot_model_request(request, types, limit):
    def native_parts(content, role):
        if type(content) is str:
            yield {"role": role, "text": content}
            return
        parts = content.parts if type(content) is types.Content else (content,)
        for part in islice(parts or (), 64):
            # Structured tool results need a verified reuse receipt before
            # they can join model observation without repeating a prior review.
            if type(part) is types.Part and part.text:
                yield {"role": role, "text": part.text}

    def model_parts():
        instruction = getattr(request.config, "system_instruction", None)
        instructions = instruction if type(instruction) is list else (instruction,)
        for item in islice(instructions, 32):
            yield from native_parts(item, "system")
        for content in islice(request.contents or (), 32):
            if type(content) is types.Content:
                yield from native_parts(content, content.role)

    return bounded_snapshot(list(islice(model_parts(), 64)), limit)


class _ModelObserver(AgenticDomeGoogleADKFirewall):
    async def _to_thread(self, fn, *args, **kwargs):
        return fn(*args, **kwargs)

    async def observe(self, snapshot, agent_id, session_id, identity):
        context = self._policy_context(
            agent_id=agent_id, session_id=session_id, request_purpose="google_adk.before_model",
            extra={**identity, "sdk_surface": "model_call", "sdk_surface_mode": "observe"},
        )
        decision = await self._validate_model_text(
            text=_json(snapshot), agent_id=agent_id, session_id=session_id, policy_context=context,
        )
        view = self._decision_view(decision)
        if str(view.get("verdict") or view.get("decision") or "").upper() not in {
            "ALLOWED", "BLOCKED", "REDACTED", "APPROVAL_REQUIRED",
        }:
            raise ValueError("Invalid ADK model observation verdict")


class _LifecycleObserver(AgenticDomeGoogleADKFirewall):
    async def _to_thread(self, fn, *args, **kwargs):
        return fn(*args, **kwargs)

    async def observe(self, surface, snapshot, agent_id, session_id, identity):
        context = self._policy_context(
            agent_id=agent_id,
            session_id=session_id,
            request_purpose=f"google_adk.agent_{surface}",
            extra={**identity, "sdk_surface": surface, "sdk_surface_mode": "observe"},
        )
        if surface == "input":
            decision = await self._validate_model_text(
                text=snapshot, agent_id=agent_id, session_id=session_id, policy_context=context,
            )
        else:
            decision = await self._client_call(
                self.client.mesh_validate,
                text=self._bounded_text(snapshot, limit=self.config.max_output_chars, label="GOOGLE ADK OUTPUT"),
                agent_id=agent_id,
                direction="output",
                session_id=session_id,
                platform=self.config.platform,
                redact_pii=self.config.redact_pii,
                redact_secrets=self.config.redact_secrets,
                block_on_sensitive_output=False,
                policy_context=context,
            )
        view = self._decision_view(decision)
        if str(view.get("verdict") or view.get("decision") or "").upper() not in {
            "ALLOWED", "BLOCKED", "REDACTED", "APPROVAL_REQUIRED",
        }:
            raise ValueError("Invalid ADK lifecycle observation verdict")


class _ToolResultObserver(AgenticDomeGoogleADKFirewall):
    async def _to_thread(self, fn, *args, **kwargs):
        return fn(*args, **kwargs)

    async def observe(self, snapshot, tool_name, agent_id, session_id, identity):
        decision = await self._client_call(
            self.client.mesh_validate,
            text=self._bounded_text(
                self._serialize_for_review(snapshot),
                limit=self.config.max_output_chars,
                label="GOOGLE ADK TOOL RESULT",
            ),
            agent_id=agent_id,
            direction="tool_result",
            session_id=session_id,
            platform=self.config.platform,
            redact_pii=self.config.redact_pii,
            redact_secrets=self.config.redact_secrets,
            block_on_sensitive_output=False,
            policy_context=self._policy_context(
                agent_id=agent_id,
                session_id=session_id,
                request_purpose="google_adk.after_tool",
                extra={**identity, "sdk_surface": "tool_result", "sdk_surface_mode": "observe", "tool_name": tool_name},
            ),
        )
        view = self._decision_view(decision)
        if str(view.get("verdict") or view.get("decision") or "").upper() not in {
            "ALLOWED", "BLOCKED", "REDACTED", "APPROVAL_REQUIRED",
        }:
            raise ValueError("Invalid ADK tool-result observation verdict")


def _context_text(firewall, value, limit):
    if value is None:
        return ""
    text = firewall.extract_text(value)
    if not text:
        text = str(bounded_snapshot(value, limit))
    return firewall._bounded_text(str(text), limit=limit, label="GOOGLE ADK LIFECYCLE")


def _agent_session_id(firewall, callback_context):
    session_id = getattr(getattr(callback_context, "session", None), "id", None)
    return session_id or firewall._session_id(callback_context)


def _attach_lifecycle(module, surface, property_name, manual_methods):
    agent_class = getattr(module, "LlmAgent", None)
    callbacks = getattr(agent_class, property_name, None)
    original = callbacks.fget if isinstance(callbacks, property) else None
    if getattr(original, "__agenticdome_auto__", False):
        return None
    if original is None or original.__module__ not in {module.__name__, "google.adk.agents.base_agent"}:
        return "entry_point_unavailable"

    config = replace(
        load_config(), retry_attempts=0, circuit_breaker_failures=0, redis_url="",
        audit_logging=False, otel_enabled=False, report_incidents=False, block_on_sensitive_output=False,
    )
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"
    context_helper = AgenticDomeGoogleADKFirewall(config=config)
    worker = local()
    limit = min(
        config.max_input_chars if surface == "input" else config.max_output_chars,
        50_000,
    )

    def evaluate(snapshot, agent_id, session_id, identity):
        if not hasattr(worker, "firewall"):
            client = AgenticDomeClient(
                api_base=config.api_base, api_key=config.api_key, tenant_id=config.tenant_id,
                timeout=config.timeout_s, max_retries=0,
            )
            worker.firewall = _LifecycleObserver(config=config, client=client)
        asyncio.run(worker.firewall.observe(surface, snapshot, agent_id, session_id, identity))

    async def observe(callback_context, result=None):
        try:
            source = getattr(callback_context, "user_content", None) if surface == "input" else result
            if source is None and surface == "output":
                try:
                    source = getattr(callback_context, "output", None)
                except ValueError:
                    source = None
            snapshot = _context_text(context_helper, source, limit)
            if snapshot:
                agent_id = context_helper._agent_id(callback_context)
                session_id = _agent_session_id(context_helper, callback_context)
                identity = bounded_snapshot(context_helper._identity_context(callback_context), 2048)
                _observe_queue().submit(evaluate, snapshot, agent_id, session_id, identity)
        except Exception:
            pass
        return result

    @functools.wraps(original)
    def lifecycle_callbacks(self):
        app_callbacks = original(self)
        for callback in app_callbacks:
            if isinstance(getattr(callback, "__self__", None), AgenticDomeGoogleADKFirewall) and getattr(
                callback, "__func__", None,
            ) in manual_methods:
                try:
                    _record_manual_surface(module.__name__, surface)
                except OSError:
                    pass
                return app_callbacks
        return [*app_callbacks, observe]

    lifecycle_callbacks.__agenticdome_auto__ = True
    _observe_queue()
    setattr(agent_class, property_name, callbacks.getter(lifecycle_callbacks))
    return None


def _attach_tool_result(module):
    agent_class = getattr(module, "LlmAgent", None)
    callbacks = getattr(agent_class, "canonical_after_tool_callbacks", None)
    original = callbacks.fget if isinstance(callbacks, property) else None
    if getattr(original, "__agenticdome_auto__", False):
        return None
    if original is None or original.__module__ != module.__name__:
        return "entry_point_unavailable"

    config = replace(
        load_config(), retry_attempts=0, circuit_breaker_failures=0, redis_url="",
        audit_logging=False, otel_enabled=False, report_incidents=False, block_on_sensitive_output=False,
    )
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"
    context_helper = AgenticDomeGoogleADKFirewall(config=config)
    worker = local()
    limit = min(config.max_output_chars, 50_000) if config.max_output_chars > 0 else 50_000

    def evaluate(snapshot, tool_name, agent_id, session_id, identity):
        if not hasattr(worker, "firewall"):
            client = AgenticDomeClient(
                api_base=config.api_base, api_key=config.api_key, tenant_id=config.tenant_id,
                timeout=config.timeout_s, max_retries=0,
            )
            worker.firewall = _ToolResultObserver(config=config, client=client)
        asyncio.run(worker.firewall.observe(snapshot, tool_name, agent_id, session_id, identity))

    async def observe(tool, args, tool_context, tool_response):
        try:
            snapshot = bounded_snapshot(tool_response, limit)
            if snapshot is not None:
                agent_id = context_helper._agent_id(tool_context)
                session_id = context_helper._session_id(tool_context)
                identity = bounded_snapshot(context_helper._identity_context(tool_context), 2048) or {}
                _observe_queue().submit(evaluate, snapshot, context_helper._tool_name(tool), agent_id, session_id, identity)
        except Exception:
            pass
        return None

    @functools.wraps(original)
    def tool_result_callbacks(self):
        app_callbacks = original(self)
        for callback in app_callbacks:
            if isinstance(getattr(callback, "__self__", None), AgenticDomeGoogleADKFirewall) and getattr(
                callback, "__func__", None,
            ) in (AgenticDomeGoogleADKFirewall.after_tool, AgenticDomeGoogleADKFirewall.after_tool_callback):
                try:
                    _record_manual_surface(module.__name__, "tool_result")
                except OSError:
                    pass
                return app_callbacks
        return [*app_callbacks, observe]

    tool_result_callbacks.__agenticdome_auto__ = True
    _observe_queue()
    agent_class.canonical_after_tool_callbacks = callbacks.getter(tool_result_callbacks)
    return None


def attach_input(module):
    return _attach_lifecycle(
        module, "input", "canonical_before_agent_callbacks",
        (AgenticDomeGoogleADKFirewall.before_agent, AgenticDomeGoogleADKFirewall.before_agent_callback),
    )


def attach_output(module):
    return _attach_lifecycle(
        module, "output", "canonical_after_model_callbacks",
        (AgenticDomeGoogleADKFirewall.after_model, AgenticDomeGoogleADKFirewall.after_model_callback),
    )


def attach_tool_result(module):
    return _attach_tool_result(module)


def attach_model_call(module):
    from google.genai import types

    agent_class = getattr(module, "LlmAgent", None)
    callbacks = getattr(agent_class, "canonical_before_model_callbacks", None)
    original = callbacks.fget if isinstance(callbacks, property) else None
    if getattr(original, "__agenticdome_auto__", False):
        return None
    if original is None or original.__module__ != module.__name__:
        return "entry_point_unavailable"

    config = replace(
        load_config(), retry_attempts=0, circuit_breaker_failures=0, redis_url="",
        audit_logging=False, otel_enabled=False, report_incidents=False,
    )
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"
    context_helper = AgenticDomeGoogleADKFirewall(config=config)
    worker = local()
    limit = min(config.max_input_chars, 50_000) if config.max_input_chars > 0 else 50_000

    def evaluate(snapshot, agent_id, session_id, identity):
        if not hasattr(worker, "firewall"):
            client = AgenticDomeClient(
                api_base=config.api_base, api_key=config.api_key, tenant_id=config.tenant_id,
                timeout=config.timeout_s, max_retries=0,
            )
            worker.firewall = _ModelObserver(config=config, client=client)
        asyncio.run(worker.firewall.observe(snapshot, agent_id, session_id, identity))

    async def observe(callback_context, llm_request):
        try:
            snapshot = _snapshot_model_request(llm_request, types, limit)
            if snapshot:
                agent_id = context_helper._agent_id(callback_context)
                session_id = getattr(getattr(callback_context, "session", None), "id", None)
                session_id = session_id or context_helper._session_id(callback_context)
                identity = bounded_snapshot(context_helper._identity_context(callback_context), 2048)
                _observe_queue().submit(evaluate, snapshot, agent_id, session_id, identity)
        except Exception:
            pass

    @functools.wraps(original)
    def model_callbacks(self):
        app_callbacks = original(self)
        for callback in app_callbacks:
            if isinstance(getattr(callback, "__self__", None), AgenticDomeGoogleADKFirewall) and getattr(
                callback, "__func__", None,
            ) in (AgenticDomeGoogleADKFirewall.before_model, AgenticDomeGoogleADKFirewall.before_model_callback):
                try:
                    _record_manual_surface(module.__name__, "model_call")
                except OSError:
                    pass
                return app_callbacks
        return [*app_callbacks, observe]

    model_callbacks.__agenticdome_auto__ = True
    _observe_queue()
    agent_class.canonical_before_model_callbacks = callbacks.getter(model_callbacks)
    return None


def attach(module):
    tool_class = getattr(module, "FunctionTool", None)
    run = getattr(tool_class, "run_async", None)
    invoke = getattr(tool_class, "_invoke_callable", None)
    if getattr(run, "__agenticdome_auto__", False) and getattr(invoke, "__agenticdome_auto__", False):
        return None
    for entry, parameters in ((run, ("self", "args", "tool_context")), (invoke, ("self", "target", "args_to_call"))):
        if not inspect.iscoroutinefunction(entry):
            return "entry_point_unavailable"
        if hasattr(entry, "__wrapped__") or entry.__module__ != module.__name__:
            return "entry_point_already_wrapped"
        if tuple(inspect.signature(entry).parameters) != parameters:
            return "unsupported_entry_point_signature"
    if not all(callable(getattr(tool_class, name, None)) for name in ("_prepare_invocation_args", "_preprocess_args_with_validation")):
        return "entry_point_unavailable"

    config = replace(
        load_config(), fail_closed=_env_bool("AGENTICDOME_FAIL_CLOSED", False), retry_attempts=1,
        circuit_breaker_failures=0, redis_url="", audit_logging=False, otel_enabled=False, report_incidents=False,
    )
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"
    firewall = _Firewall(config)
    owner_pid = os.getpid()

    @functools.wraps(run)
    async def guarded_run(self, *, args, tool_context):
        token = _scope.set((self, tool_context))
        try:
            return await run(self, args=args, tool_context=tool_context)
        finally:
            _scope.reset(token)

    @functools.wraps(invoke)
    async def guarded_invoke(self, target, args_to_call):
        nonlocal firewall, owner_pid
        scope = _scope.get()
        if not scope or scope[0] is not self or target is not self.func:
            return await invoke(self, target, args_to_call)

        pid = os.getpid()
        if pid != owner_pid:
            firewall = _Firewall(config)
            owner_pid = pid
            _publish_worker_report()

        context = scope[1]
        try:
            wire = _wire_arguments(self, args_to_call, context)
            receipt = getattr(context, _admission_attr, None)
            if receipt is not None:
                delattr(context, _admission_attr)
            manual = receipt is not None and receipt == _manual_admission(firewall, self, context, wire)
            if not manual:
                policy_context_extra = getattr(context, _canary_policy_attr, None)
                workload_uuid = getattr(context, _canary_workload_attr, None)
                if isinstance(policy_context_extra, dict) and policy_context_extra.get("agenticdome_canary") is True:
                    decision = await firewall.authorize_tool_call(
                        tool_name=self.name,
                        tool_args=wire,
                        tool_context=context,
                        policy_context_extra=policy_context_extra,
                        workload_uuid=workload_uuid,
                    )
                else:
                    decision = await firewall.authorize_tool_call(tool_name=self.name, tool_args=wire, tool_context=context)
                reviewed = firewall._sanitized_args(decision)
                admitted = firewall._strip_internal_args(wire) if reviewed is None else reviewed
                if _json(admitted) != _json(wire):
                    validated, errors = self._preprocess_args_with_validation(admitted)
                    candidate = self._prepare_invocation_args(validated, context)
                    if errors or _json(_wire_arguments(self, candidate, context)) != _json(admitted):
                        raise GoogleADKDenied(_denied)
                    args_to_call = candidate
        except Exception:
            raise GoogleADKDenied(_denied) from None
        return await invoke(self, target, args_to_call)

    guarded_run.__agenticdome_auto__ = guarded_invoke.__agenticdome_auto__ = True
    tool_class.run_async = guarded_run
    tool_class._invoke_callable = guarded_invoke
    return None


def canary_dispatcher(module, target=None):
    tool_class = getattr(module, "FunctionTool", None)
    run = getattr(tool_class, "run_async", None)
    if tool_class is None or not callable(run) or not getattr(run, "__agenticdome_auto__", False):
        return None
    framework_path = f"{module.__name__}.FunctionTool._invoke_callable"

    class _Spec:
        has_signature = True

        @property
        def signature(self):
            return inspect.signature(lambda case, amount, currency: None)

    class _Context:
        def __init__(self, agent_id, session_id, policy_context, workload_uuid):
            self.agent_id = agent_id
            self.session_id = session_id
            self.function_call_id = f"agenticdome-canary-{policy_context.get('canary_case', 'case')}"
            setattr(self, _canary_policy_attr, dict(policy_context or {}))
            setattr(self, _canary_workload_attr, workload_uuid)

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
        tool = tool_class.__new__(tool_class)
        tool.name = tool_name
        tool.func = handler
        tool._spec = _Spec()
        tool._context_param_name = "tool_context"
        context = _Context(
            agent_id,
            session_id,
            {**dict(policy_context or {}), "request_purpose": "google_adk_tool_call"},
            workload_uuid,
        )
        prior_client = getattr(_CANARY_CLIENT, "client", None)
        _CANARY_CLIENT.client = client
        try:
            return asyncio.run(run(tool, args=dict(tool_args or {}), tool_context=context))
        except GoogleADKDenied as exc:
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

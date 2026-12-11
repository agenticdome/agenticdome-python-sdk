"""Observe AWS Bedrock runtime calls at botocore's native client boundary."""

from __future__ import annotations

import asyncio
import functools
from dataclasses import replace
from types import SimpleNamespace
from threading import local
from typing import Any

from ._mode import credentials_or_local_sim
from ._observe_surfaces import bounded_snapshot
from .auto import _observe_queue
from .aws_bedrock import AgenticDomeAWSBedrockFirewall, load_config
from .client import AgenticDomeClient
from .generic_python import AgenticDomeActionDenied


class _CanaryActionFirewall(AgenticDomeAWSBedrockFirewall):
    async def _to_thread(self, fn, *args, **kwargs):
        return fn(*args, **kwargs)


def attach_model_call(module):
    return _attach(module, "model_call")


def attach_input(module):
    return _attach(module, "input")


def attach_output(module):
    return _attach(module, "output")


def attach_retrieval(module):
    return _attach(module, "retrieval")


def _service_name(client: Any) -> str:
    try:
        return str(client.meta.service_model.service_name)
    except Exception:
        return ""


def _model_id(params: dict[str, Any]) -> str:
    return str(params.get("modelId") or params.get("model_id") or "")


def _input_snapshot(firewall: AgenticDomeAWSBedrockFirewall, service: str, operation: str, params: dict[str, Any]) -> tuple[str, str]:
    if service == "bedrock-runtime" and operation in {"Converse", "ConverseStream"}:
        return "model_call", firewall.extract_text_from_converse_messages(params.get("messages"), params.get("system"))
    if service == "bedrock-runtime" and operation in {"InvokeModel", "InvokeModelWithResponseStream"}:
        return "model_call", firewall.extract_text_from_invoke_body(params.get("body"))
    if service == "bedrock-agent-runtime" and operation == "InvokeAgent":
        return "input", str(params.get("inputText") or "")
    if service == "bedrock-agent-runtime" and operation in {"RetrieveAndGenerate", "RetrieveAndGenerateStream"}:
        rag_input = params.get("input")
        if isinstance(rag_input, dict):
            return "input", str(rag_input.get("text") or "")
    if service == "bedrock-agent-runtime" and operation == "Retrieve":
        query = params.get("retrievalQuery")
        if isinstance(query, dict):
            return "input", str(query.get("text") or "")
    return "", ""


def _output_snapshot(firewall: AgenticDomeAWSBedrockFirewall, service: str, operation: str, response: Any) -> str:
    if service == "bedrock-runtime" and operation == "Converse":
        return firewall.extract_text_from_bedrock_response(response)
    if service == "bedrock-runtime" and operation == "InvokeModel":
        body = response.get("body") if isinstance(response, dict) else response
        if hasattr(body, "read"):
            return ""
        return firewall.extract_text_from_bedrock_response(body)
    if service == "bedrock-agent-runtime" and operation == "InvokeAgent" and isinstance(response, dict):
        completion = response.get("completion")
        if isinstance(completion, (str, bytes, dict, list, tuple)):
            return firewall.extract_text_from_bedrock_response(completion)
    if service == "bedrock-agent-runtime" and operation == "RetrieveAndGenerate":
        return firewall.extract_text_from_bedrock_response(response)
    return ""


def _retrieval_snapshot(firewall: AgenticDomeAWSBedrockFirewall, service: str, operation: str, response: Any) -> str:
    if service != "bedrock-agent-runtime" or operation not in {"Retrieve", "RetrieveAndGenerate", "RetrieveAndGenerateStream"}:
        return ""
    payload = firewall._json_loads_maybe(response)
    if not isinstance(payload, dict):
        return ""
    parts: list[str] = []

    def collect(value: Any) -> None:
        if value is None:
            return
        if isinstance(value, str):
            parts.append(value)
            return
        if isinstance(value, bytes):
            parts.append(value.decode("utf-8", errors="replace"))
            return
        if isinstance(value, dict):
            content = value.get("content")
            if isinstance(content, dict) and isinstance(content.get("text"), str):
                parts.append(content["text"])
            elif isinstance(value.get("text"), str):
                parts.append(value["text"])
            for key in ("retrievalResults", "retrievedReferences", "citations"):
                nested = value.get(key)
                if nested:
                    collect(nested)
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                collect(item)

    collect(payload.get("retrievalResults"))
    collect(payload.get("citations"))
    collect(payload.get("citation"))
    return "\n".join(part for part in parts if part).strip()


def _rag_stream_output_event_text(firewall: AgenticDomeAWSBedrockFirewall, event: Any) -> str:
    payload = firewall._json_loads_maybe(event)
    if not isinstance(payload, dict):
        return firewall._extract_stream_event_text(event)
    output = payload.get("output")
    if output:
        return firewall.extract_text_from_bedrock_response(output)
    citation = payload.get("citation")
    if isinstance(citation, dict):
        generated = citation.get("generatedResponsePart")
        if isinstance(generated, dict):
            text_part = generated.get("textResponsePart")
            if isinstance(text_part, dict) and text_part.get("text"):
                return firewall.extract_text_from_bedrock_response(text_part)
    return ""


def _rag_stream_retrieval_event_text(firewall: AgenticDomeAWSBedrockFirewall, event: Any) -> str:
    payload = firewall._json_loads_maybe(event)
    if not isinstance(payload, dict):
        return ""
    return _retrieval_snapshot(firewall, "bedrock-agent-runtime", "RetrieveAndGenerateStream", payload)


class _ObservedEventStream:
    def __init__(self, stream: Any, extractor, on_complete):
        self._stream = stream
        self._iterator = iter(stream)
        self._extractor = extractor
        self._on_complete = on_complete
        self._parts: list[str] = []
        self._closed = False

    def __iter__(self):
        return self

    def __next__(self):
        try:
            event = next(self._iterator)
        except StopIteration:
            self._finish()
            raise
        try:
            text = self._extractor(event)
        except Exception:
            text = ""
        if text:
            self._parts.append(text)
        return event

    def __getattr__(self, name):
        return getattr(self._stream, name)

    def close(self):
        self._finish()
        close = getattr(self._stream, "close", None)
        if callable(close):
            return close()
        return None

    def _finish(self):
        if self._closed:
            return
        self._closed = True
        text = "\n".join(part for part in self._parts if part).strip()
        if text:
            self._on_complete(text)


class _ObservedRagEventStream:
    def __init__(self, stream: Any, firewall: AgenticDomeAWSBedrockFirewall, on_complete):
        self._stream = stream
        self._iterator = iter(stream)
        self._firewall = firewall
        self._on_complete = on_complete
        self._output_parts: list[str] = []
        self._retrieval_parts: list[str] = []
        self._closed = False

    def __iter__(self):
        return self

    def __next__(self):
        try:
            event = next(self._iterator)
        except StopIteration:
            self._finish()
            raise
        try:
            output_text = _rag_stream_output_event_text(self._firewall, event)
        except Exception:
            output_text = ""
        try:
            retrieval_text = _rag_stream_retrieval_event_text(self._firewall, event)
        except Exception:
            retrieval_text = ""
        if output_text:
            self._output_parts.append(output_text)
        if retrieval_text:
            self._retrieval_parts.append(retrieval_text)
        return event

    def __getattr__(self, name):
        return getattr(self._stream, name)

    def close(self):
        self._finish()
        close = getattr(self._stream, "close", None)
        if callable(close):
            return close()
        return None

    def _finish(self):
        if self._closed:
            return
        self._closed = True
        output_text = "\n".join(part for part in self._output_parts if part).strip()
        retrieval_text = "\n".join(part for part in self._retrieval_parts if part).strip()
        if output_text or retrieval_text:
            self._on_complete(output_text, retrieval_text)


def _observer(config):
    worker = local()
    max_input = min(config.max_input_chars, 50_000) if config.max_input_chars > 0 else 50_000
    max_output = min(config.max_output_chars, 50_000) if config.max_output_chars > 0 else 50_000

    def firewall() -> AgenticDomeAWSBedrockFirewall:
        if not hasattr(worker, "firewall"):
            client = AgenticDomeClient(
                api_base=config.api_base,
                api_key=config.api_key,
                tenant_id=config.tenant_id,
                timeout=config.timeout_s,
                max_retries=0,
            )
            worker.firewall = AgenticDomeAWSBedrockFirewall(config=config, client=client)
        return worker.firewall

    def observe_prompt(payload, surface, direction, agent_id, session_id, model_id, service, operation):
        fw = firewall()
        context = fw._policy_context(
            agent_id=agent_id,
            session_id=session_id,
            model_id=model_id,
            request_purpose=f"aws_bedrock.auto_{surface}",
            extra={
                "aws_service": service,
                "aws_operation": operation,
                "sdk_surface": surface,
                "sdk_surface_mode": "observe",
            },
        )
        fw.client.guardrail_validate(
            text=fw._bounded_text(str(payload), limit=max_input, label=f"AWS BEDROCK {surface.upper()}"),
            agent_id=agent_id,
            platform=fw.config.platform,
            source_platform=fw.config.platform,
            direction=direction,
            session_id=session_id,
            policy_context=context,
        )

    def observe_output(payload, agent_id, session_id, model_id, service, operation):
        fw = firewall()
        context = fw._policy_context(
            agent_id=agent_id,
            session_id=session_id,
            model_id=model_id,
            request_purpose="aws_bedrock.auto_output",
            extra={
                "aws_service": service,
                "aws_operation": operation,
                "sdk_surface": "output",
                "sdk_surface_mode": "observe",
            },
        )
        fw.client.mesh_validate(
            text=fw._bounded_text(str(payload), limit=max_output, label="AWS BEDROCK OUTPUT"),
            agent_id=agent_id,
            direction="output",
            session_id=session_id,
            platform=fw.config.platform,
            redact_pii=fw.config.redact_pii,
            redact_secrets=fw.config.redact_secrets,
            block_on_sensitive_output=fw.config.block_on_sensitive_output,
            policy_context=context,
        )

    def observe_retrieval(payload, agent_id, session_id, model_id, service, operation):
        fw = firewall()
        context = fw._policy_context(
            agent_id=agent_id,
            session_id=session_id,
            model_id=model_id,
            request_purpose="aws_bedrock.auto_retrieval",
            extra={
                "aws_service": service,
                "aws_operation": operation,
                "sdk_surface": "retrieval",
                "sdk_surface_mode": "observe",
            },
        )
        fw.client.mesh_validate(
            text=fw._bounded_text(str(payload), limit=max_output, label="AWS BEDROCK RETRIEVAL"),
            agent_id=agent_id,
            direction="output",
            session_id=session_id,
            platform=fw.config.platform,
            redact_pii=fw.config.redact_pii,
            redact_secrets=fw.config.redact_secrets,
            block_on_sensitive_output=fw.config.block_on_sensitive_output,
            policy_context=context,
        )

    def enqueue_input(service, operation, params, enabled_surfaces):
        fw = firewall()
        surface, text = _input_snapshot(fw, service, operation, params)
        if surface not in {"input", "model_call"} or not text:
            return
        if surface not in enabled_surfaces:
            return
        agent_id = config.default_agent_id
        session_id = fw._session_id(explicit=params.get("sessionId") or params.get("session_id"))
        model_id = _model_id(params) or config.default_model_id
        snapshot = bounded_snapshot(text, max_input)
        if snapshot:
            _observe_queue().submit(
                observe_prompt,
                snapshot,
                surface,
                "input",
                agent_id,
                session_id,
                model_id,
                service,
                operation,
            )

    def enqueue_output(service, operation, params, response):
        fw = firewall()
        text = _output_snapshot(fw, service, operation, response)
        if not text:
            return
        agent_id = config.default_agent_id
        session_id = fw._session_id(explicit=params.get("sessionId") or params.get("session_id"))
        model_id = _model_id(params) or config.default_model_id
        snapshot = bounded_snapshot(text, max_output)
        if snapshot:
            _observe_queue().submit(observe_output, snapshot, agent_id, session_id, model_id, service, operation)

    def enqueue_retrieval(service, operation, params, response):
        fw = firewall()
        text = _retrieval_snapshot(fw, service, operation, response)
        if not text:
            return
        agent_id = config.default_agent_id
        session_id = fw._session_id(explicit=params.get("sessionId") or params.get("session_id"))
        model_id = _model_id(params) or config.default_model_id
        snapshot = bounded_snapshot(text, max_output)
        if snapshot:
            _observe_queue().submit(observe_retrieval, snapshot, agent_id, session_id, model_id, service, operation)

    def wrap_output_stream(service, operation, params, response, *, include_output=True, include_retrieval=False):
        if not isinstance(response, dict):
            return response
        stream_key = ""
        if service == "bedrock-runtime" and operation == "ConverseStream":
            stream_key = "stream"
        elif service == "bedrock-runtime" and operation == "InvokeModelWithResponseStream":
            stream_key = "body"
        elif service == "bedrock-agent-runtime" and operation == "InvokeAgent":
            stream_key = "completion"
        elif service == "bedrock-agent-runtime" and operation == "RetrieveAndGenerateStream":
            stream_key = "stream"
        if not stream_key:
            return response
        stream = response.get(stream_key)
        if isinstance(stream, (str, bytes, dict)) or not callable(getattr(stream, "__iter__", None)):
            return response
        fw = firewall()
        agent_id = config.default_agent_id
        session_id = fw._session_id(explicit=params.get("sessionId") or params.get("session_id"))
        model_id = _model_id(params) or config.default_model_id

        def on_complete(text):
            snapshot = bounded_snapshot(text, max_output)
            if snapshot:
                _observe_queue().submit(observe_output, snapshot, agent_id, session_id, model_id, service, operation)

        response = dict(response)
        if service == "bedrock-agent-runtime" and operation == "RetrieveAndGenerateStream":
            def on_rag_complete(output_text, retrieval_text):
                output_snapshot = bounded_snapshot(output_text, max_output) if include_output else None
                if output_snapshot:
                    _observe_queue().submit(
                        observe_output, output_snapshot, agent_id, session_id, model_id, service, operation
                    )
                retrieval_snapshot = bounded_snapshot(retrieval_text, max_output) if include_retrieval else None
                if retrieval_snapshot:
                    _observe_queue().submit(
                        observe_retrieval, retrieval_snapshot, agent_id, session_id, model_id, service, operation
                    )

            response[stream_key] = _ObservedRagEventStream(stream, fw, on_rag_complete)
        else:
            response[stream_key] = _ObservedEventStream(stream, fw._extract_stream_event_text, on_complete)
        return response

    _observe_queue()
    return enqueue_input, enqueue_output, enqueue_retrieval, wrap_output_stream


def _attach(module, surface):
    client_class = getattr(module, "BaseClient", None)
    original = getattr(client_class, "_make_api_call", None)
    if original is None:
        return "entry_point_unavailable"
    install = getattr(original, "__agenticdome_bedrock_install__", None)
    if install is not None:
        return install(surface)
    if getattr(original, "__agenticdome_auto__", False):
        return None

    config = replace(
        load_config(),
        fail_closed=False,
        require_explicit_session_id=False,
        production_mode=False,
        retry_attempts=0,
        circuit_breaker_failures=0,
        redis_url="",
        audit_logging=False,
        otel_enabled=False,
        report_incidents=False,
    )
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"

    observe_input = False
    observe_model = False
    observe_output = False
    observe_retrieval = False
    enqueue_input, enqueue_output, enqueue_retrieval, wrap_output_stream = _observer(config)

    def install(surface):
        nonlocal observe_input, observe_model, observe_output, observe_retrieval
        if surface == "model_call":
            observe_model = True
        elif surface == "input":
            observe_input = True
        elif surface == "output":
            observe_output = True
        elif surface == "retrieval":
            observe_retrieval = True
        else:
            return "surface_unavailable"
        return None

    @functools.wraps(original)
    def guarded(self, operation_name, api_params):
        params = api_params if isinstance(api_params, dict) else {}
        service = _service_name(self)
        if observe_input or observe_model:
            enabled = {"input"} if observe_input else set()
            if observe_model:
                enabled.add("model_call")
            enqueue_input(service, operation_name, params, enabled)
        response = original(self, operation_name, api_params)
        if observe_output or observe_retrieval:
            if (
                service == "bedrock-runtime" and operation_name in {"ConverseStream", "InvokeModelWithResponseStream"}
            ) or (
                service == "bedrock-agent-runtime" and operation_name in {"InvokeAgent", "RetrieveAndGenerateStream"}
            ):
                wrapped_response = wrap_output_stream(
                    service,
                    operation_name,
                    params,
                    response,
                    include_output=observe_output,
                    include_retrieval=observe_retrieval,
                )
                if wrapped_response is not response:
                    response = wrapped_response
                elif observe_output:
                    enqueue_output(service, operation_name, params, response)
            elif observe_output:
                enqueue_output(service, operation_name, params, response)
        if observe_retrieval:
            enqueue_retrieval(service, operation_name, params, response)
        return response

    guarded.__agenticdome_auto__ = True
    guarded.__agenticdome_bedrock_install__ = install
    client_class._make_api_call = guarded
    return install(surface)


def canary_dispatcher(module, target=None):
    framework_path = "agenticdome_sdk.aws_bedrock.wrap_action_group_lambda"

    def dispatch(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
        del request_purpose
        config = replace(
            load_config(),
            fail_closed=True,
            require_explicit_session_id=True,
            production_mode=False,
            retry_attempts=1,
            circuit_breaker_failures=0,
            redis_url="",
            audit_logging=False,
            otel_enabled=False,
            report_incidents=False,
            sanitize_tool_output=False,
        )
        firewall = _CanaryActionFirewall(config=config, client=client)
        event = {
            "function": tool_name,
            "parameters": dict(tool_args),
            "sessionId": session_id,
            "agent": {"id": agent_id},
            "workload_uuid": workload_uuid,
        }
        context = SimpleNamespace(
            aws_request_id=session_id,
            workload_uuid=workload_uuid,
            agenticdome_policy_context=dict(policy_context or {}),
        )

        def action_group_handler(_event, _context):
            return handler()

        secured = firewall.wrap_action_group_lambda(
            handler=action_group_handler,
            tool_platform="aws_bedrock_action_group",
            sanitize_output=False,
            tool_schema={"type": "object"},
        )

        async def run():
            try:
                return await secured(event, context)
            except Exception as exc:
                if exc.__class__.__name__ == "AWSBedrockDenied":
                    raise AgenticDomeActionDenied("AgenticDome blocked AWS Bedrock canary tool") from exc
                raise

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(run())
        raise RuntimeError("AWS Bedrock canary dispatcher requires a synchronous startup context")

    return framework_path, dispatch

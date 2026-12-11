"""Observe LlamaIndex query and retrieval events through their native dispatchers."""

import asyncio
import threading
from collections.abc import AsyncGenerator, Generator
from dataclasses import replace
from itertools import islice

from ._mode import credentials_or_local_sim
from ._observe_surfaces import bounded_snapshot
from .auto import _observe_queue, _record_manual_surface
from .client import AgenticDomeClient
from .generic_python import AgenticDomeActionDenied
from .llamaindex import AgenticDomeLlamaIndexFirewall, LlamaIndexDenied, _env, _manual_query, _manual_retrieval, load_config

_MAX_CHARS = 50_000


class _StreamCapture:
    def __init__(self, source, complete):
        self.source = source
        self.complete = complete
        self.parts = []
        self.remaining = _MAX_CHARS

    def capture(self, chunk):
        if self.complete is not None and self.remaining and type(chunk) is str and chunk:
            part = chunk[:self.remaining]
            self.parts.append(part)
            self.remaining -= len(part)
        return chunk

    def discard(self):
        self.complete = None
        self.parts = []

    def finish(self):
        complete, parts = self.complete, self.parts
        self.discard()
        if complete is not None and parts:
            try:
                complete(tuple(parts))
            except Exception:
                # Queue setup can fail in a forked process. The source has already ended.
                pass


class _ObservedStream(_StreamCapture, Generator):
    def send(self, value):
        try:
            return self.capture(self.source.send(value))
        except StopIteration:
            self.finish()
            raise
        except BaseException:
            self.discard()
            raise

    def throw(self, *args):
        self.discard()
        return self.source.throw(*args)

    def close(self):
        self.discard()
        return self.source.close()


class _ObservedAsyncStream(_StreamCapture, AsyncGenerator):
    async def asend(self, value):
        try:
            return self.capture(await self.source.asend(value))
        except StopAsyncIteration:
            self.finish()
            raise
        except BaseException:
            self.discard()
            raise

    async def athrow(self, *args):
        self.discard()
        return await self.source.athrow(*args)

    async def aclose(self):
        self.discard()
        return await self.source.aclose()


class _NativeObserver(AgenticDomeLlamaIndexFirewall):
    def __init__(self, *, surface, config, client):
        super().__init__(config=config, client=client)
        self.surface = surface

    async def _to_thread(self, fn, *args, **kwargs):
        # The queue already runs this call on a separate thread.
        return fn(*args, **kwargs)

    def _policy_context(self, *, agent_id, session_id, request_purpose, extra=None):
        return super()._policy_context(
            agent_id=agent_id, session_id=session_id, request_purpose=request_purpose,
            extra={**(extra or {}), "sdk_surface": self.surface, "sdk_surface_mode": "observe"},
        )

    def _is_blocked(self, payload):
        # Input verdicts are delivered observations. Actual transport failures still raise.
        return self.surface != "input" and super()._is_blocked(payload)

    async def observe(self, snapshot, *, agent_id, session_id):
        if self.surface == "retrieval":
            await self.sanitize_retrieval_result(retrieval_result="\n\n".join(snapshot), agent_id=agent_id, session_id=session_id)
        elif self.surface == "input":
            await self.screen_input(text=snapshot, agent_id=agent_id, session_id=session_id)
        else:
            text = "".join(snapshot) if type(snapshot) is tuple else self._serialize_for_review(snapshot)
            await self.sanitize_text(text=text, agent_id=agent_id,
                                     session_id=session_id, request_purpose="llamaindex.query_output")


def attach_retrieval(module):
    from llama_index.core.instrumentation.events.retrieval import RetrievalEndEvent
    from llama_index.core.schema import Node, TextNode

    def snapshot(event):
        parts = []
        remaining = _MAX_CHARS
        for entry in islice(event.nodes, 32):
            node = entry.node
            if isinstance(node, TextNode):
                text = node.text
            elif isinstance(node, Node) and node.text_resource is not None:
                text = node.text_resource.text
            else:
                continue
            if type(text) is str and text:
                parts.append(text[:remaining])
                remaining -= len(parts[-1]) + 2
                if remaining <= 0:
                    break
        return tuple(parts)

    return _register(module, "retrieval", RetrievalEndEvent, snapshot, lambda _event: _manual_retrieval.get())


def attach_query_input(module):
    from llama_index.core.instrumentation.events.query import QueryStartEvent

    return _register(module, "input", QueryStartEvent, lambda event: bounded_snapshot(_query_text(event), _MAX_CHARS),
                     lambda event: _is_manual_query(event, "input"))


def attach_query_output(module):
    from llama_index.core.base.response.schema import AsyncStreamingResponse, PydanticResponse, Response, StreamingResponse
    from llama_index.core.instrumentation.events.query import QueryEndEvent
    from pydantic import BaseModel

    def snapshot(event):
        response = event.response
        if type(response) in (Response, PydanticResponse):
            return bounded_snapshot(response.response, _MAX_CHARS, model_type=BaseModel)
        return response[:_MAX_CHARS] if type(response) is str else None

    def observe_stream(event, submit):
        response = event.response
        if type(response) not in (StreamingResponse, AsyncStreamingResponse):
            return
        source = response.response_gen
        if isinstance(source, _StreamCapture):
            return
        session_id = event.span_id or event.id_
        if isinstance(source, Generator):
            response.response_gen = _ObservedStream(source, lambda parts: submit(parts, session_id))
        elif isinstance(source, AsyncGenerator):
            response.response_gen = _ObservedAsyncStream(source, lambda parts: submit(parts, session_id))

    return _register(module, "output", QueryEndEvent, snapshot, lambda event: _is_manual_query(event, "output"),
                     observe_stream=observe_stream)


def _query_text(event):
    query = event.query
    return query if type(query) is str else query.query_str


def _is_manual_query(event, surface):
    manual = _manual_query.get()
    return manual is not None and (surface == "input" or manual[1]) and _query_text(event) == manual[0]


def canary_dispatcher(module, target=None):
    if AgenticDomeLlamaIndexFirewall is None:
        return None
    framework_path = "agenticdome_sdk.llamaindex.AgenticDomeLlamaIndexFirewall.authorize_tool_call"

    def dispatch(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
        config = replace(
            load_config(),
            api_base=getattr(client, "api_base", "") or _env("AGENTICDOME_API_BASE", ""),
            api_key=getattr(client, "api_key", "") or _env("AGENTICDOME_API_KEY", ""),
            tenant_id=getattr(client, "tenant_id", "") or _env("AGENTICDOME_TENANT_ID", ""),
            fail_closed=True,
            redis_url="",
            report_incidents=False,
            sanitize_tool_output=False,
        )
        class _CanaryFirewall(AgenticDomeLlamaIndexFirewall):
            async def _to_thread(self, fn, *args, **kwargs):
                return fn(*args, **kwargs)

        firewall = _CanaryFirewall(config=config, client=client, token_store=None)

        async def run():
            try:
                await firewall.authorize_tool_call(
                    tool_name=tool_name,
                    tool_args=dict(tool_args),
                    agent_id=agent_id,
                    session_id=session_id,
                    request_purpose=request_purpose,
                    policy_context=dict(policy_context or {}),
                    workload_uuid=workload_uuid,
                )
            except LlamaIndexDenied as exc:
                raise AgenticDomeActionDenied("AgenticDome blocked LlamaIndex canary tool") from exc
            result = handler()
            if asyncio.iscoroutine(result):
                return await result
            return result

        return asyncio.run(run())

    return framework_path, dispatch


def _register(module, surface, event_type, snapshot, manual, *, observe_stream=None):
    from llama_index_instrumentation.event_handlers.base import BaseEventHandler

    dispatcher = getattr(module, "dispatcher", None)
    handlers = getattr(dispatcher, "event_handlers", None)
    register = getattr(dispatcher, "add_event_handler", None)
    if not callable(register) or not isinstance(handlers, list):
        return "entry_point_unavailable"
    if any(getattr(handler, "__agenticdome_native_surface__", None) == surface for handler in handlers):
        return None
    config = replace(load_config(), fail_closed=True, redis_url="", report_incidents=False)
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"

    agent_id = _env("AGENTICDOME_AGENT_ID") or config.default_agent_id
    worker = threading.local()

    def evaluate(payload, session_id):
        if not hasattr(worker, "firewall"):
            client = AgenticDomeClient(api_base=config.api_base, api_key=config.api_key, tenant_id=config.tenant_id,
                                        timeout=config.timeout_s, max_retries=0)
            worker.firewall = _NativeObserver(surface=surface, config=config, client=client)
            worker.runner = asyncio.Runner()
        worker.runner.run(worker.firewall.observe(payload, agent_id=agent_id, session_id=session_id))

    def submit(payload, session_id):
        _observe_queue().submit(evaluate, payload, session_id)

    class ObserveHandler(BaseEventHandler):
        def handle(self, event, **_kwargs):
            if type(event) is not event_type:
                return
            if manual(event):
                _record_manual_surface(module.__name__, surface)
                return
            payload = snapshot(event)
            if payload:
                submit(payload, event.span_id or event.id_)
            elif observe_stream is not None:
                observe_stream(event, submit)

    ObserveHandler.__agenticdome_native_surface__ = surface
    _observe_queue()
    register(ObserveHandler())
    return None

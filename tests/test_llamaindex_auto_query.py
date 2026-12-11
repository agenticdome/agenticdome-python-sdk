import json
from importlib.metadata import version
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from time import monotonic, sleep

import pytest

from agenticdome_sdk.hook_catalog import FRAMEWORK_HOOK_CATALOG, version_satisfies_certification
from test_auto import _launch


def test_stream_completion_is_preserved_if_observation_cannot_be_queued():
    from agenticdome_sdk._auto_llamaindex import _ObservedStream

    def chunks():
        yield "fixture chunk"
        return "fixture return value"

    def unavailable(_payload):
        raise RuntimeError("fixture queue unavailable")

    stream = _ObservedStream(chunks(), unavailable)
    assert next(stream) == "fixture chunk"
    with pytest.raises(StopIteration) as stopped:
        next(stream)
    assert stopped.value.value == "fixture return value"


def test_llamaindex_query_engine_reports_unsupported_native_surfaces(tmp_path):
    pytest.importorskip("llama_index.core.base.base_query_engine")
    bounds = FRAMEWORK_HOOK_CATALOG["llamaindex"]["packages"]["llama-index"]
    if version_satisfies_certification(version("llama-index"), bounds) is not True:
        pytest.skip("installed LlamaIndex package is outside the certified range")
    app = tmp_path / "query_report.py"
    app.write_text(
        "import json\n"
        "from llama_index.core.base.base_query_engine import BaseQueryEngine\n"
        "from agenticdome_sdk import protect\n"
        "print(json.dumps(protect()))\n"
    )

    result = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AGENTICDOME_REPORT_INCIDENTS="false",
    )

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout.splitlines()[-1])
    entry = "llama_index.core.base.base_query_engine.dispatcher (QueryStartEvent / QueryEndEvent)"
    hooked = {
        row["surface"] for row in report["hooked"]
        if row["framework"] == "llamaindex" and row["entry_point"].startswith("llama_index.core.base.base_query_engine")
    }
    unavailable = {
        row["surface"]: row for row in report["not_available"]
        if row["entry_point"] == entry
    }
    assert hooked == {"input", "output"}
    assert set(unavailable) == {"model_call", "tool_call", "tool_result", "handoff", "retrieval"}
    assert "does not expose each underlying LLM request" in unavailable["model_call"]["reason"]
    assert "not a native tool execution boundary" in unavailable["tool_call"]["reason"]
    assert "retriever completion boundary" in unavailable["retrieval"]["reason"]
    assert all(row["package"] == "llama-index" for row in unavailable.values())


@pytest.mark.parametrize("mode", ["sync", "async", "manual", "manual_input_only", "stream", "async_stream", "closed_stream"])
def test_llamaindex_native_query_observation(tmp_path, mode):
    pytest.importorskip("llama_index.core.base.base_query_engine")
    app = tmp_path / "app.py"
    app.write_text('''import asyncio
import json
import os
from pathlib import Path
from time import monotonic, sleep

from llama_index.core.base.base_query_engine import BaseQueryEngine
from llama_index.core.base.response.schema import AsyncStreamingResponse, Response, StreamingResponse
from agenticdome_sdk import protect
from agenticdome_sdk.llamaindex import AgenticDomeLlamaIndexFirewall

mode = os.environ["FIXTURE_MODE"]
prompt = "fixture query for screening"
answer = "fixture final response"
stream_calls = []
result_arrived = Path(__file__).with_name("output-observed")

def stream():
    stream_calls.append("started")
    try:
        yield "fixture final "
        yield "response"
    finally:
        stream_calls.append("closed")

async def async_stream():
    stream_calls.append("started")
    try:
        yield "fixture final "
        yield "response"
    finally:
        stream_calls.append("closed")

class FixtureEngine(BaseQueryEngine):
    def _get_prompt_modules(self):
        return {}

    def _query(self, query_bundle):
        assert query_bundle.query_str == prompt
        return StreamingResponse(response_gen=stream()) if mode in {"stream", "closed_stream"} else Response(answer)

    async def _aquery(self, query_bundle):
        if mode == "async_stream":
            assert query_bundle.query_str == prompt
            return AsyncStreamingResponse(response_gen=async_stream())
        return self._query(query_bundle)

engine = FixtureEngine(callback_manager=None)
if mode.startswith("manual"):
    engine = AgenticDomeLlamaIndexFirewall().wrap_query_engine(
        engine, agent_id="fixture-agent", session_id="fixture-manual", sanitize_output=mode == "manual",
    )
async def consume_async():
    response = await engine.aquery(prompt)
    assert not stream_calls
    chunks = response.async_response_gen()
    assert await anext(chunks) == "fixture final "
    assert not result_arrived.exists()
    assert [part async for part in chunks] == ["response"]
    assert stream_calls == ["started", "closed"]

if mode == "async_stream":
    asyncio.run(consume_async())
else:
    result = asyncio.run(engine.aquery(prompt)) if mode == "async" else engine.query(prompt)
    if mode in {"stream", "closed_stream"}:
        assert not stream_calls
        chunks = result.response_gen
        assert next(chunks) == "fixture final "
        assert not result_arrived.exists()
        if mode == "closed_stream":
            chunks.close()
        else:
            assert list(chunks) == ["response"]
        assert stream_calls == ["started", "closed"]
    else:
        assert str(result) == answer

Path(__file__).with_name("query-completed").touch()
expected = {"manual": 0, "manual_input_only": 1, "closed_stream": 1}.get(mode, 2)
deadline = monotonic() + 4
while protect()["observe_queue"]["sent"] < expected and monotonic() < deadline:
    sleep(0.005)
assert protect()["observe_queue"] == {"sent": expected, "dropped": 0, "failed": 0}
print(json.dumps(protect()))
''')
    seen = []

    class Runtime(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            observed = request["policy_context"].get("sdk_surface_mode") == "observe"
            if request["policy_context"].get("sdk_surface") == "output":
                (tmp_path / "output-observed").touch()
            marker = tmp_path / "query-completed"
            deadline = monotonic() + 2
            while observed and not marker.exists() and monotonic() < deadline:
                sleep(0.005)
            seen.append((request, marker.exists()))
            payload = b'{"verdict":"BLOCKED"}' if observed else b'{"verdict":"ALLOWED"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Runtime) as runtime:
        server = Thread(target=runtime.serve_forever, daemon=True)
        server.start()
        try:
            result = _launch(
                app, tmp_path, AGENTICDOME_API_BASE=f"http://127.0.0.1:{runtime.server_port}",
                AGENTICDOME_CANARY="false",
                AGENTICDOME_API_KEY="inert-fixture-key", AGENTICDOME_TENANT_ID="fixture-tenant",
                AGENTICDOME_AGENT_ID="fixture-agent", AGENTICDOME_EVIDENCE_ENABLED="false",
                AGENTICDOME_REPORT_INCIDENTS="false", AGENTICDOME_SURFACES="input,output", FIXTURE_MODE=mode,
            )
        finally:
            runtime.shutdown()
            server.join(timeout=3)

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout.splitlines()[-1])
    assert [request["direction"] for request, _ in seen] == (["input"] if mode == "closed_stream" else ["input", "output"])
    if mode in {"sync", "async", "stream", "async_stream"}:
        assert len({request["session_id"] for request, _ in seen}) == 1
    expected = {
        "sync": {"input", "output"}, "async": {"input", "output"}, "manual": set(),
        "manual_input_only": {"output"}, "stream": {"input", "output"},
        "async_stream": {"input", "output"}, "closed_stream": {"input"},
    }[mode]
    skipped = set()
    for request, app_proceeded in seen:
        direction = request["direction"]
        assert request["text"] == ("fixture query for screening" if direction == "input" else "fixture final response")
        assert request["agent_id"] == "fixture-agent"
        if direction in expected:
            assert request["policy_context"]["sdk_surface"] == direction
            assert app_proceeded
        else:
            assert request["session_id"] == "fixture-manual"
            assert "sdk_surface" not in request["policy_context"]
            skipped.add(direction)
    assert {row["surface"] for row in report["skipped"] if row["reason"] == "manual_integration_present"} == skipped
    assert "fixture query for screening" not in result.stderr
    assert "fixture final response" not in result.stderr

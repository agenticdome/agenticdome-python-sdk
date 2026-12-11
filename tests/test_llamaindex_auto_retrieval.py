import json
from importlib.metadata import version
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from time import monotonic, sleep

import pytest

from agenticdome_sdk.hook_catalog import FRAMEWORK_HOOK_CATALOG, version_satisfies_certification
from test_auto import _launch


def test_llamaindex_retriever_reports_unsupported_native_surfaces(tmp_path):
    pytest.importorskip("llama_index.core.base.base_retriever")
    bounds = FRAMEWORK_HOOK_CATALOG["llamaindex"]["packages"]["llama-index"]
    if version_satisfies_certification(version("llama-index"), bounds) is not True:
        pytest.skip("installed LlamaIndex package is outside the certified range")
    app = tmp_path / "retriever_report.py"
    app.write_text(
        "import json\n"
        "from llama_index.core.base.base_retriever import BaseRetriever\n"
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
    entry = "llama_index.core.base.base_retriever.dispatcher (RetrievalEndEvent)"
    hooked = {
        row["surface"] for row in report["hooked"]
        if row["framework"] == "llamaindex" and row["entry_point"] == entry
    }
    unavailable = {
        row["surface"]: row for row in report["not_available"]
        if row["entry_point"] == entry
    }
    assert hooked == {"retrieval"}
    assert set(unavailable) == {"input", "model_call", "tool_call", "tool_result", "handoff", "output"}
    assert "retrieved nodes" in unavailable["input"]["reason"]
    assert "not a tool execution boundary" in unavailable["tool_call"]["reason"]
    assert "final response leaving the workload" in unavailable["output"]["reason"]
    assert all(row["package"] == "llama-index" for row in unavailable.values())


@pytest.mark.parametrize("mode", ["sync", "async", "manual", "disabled"])
def test_llamaindex_retriever_uses_native_observation_without_waiting(tmp_path, mode):
    pytest.importorskip("llama_index.core.base.base_retriever")
    app = tmp_path / "app.py"
    app.write_text('''import asyncio
import json
import os
from pathlib import Path
from time import monotonic, sleep

from llama_index.core.base.base_retriever import BaseRetriever
from llama_index.core.schema import NodeWithScore, TextNode
from agenticdome_sdk import protect
from agenticdome_sdk.llamaindex import AgenticDomeLlamaIndexFirewall

mode = os.environ["FIXTURE_MODE"]
texts = ["fixture first document", "fixture second document"]
nodes = [NodeWithScore(node=TextNode(text=text), score=0.9) for text in texts]

class FixtureRetriever(BaseRetriever):
    def _retrieve(self, query_bundle):
        assert query_bundle.query_str == "fixture lookup"
        return nodes

retriever = FixtureRetriever()
if mode == "async":
    result = asyncio.run(retriever.aretrieve("fixture lookup"))
elif mode == "manual":
    firewall = AgenticDomeLlamaIndexFirewall()
    result = firewall.wrap_retriever(retriever, agent_id="fixture-agent", session_id="fixture-manual").retrieve("fixture lookup")
else:
    result = retriever.retrieve("fixture lookup")
assert all(result[index] is node and node.node.text == texts[index] for index, node in enumerate(nodes))
nodes[0].node.text = "mutated after native return"
Path(__file__).with_name("application-proceeded").touch()
count = int(mode in {"sync", "async"})
deadline = monotonic() + 4
while protect()["observe_queue"]["sent"] < count and monotonic() < deadline:
    sleep(0.005)
assert protect()["observe_queue"] == {"sent": count, "dropped": 0, "failed": 0}
print(json.dumps(protect()))
''')
    seen = []

    class Runtime(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            observed = request["policy_context"].get("sdk_surface") == "retrieval"
            marker = tmp_path / "application-proceeded"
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
                AGENTICDOME_REPORT_INCIDENTS="false",
                AGENTICDOME_SURFACES="tool_call" if mode == "disabled" else "retrieval",
                FIXTURE_MODE=mode,
            )
        finally:
            runtime.shutdown()
            server.join(timeout=3)

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout.splitlines()[-1])
    if mode in {"sync", "async"}:
        [(request, app_proceeded)] = seen
        assert app_proceeded
        assert request["text"] == "fixture first document\n\nfixture second document"
        assert request["session_id"] and request["session_id"] == request["policy_context"]["session_id"]
        assert request["policy_context"]["sdk_surface_mode"] == "observe"
        assert request["agent_id"] == "fixture-agent"
        assert any(row["framework"] == "llamaindex" and row["surface"] == "retrieval"
                   for row in report["hooked"])
    elif mode == "manual":
        assert [request["text"] for request, _ in seen] == ["fixture first document", "fixture second document"]
        assert all(request["session_id"] == "fixture-manual" and "sdk_surface" not in request["policy_context"]
                   for request, _ in seen)
        assert any(row["framework"] == "llamaindex" and row["reason"] == "manual_integration_present"
                   for row in report["skipped"])
    else:
        assert not seen
        assert any(row["framework"] == "llamaindex" and row["surface"] == "retrieval"
                   for row in report["disabled"])
    assert "fixture first document" not in result.stderr

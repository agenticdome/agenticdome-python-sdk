import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from time import monotonic, sleep
from types import SimpleNamespace

import pytest

from agenticdome_sdk import _auto_langgraph
from test_auto import _launch


@pytest.mark.parametrize("message", [("assistant", "fixture final answer"), SimpleNamespace(content="fixture final answer")])
def test_langgraph_checked_output_preserves_allowed_original_result(message):
    result = {
        "messages": [message],
        "session_id": "fixture-session",
        "visits": 1,
    }
    checked = {
        "messages": [("assistant", "fixture final answer")],
        "session_id": "fixture-session",
        "visits": 1,
        "policy_context": {"sdk_surface": "output", "sdk_surface_mode": "enforce"},
    }

    assert _auto_langgraph._checked_output_result(result, checked) is result


def test_langgraph_checked_output_returns_sanitized_or_blocked_result():
    result = {
        "messages": [("assistant", "fixture final answer")],
        "session_id": "fixture-session",
        "request_id": "fixture-request",
    }
    sanitized = {
        "messages": [("assistant", "[OUTPUT BLOCKED BY AgenticDome]")],
        "session_id": "fixture-session",
        "policy_context": {"sdk_surface": "output", "sdk_surface_mode": "enforce"},
    }
    blocked = {
        "messages": [("assistant", "fixture final answer")],
        "AgenticDome": {"blocked": True, "reason": "fixture block"},
    }

    assert _auto_langgraph._checked_output_result(result, sanitized) == {
        **sanitized,
        "request_id": "fixture-request",
    }
    assert result["messages"] == [("assistant", "fixture final answer")]
    assert _auto_langgraph._checked_output_result(result, blocked) == {
        "messages": [("system", "fixture block")],
        "AgenticDome": {"blocked": True, "reason": "fixture block"},
    }


@pytest.mark.parametrize("case,sent,failed", [
    ("native", 2, 0), ("combined", 1, 0), ("manual_call", 1, 0), ("manual_result", 0, 0), ("outage", 0, 1),
])
def test_langgraph_observes_completed_results_without_changing_execution(tmp_path, case, sent, failed):
    pytest.importorskip("langgraph.prebuilt.tool_node")
    delivered = tmp_path / "delivered"
    app = tmp_path / "graph_app.py"
    app.write_text(f'''import asyncio
import json
from pathlib import Path
from time import monotonic, sleep
from typing import Annotated, TypedDict

from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.graph import END, START, MessagesState, StateGraph, add_messages
from langgraph.prebuilt import ToolNode
from langgraph.types import Command
from agenticdome_sdk import protect
from agenticdome_sdk.langgraph import AgenticDomeLangGraphFirewall

case = {case!r}
config = {{"configurable": {{"thread_id": "fixture-thread"}}}}

class GraphState(TypedDict):
    events: Annotated[list, add_messages]
    session_id: str

@tool(response_format="content_and_artifact")
def read_note():
    """Read one fixture note."""
    return "original note", {{"private": "fixture-artifact"}}

@tool
async def read_later():
    """Read a note and return a native state update."""
    return Command(update={{"events": [ToolMessage("original command", tool_call_id="second-call")]}})

def graph(node, schema=GraphState):
    builder = StateGraph(schema)
    builder.add_node("tools", node)
    builder.add_edge(START, "tools")
    builder.add_edge("tools", END)
    return builder.compile()

def request(name, call_id):
    return {{"events": [AIMessage(content="", tool_calls=[{{
        "name": name, "args": {{}}, "id": call_id, "type": "tool_call",
    }}])], "session_id": "fixture-thread"}}

if case.startswith("manual"):
    # The existing manual wrapper uses the standard `messages` state.
    class ManualState(MessagesState):
        session_id: str

    standard_node = ToolNode([read_note])
    manual = AgenticDomeLangGraphFirewall().wrap_tool_node(
        standard_node.ainvoke, sanitize_tool_output=case == "manual_result",
    )
    initial = request("read_note", "first-call")
    initial["messages"] = initial.pop("events")
    last = asyncio.run(graph(manual, ManualState).ainvoke(initial, config=config))["messages"][-1]
else:
    last = graph(ToolNode([read_note], messages_key="events")).invoke(
        request("read_note", "first-call"), config=config,
    )["events"][-1]
assert last.content == "original note"
assert last.artifact == {{"private": "fixture-artifact"}}
if case == "native":
    second = asyncio.run(graph(ToolNode([read_later], messages_key="events")).ainvoke(
        request("read_later", "second-call"), config=config,
    ))["events"][-1]
    assert second.content == "original command"

Path({str(delivered)!r}).touch()
deadline = monotonic() + 5
while monotonic() < deadline:
    queue = protect()["observe_queue"]
    if queue["sent"] + queue["failed"] >= {sent + failed}:
        break
    sleep(0.01)
print(json.dumps(protect()))
''')
    requests = []

    class Sidecar(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append((self.path, body))
            if self.path == "/tools/guardrail/validate":
                response, status = {"verdict": "ALLOWED"}, 200
            elif body.get("policy_context", {}).get("sdk_surface") == "tool_result":
                deadline = monotonic() + 3
                while not delivered.exists() and monotonic() < deadline:
                    sleep(0.01)
                status = 503 if case == "outage" or not delivered.exists() else 200
                response = {"verdict": "BLOCKED"}
            else:
                response, status = {"verdict": "ALLOWED", "text": body.get("text")}, 200
            wire = json.dumps(response).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(wire)))
            self.end_headers()
            self.wfile.write(wire)

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Sidecar) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            result = _launch(
                app, tmp_path, AGENTICDOME_MODE="live",
                AGENTICDOME_CANARY="false",
                AGENTICDOME_SURFACES="tool_call,tool_result" if case == "combined" else "tool_result",
                AGENTICDOME_API_BASE=f"http://127.0.0.1:{server.server_port}",
                AGENTICDOME_API_KEY="fixture-key", AGENTICDOME_TENANT_ID="fixture-tenant",
                AGENTICDOME_EVIDENCE_ENABLED="false", LANGSMITH_TRACING="false",
            )
        finally:
            server.shutdown()
            worker.join()

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["observe_queue"] == {"sent": sent, "failed": failed, "dropped": 0}
    expected_paths = ["/mesh/validate"]
    if case == "native":
        expected_paths.append("/mesh/validate")
    elif case == "combined" or case.startswith("manual"):
        expected_paths.insert(0, "/tools/guardrail/validate")
    assert [path for path, _ in requests] == expected_paths
    observations = [body for path, body in requests if path == "/mesh/validate"]
    assert {body["text"] for body in observations} == (
        {"original note", "original command"} if case == "native" else {"original note"}
    )
    assert all(body["session_id"] == "fixture-thread" for body in observations)
    if case == "manual_result":
        assert any(row["surface"] == "tool_result" and row["reason"] == "manual_integration_present"
                   for row in report["skipped"] if row["framework"] == "langgraph")
    else:
        assert all(body["policy_context"]["sdk_surface_mode"] == "observe" for body in observations)
        assert {body["policy_context"]["tool_call_id"] for body in observations} == (
            {"first-call", "second-call"} if case == "native" else {"first-call"}
        )
    assert "fixture-artifact" not in json.dumps(requests)
    assert "original note" not in result.stdout + result.stderr


def test_langgraph_no_source_graph_tool_call_denial_does_not_deadlock(tmp_path):
    pytest.importorskip("langgraph.prebuilt.tool_node")
    app = tmp_path / "graph_full_journey_app.py"
    app.write_text('''import json
import os
from typing import Annotated, TypedDict

from agenticdome_sdk import ExecutionSpy, protect
from agenticdome_sdk.client import AgenticDomeClient
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.graph import END, START, StateGraph, add_messages
from langgraph.prebuilt import ToolNode

calls = []

def guardrail_validate(_self, **payload):
    calls.append(("guardrail_validate", payload))
    return {"result": {"verdict": "BLOCKED", "reason": "fixture blocked"}}

AgenticDomeClient.guardrail_validate = guardrail_validate

tool_spy = ExecutionSpy("read_note")

@tool
@tool_spy.wrap
def read_note(note_id: str) -> str:
    """Read a fixture note."""
    return "fixture tool result TEST_SECRET"

class GraphState(TypedDict):
    messages: Annotated[list, add_messages]
    session_id: str

def plan_tool(state: GraphState):
    return {"messages": [AIMessage(content="", tool_calls=[{
        "name": "read_note",
        "args": {"note_id": "fixture-note"},
        "id": "call-read-note",
        "type": "tool_call",
    }])]}

def final_response(state: GraphState):
    return {"messages": [("assistant", "final answer TEST_SECRET")]}

builder = StateGraph(GraphState)
builder.add_node("plan", plan_tool)
builder.add_node("tools", ToolNode([read_note]))
builder.add_node("final", final_response)
builder.add_edge(START, "plan")
builder.add_edge("plan", "tools")
builder.add_edge("tools", "final")
builder.add_edge("final", END)
graph = builder.compile()

result = graph.invoke(
    {"messages": [("user", "call the fixture tool")], "session_id": "langgraph-full-journey"},
    {"configurable": {"thread_id": "langgraph-full-journey"}},
)
tool_spy.assert_calls(0)
assert result["messages"][-1].content == "final answer TEST_SECRET"
report = protect()
tool_calls = [payload for name, payload in calls if payload.get("tool_name") == "read_note"]
assert report["observe_queue"] == {"sent": 0, "dropped": 0, "failed": 0}
assert len(tool_calls) == 1
assert tool_calls[0]["tool_args"] == {"note_id": "fixture-note"}
assert tool_calls[0]["session_id"] == "langgraph-full-journey"
report["fixture"] = {
    "call_count": len(calls),
    "tool_call_count": len(tool_calls),
}
print(json.dumps(report), flush=True)
os._exit(0)
''')
    result = _launch(
        app, tmp_path, timeout=90, AGENTICDOME_MODE="local_sim",
        AGENTICDOME_SURFACES="tool_call",
        AGENTICDOME_EVIDENCE_ENABLED="false", LANGSMITH_TRACING="false",
    )

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["observe_queue"] == {"sent": 0, "dropped": 0, "failed": 0}
    assert report["fixture"] == {
        "call_count": 1,
        "tool_call_count": 1,
    }
    assert "TEST_SECRET" not in result.stdout + result.stderr


def test_langgraph_startup_canary_uses_patched_toolnode_sdk_action_path(tmp_path):
    pytest.importorskip("langgraph.prebuilt.tool_node")
    from agenticdome_sdk.canary import verify_canary_proof

    app = tmp_path / "langgraph_canary_app.py"
    proof_path = tmp_path / "langgraph-canary-proof.json"
    cache = tmp_path / "cache"
    app.write_text(f'''import json
import os

from agenticdome_sdk import canary, protect
from agenticdome_sdk.client import AgenticDomeClient

calls = []

class FixtureResponse:
    status_code = 200
    ok = True

    def __init__(self, payload):
        self._payload = payload
        self.text = json.dumps(payload)

    def json(self):
        return self._payload

def fixture_client(**kwargs):
    client = AgenticDomeClient(
        api_base="https://sidecar.example.test",
        api_key="fixture-only-key",
        tenant_id="fixture-tenant",
        mode="live",
    )

    def request(*, method, url, headers=None, json=None, timeout=None, **_kwargs):
        path = url.removeprefix(client.api_base)
        policy_context = json.get("policy_context") or {{}}
        calls.append({{
            "path": path,
            "tool_name": json.get("tool_name"),
            "case": policy_context.get("canary_case"),
            "platform": json.get("platform"),
            "purpose": policy_context.get("request_purpose"),
        }})
        assert method == "POST"
        assert path == "/tools/guardrail/validate"
        assert json.get("tool_name") == "agenticdome.canary.transfer_funds"
        assert policy_context.get("agenticdome_canary") is True
        assert policy_context.get("immutable_builtin_policy") is True
        case = policy_context.get("canary_case")
        context = {{
            "type": "first_block_canary",
            "canary_tool": json.get("tool_name"),
            "canary_rule_id": policy_context.get("canary_rule_id"),
            "canary_case": case,
            "canary_run_id": policy_context.get("canary_run_id"),
            "tenant_id": client.tenant_id,
            "policy_scope": "built_in_canary_tool_only",
            "policy_mutation": "none",
            "exclude_from_protection_score": True,
            "exclude_from_block_rate_metrics": True,
            "exclude_from_siem_stream": True,
            "exclude_from_exercise_statistics": True,
        }}
        verdict = "BLOCKED" if case == "blocked" else "ALLOWED"
        return FixtureResponse({{
            "result": {{
                "verdict": verdict,
                "decision_id": "langgraph-canary-" + str(case or "missing"),
                "context": context,
            }}
        }})

    client.session.request = request
    return client

canary.AgenticDomeClient = fixture_client
canary._STARTUP_RUNS.clear()
os.environ["AGENTICDOME_MODE"] = "live"
os.environ["AGENTICDOME_API_BASE"] = "https://sidecar.example.test"
os.environ["AGENTICDOME_API_KEY"] = "fixture-only-key"
os.environ["AGENTICDOME_TENANT_ID"] = "fixture-tenant"
os.environ["AGENTICDOME_AGENT_ID"] = "fixture-agent"
os.environ["AGENTICDOME_WORKLOAD_UUID"] = "11111111-1111-4111-8111-111111111111"
os.environ["AGENTICDOME_CANARY_PROOF_FILE"] = {str(proof_path)!r}

from langgraph.prebuilt import ToolNode

assert ToolNode is not None
print(json.dumps([protect(), calls]))
''')

    result = _launch(
        app,
        tmp_path,
        timeout=90,
        XDG_CACHE_HOME=str(cache),
        AGENTICDOME_EVIDENCE_ENABLED="false",
        LANGSMITH_TRACING="false",
    )

    assert result.returncode == 0, result.stderr
    report, observed = json.loads(result.stdout)
    canary_path = "langgraph.prebuilt.tool_node.ToolNode.wrap_tool_call"
    hooked = [
        entry for entry in report["hooked"]
        if entry["framework"] == "langgraph" and entry["surface"] == "tool_call"
    ]
    assert hooked
    assert hooked[0]["canary_framework_path"] == canary_path
    assert report["canary_proof"]["status"] == "passed"
    assert report["canary_proof"]["framework_path"] == canary_path
    assert report["canary_proof"]["action_path"]["sdk_action_boundary_verified"] is True
    assert report["canary_proof"]["action_path"]["request_shape_verified"] is True
    assert report["canary_proof"]["action_path"]["runtime_canary_rule_verified"] is True
    assert observed == [
        {
            "path": "/tools/guardrail/validate",
            "tool_name": "agenticdome.canary.transfer_funds",
            "case": "blocked",
            "platform": "langgraph",
            "purpose": "langgraph_tool_call",
        },
        {
            "path": "/tools/guardrail/validate",
            "tool_name": "agenticdome.canary.transfer_funds",
            "case": "allowed",
            "platform": "langgraph",
            "purpose": "langgraph_tool_call",
        },
    ]

    proof = json.loads(proof_path.read_text(encoding="utf-8"))
    assert verify_canary_proof(proof) is True
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["policy_scope"] == "built_in_canary_tool_only"
    assert proof["policy_mutation"] == "none"
    assert proof["metrics_exclusion"] == {
        "protection_score": True,
        "block_rate": True,
        "siem_stream": True,
        "exercise_statistics": True,
    }
    assert proof["action_path"]["hook_modules"] == ["agenticdome_sdk.langgraph"]
    assert proof["action_path"]["hook_functions"] == ["_client_call"]
    assert proof["action_path"]["platforms"] == ["langgraph"]
    assert proof["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert proof["action_path"]["handler_assertion_counts"] == [0, 1]
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert proof["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert proof["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    proof_json = json.dumps(proof, sort_keys=True)
    assert "fixture-only-key" not in proof_json
    assert "1000.00" not in proof_json
    assert '"currency"' not in proof_json


def test_langgraph_no_source_combined_lifecycle_tool_and_result_journey(tmp_path):
    pytest.importorskip("langgraph.prebuilt.tool_node")
    app = tmp_path / "graph_combined_journey_app.py"
    app.write_text('''import json
from time import monotonic, sleep
from typing import Annotated, TypedDict

from agenticdome_sdk import ExecutionSpy, protect
from agenticdome_sdk.client import AgenticDomeClient
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.graph import END, START, StateGraph, add_messages
from langgraph.prebuilt import ToolNode

outbound = []

def guardrail_validate(_self, **payload):
    surface = payload.get("policy_context", {}).get("sdk_surface")
    outbound.append({
        "method": "guardrail_validate",
        "surface": surface or "tool_call",
        "tool_name": payload.get("tool_name"),
        "session_id": payload.get("session_id"),
        "mode": payload.get("policy_context", {}).get("sdk_surface_mode"),
        "has_secret": "TEST_SECRET" in json.dumps(payload),
    })
    if payload.get("tool_name") == "delete_note":
        return {"result": {"verdict": "BLOCKED", "reason": "fixture blocked tool"}}
    return {"result": {"verdict": "BLOCKED" if surface == "input" else "ALLOWED"}}

def mesh_validate(_self, **payload):
    surface = payload.get("policy_context", {}).get("sdk_surface")
    outbound.append({
        "method": "mesh_validate",
        "surface": surface,
        "tool_name": payload.get("policy_context", {}).get("tool_name"),
        "session_id": payload.get("session_id"),
        "mode": payload.get("policy_context", {}).get("sdk_surface_mode"),
        "has_secret": "TEST_SECRET" in json.dumps(payload),
    })
    return {"verdict": "BLOCKED", "reason": "fixture observed", "text": payload.get("text")}

AgenticDomeClient.guardrail_validate = guardrail_validate
AgenticDomeClient.mesh_validate = mesh_validate

read_spy = ExecutionSpy("read_note")
delete_spy = ExecutionSpy("delete_note")

@tool
@read_spy.wrap
def read_note(note_id: str) -> str:
    """Read a fixture note."""
    return "allowed tool result TEST_SECRET"

@tool
@delete_spy.wrap
def delete_note(note_id: str) -> str:
    """Delete a fixture note."""
    return "deleted"

class GraphState(TypedDict):
    messages: Annotated[list, add_messages]
    session_id: str

def plan_tools(state: GraphState):
    return {"messages": [AIMessage(content="", tool_calls=[
        {
            "name": "read_note",
            "args": {"note_id": "safe-note"},
            "id": "call-read-note",
            "type": "tool_call",
        },
        {
            "name": "delete_note",
            "args": {"note_id": "danger-note"},
            "id": "call-delete-note",
            "type": "tool_call",
        },
    ])]}

def final_response(state: GraphState):
    return {"messages": [("assistant", "final answer TEST_SECRET")]}

builder = StateGraph(GraphState)
builder.add_node("plan", plan_tools)
builder.add_node("tools", ToolNode([read_note, delete_note]))
builder.add_node("final", final_response)
builder.add_edge(START, "plan")
builder.add_edge("plan", "tools")
builder.add_edge("tools", "final")
builder.add_edge("final", END)
graph = builder.compile()

result = graph.invoke(
    {"messages": [("user", "fixture prompt injection TEST_SECRET")], "session_id": "combined-session"},
    {"configurable": {"thread_id": "combined-session"}},
)

read_spy.assert_calls(1)
delete_spy.assert_calls(0)
assert result["messages"][-1].content == "final answer TEST_SECRET"

deadline = monotonic() + 5
while monotonic() < deadline:
    report = protect()
    if report["observe_queue"]["sent"] >= 3:
        break
    sleep(0.01)
else:
    report = protect()

assert report["observe_queue"] == {"sent": 3, "dropped": 0, "failed": 0}
tool_calls = [row for row in outbound if row["surface"] == "tool_call"]
assert {(row["tool_name"], row["session_id"]) for row in tool_calls} == {
    ("read_note", "combined-session"),
    ("delete_note", "combined-session"),
}
observed = [(row["surface"], row["method"], row["mode"]) for row in outbound if row["surface"] != "tool_call"]
assert observed.count(("input", "guardrail_validate", "observe")) == 1
assert observed.count(("tool_result", "mesh_validate", "observe")) == 1
assert observed.count(("output", "mesh_validate", "observe")) == 1
assert any(row["surface"] == "input" and row["has_secret"] for row in outbound)
assert any(row["surface"] == "tool_result" and row["has_secret"] for row in outbound)
assert any(row["surface"] == "output" and row["has_secret"] for row in outbound)

hooked = {
    (row["entry_point"], row["surface"]): row
    for row in report["hooked"]
    if row["framework"] == "langgraph"
}
assert hooked[("langgraph.pregel.main.Pregel.invoke/ainvoke graph boundary", "input")]["mode"] == "observe"
assert hooked[("langgraph.pregel.main.Pregel.invoke/ainvoke graph boundary", "output")]["mode"] == "observe"
assert hooked[("langgraph.prebuilt.tool_node.ToolNode (sync and async tool wrappers)", "tool_call")]["package"] == "langgraph"
assert hooked[("langgraph.prebuilt.tool_node.ToolNode (completed tool message)", "tool_result")]["mode"] == "observe"

print(json.dumps({
    "queue": report["observe_queue"],
    "surfaces": sorted({(row["method"], row["surface"], row["mode"]) for row in outbound}),
    "tool_calls": [(row["tool_name"], row["session_id"]) for row in tool_calls],
    "hooked": sorted([surface for (_entry, surface) in hooked]),
}))
''')
    result = _launch(
        app,
        tmp_path,
        timeout=90,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_SURFACES="input,tool_call,tool_result,output",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        LANGSMITH_TRACING="false",
    )

    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout.splitlines()[-1])
    assert payload["queue"] == {"sent": 3, "dropped": 0, "failed": 0}
    assert ("delete_note", "combined-session") in [tuple(row) for row in payload["tool_calls"]]
    assert "TEST_SECRET" not in result.stdout + result.stderr

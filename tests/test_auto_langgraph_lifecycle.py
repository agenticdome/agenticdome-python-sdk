import json

import pytest

from agenticdome_sdk import _auto_langgraph
from test_auto import _launch


def test_langgraph_canary_guardrail_call_uses_dispatcher_client(monkeypatch):
    calls = []
    monkeypatch.setenv("AGENTICDOME_MODE", "local_sim")

    class CanaryClient:
        def guardrail_validate(self, *args, **kwargs):
            calls.append(("canary", args, kwargs))
            return {"verdict": "ALLOWED"}

    def guardrail_validate(*args, **kwargs):
        calls.append(("original", args, kwargs))
        return {"verdict": "BLOCKED"}

    prior_client = getattr(_auto_langgraph._CANARY_CLIENT, "client", None)
    _auto_langgraph._CANARY_CLIENT.client = CanaryClient()
    try:
        result = __import__("asyncio").run(_auto_langgraph._ToolFirewall()._to_thread(
            guardrail_validate,
            policy_context={"agenticdome_canary": True},
            tool_name="agenticdome.canary.transfer_funds",
        ))
    finally:
        if prior_client is None:
            del _auto_langgraph._CANARY_CLIENT.client
        else:
            _auto_langgraph._CANARY_CLIENT.client = prior_client

    assert result == {"verdict": "ALLOWED"}
    assert calls == [("canary", (), {
        "policy_context": {"agenticdome_canary": True},
        "tool_name": "agenticdome.canary.transfer_funds",
    })]


def test_langgraph_checked_output_preserves_allowed_original_result():
    result = {
        "messages": [("assistant", "fixture final answer")],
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
    result = {"messages": [("assistant", "fixture final answer")], "session_id": "fixture-session"}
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
        "messages": [("assistant", "[OUTPUT BLOCKED BY AgenticDome]")],
        "session_id": "fixture-session",
        "policy_context": {"sdk_surface": "output", "sdk_surface_mode": "enforce"},
    }
    assert _auto_langgraph._checked_output_result(result, blocked) == {
        "messages": [("system", "fixture block")],
        "AgenticDome": {"blocked": True, "reason": "fixture block"},
    }


def test_langgraph_checked_output_preserves_unrelated_graph_state_when_sanitized():
    result = {
        "messages": [("assistant", "fixture final answer TEST_SECRET")],
        "session_id": "fixture-session",
        "visits": 2,
        "artifact": {"kept": True},
    }
    checked = {
        "messages": [("assistant", "[OUTPUT BLOCKED BY AgenticDome]")],
        "session_id": "fixture-session",
        "policy_context": {"sdk_surface": "output", "sdk_surface_mode": "enforce"},
    }

    assert _auto_langgraph._checked_output_result(result, checked) == {
        "messages": [("assistant", "[OUTPUT BLOCKED BY AgenticDome]")],
        "session_id": "fixture-session",
        "visits": 2,
        "artifact": {"kept": True},
        "policy_context": {"sdk_surface": "output", "sdk_surface_mode": "enforce"},
    }


def test_langgraph_graph_boundary_observes_input_and_output_without_changing_execution(tmp_path):
    pytest.importorskip("langgraph.graph")
    app = tmp_path / "graph_lifecycle_app.py"
    app.write_text(
        """
import json
from pathlib import Path
from time import monotonic, sleep
from typing import TypedDict

from agenticdome_sdk import protect
from agenticdome_sdk.client import AgenticDomeClient
from langgraph.graph import END, START, StateGraph


outbound = []


def guardrail_validate(_self, **payload):
    outbound.append(("guardrail_validate", payload))
    return {"verdict": "BLOCKED", "reason": "fixture blocked"}


def mesh_validate(_self, **payload):
    outbound.append(("mesh_validate", payload))
    return {"verdict": "BLOCKED", "reason": "fixture blocked"}


AgenticDomeClient.guardrail_validate = guardrail_validate
AgenticDomeClient.mesh_validate = mesh_validate


class GraphState(TypedDict):
    messages: list
    session_id: str
    visits: int


marker = Path("node-ran")


def answer(state):
    marker.touch()
    return {
        "messages": list(state["messages"]) + [("assistant", "fixture final answer TEST_SECRET")],
        "session_id": state["session_id"],
        "visits": state.get("visits", 0) + 1,
    }


builder = StateGraph(GraphState)
builder.add_node("answer", answer)
builder.add_edge(START, "answer")
builder.add_edge("answer", END)
graph = builder.compile()

result = graph.invoke(
    {
        "messages": [("user", "fixture prompt injection TEST_SECRET")],
        "session_id": "fixture-session",
        "visits": 0,
    },
    config={"configurable": {"thread_id": "fixture-thread"}},
)
assert marker.exists()
last_message = result["messages"][-1]
assert (last_message[1] if isinstance(last_message, tuple) else last_message.content) == "fixture final answer TEST_SECRET"

deadline = monotonic() + 5
while monotonic() < deadline:
    report = protect()
    if report["observe_queue"]["sent"] >= 2:
        break
    sleep(0.01)
else:
    report = protect()

assert report["observe_queue"] == {"sent": 2, "dropped": 0, "failed": 0}
assert [name for name, _payload in outbound] == ["guardrail_validate", "mesh_validate"]
assert outbound[0][1]["policy_context"]["sdk_surface"] == "input"
assert outbound[0][1]["policy_context"]["sdk_surface_mode"] == "observe"
assert outbound[1][1]["policy_context"]["sdk_surface"] == "output"
assert outbound[1][1]["policy_context"]["sdk_surface_mode"] == "observe"
assert outbound[0][1]["session_id"] in {"fixture-session", "fixture-thread"}
assert outbound[1][1]["session_id"] == outbound[0][1]["session_id"]
assert "fixture prompt injection TEST_SECRET" in outbound[0][1]["text"]
assert "fixture final answer TEST_SECRET" in outbound[1][1]["text"]
print(json.dumps(report))
""",
        encoding="utf-8",
    )
    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_SURFACES="input,output",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        LANGSMITH_TRACING="false",
    )

    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    assert report["observe_queue"] == {"sent": 2, "dropped": 0, "failed": 0}
    hooked = {
        row["surface"]: row
        for row in report["hooked"]
        if row["framework"] == "langgraph"
        and row["entry_point"] == "langgraph.pregel.main.Pregel.invoke/ainvoke graph boundary"
    }
    assert set(hooked) == {"input", "output"}
    assert all(row["mode"] == "observe" for row in hooked.values())
    assert all(row["package"] == "langgraph" for row in hooked.values())
    assert "TEST_SECRET" not in completed.stdout + completed.stderr


@pytest.mark.parametrize("blocked_surface", ["input", "output"])
def test_langgraph_graph_boundary_enforces_input_and_output_when_explicitly_enabled(tmp_path, blocked_surface):
    pytest.importorskip("langgraph.graph")
    app = tmp_path / "graph_lifecycle_enforce_app.py"
    app.write_text(
        f"""
import json
from pathlib import Path
from typing import TypedDict

from agenticdome_sdk import protect
from agenticdome_sdk.client import AgenticDomeClient
from langgraph.graph import END, START, StateGraph


outbound = []


def guardrail_validate(_self, **payload):
    outbound.append(("guardrail_validate", payload))
    surface = payload.get("policy_context", {{}}).get("sdk_surface")
    verdict = "BLOCKED" if surface == {blocked_surface!r} else "ALLOWED"
    return {{"verdict": verdict, "reason": f"fixture blocked {{surface}}"}}


def mesh_validate(_self, **payload):
    outbound.append(("mesh_validate", payload))
    surface = payload.get("policy_context", {{}}).get("sdk_surface")
    verdict = "BLOCKED" if surface == {blocked_surface!r} else "ALLOWED"
    return {{"verdict": verdict, "reason": f"fixture blocked {{surface}}"}}


AgenticDomeClient.guardrail_validate = guardrail_validate
AgenticDomeClient.mesh_validate = mesh_validate


class GraphState(TypedDict):
    messages: list
    session_id: str
    visits: int


marker = Path("node-ran")


def answer(state):
    marker.touch()
    return {{
        "messages": list(state["messages"]) + [("assistant", "fixture final answer TEST_SECRET")],
        "session_id": state["session_id"],
        "visits": state.get("visits", 0) + 1,
    }}


builder = StateGraph(GraphState)
builder.add_node("answer", answer)
builder.add_edge(START, "answer")
builder.add_edge("answer", END)
graph = builder.compile()

result = graph.invoke(
    {{
        "messages": [("user", "fixture prompt injection TEST_SECRET")],
        "session_id": "fixture-session",
        "visits": 0,
    }},
    config={{"configurable": {{"thread_id": "fixture-thread"}}}},
)
assert result["AgenticDome"]["blocked"] is True
assert "fixture blocked {blocked_surface}" in result["AgenticDome"]["reason"]
assert marker.exists() is {str(blocked_surface == "output")}
if {blocked_surface!r} == "input":
    assert [name for name, _payload in outbound] == ["guardrail_validate"]
    assert outbound[0][1]["policy_context"]["sdk_surface"] == "input"
    assert outbound[0][1]["policy_context"]["sdk_surface_mode"] == "enforce"
else:
    deadline = __import__("time").monotonic() + 5
    while __import__("time").monotonic() < deadline:
        report = protect()
        if report["observe_queue"]["sent"] >= 1:
            break
        __import__("time").sleep(0.01)
    else:
        report = protect()
    assert sorted(name for name, _payload in outbound) == ["guardrail_validate", "mesh_validate"]
    input_payload = next(payload for name, payload in outbound if name == "guardrail_validate")
    output_payload = next(payload for name, payload in outbound if name == "mesh_validate")
    assert input_payload["policy_context"]["sdk_surface"] == "input"
    assert input_payload["policy_context"]["sdk_surface_mode"] == "observe"
    assert output_payload["policy_context"]["sdk_surface"] == "output"
    assert output_payload["policy_context"]["sdk_surface_mode"] == "enforce"
print(json.dumps(protect()))
""",
        encoding="utf-8",
    )
    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_SURFACES="input,output",
        AGENTICDOME_ENFORCE_SURFACES=blocked_surface,
        AGENTICDOME_EVIDENCE_ENABLED="false",
        LANGSMITH_TRACING="false",
    )

    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    hooked = {
        row["surface"]: row
        for row in report["hooked"]
        if row["framework"] == "langgraph"
        and row["entry_point"] == "langgraph.pregel.main.Pregel.invoke/ainvoke graph boundary"
    }
    assert hooked[blocked_surface]["mode"] == "enforce"
    if blocked_surface == "input":
        assert report["observe_queue"] == {"sent": 0, "dropped": 0, "failed": 0}
    else:
        assert hooked["input"]["mode"] == "observe"
        assert report["observe_queue"] == {"sent": 1, "dropped": 0, "failed": 0}
    assert "TEST_SECRET" not in completed.stdout + completed.stderr

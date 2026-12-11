import importlib.metadata
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from types import ModuleType

import pytest

from agenticdome_sdk.hook_catalog import FRAMEWORK_HOOK_CATALOG, version_satisfies_certification
from test_auto import _launch


_PYDANTICAI_OPTIONAL_IMPORT_STUB = """
import sys
import types

if "jsonschema" not in sys.modules:
    jsonschema = types.ModuleType("jsonschema")
    class ValidationError(Exception):
        pass
    class SchemaError(Exception):
        pass
    def validate(*args, **kwargs):
        return None
    jsonschema.ValidationError = ValidationError
    jsonschema.SchemaError = SchemaError
    jsonschema.validate = validate
    sys.modules["jsonschema"] = jsonschema

import importlib.metadata
_agenticdome_original_version = importlib.metadata.version
def _agenticdome_fixture_version(package):
    if package == "pydantic-ai":
        return "2.31.1"
    return _agenticdome_original_version(package)
importlib.metadata.version = _agenticdome_fixture_version
"""


def _allow_broken_fixture_mcp_import():
    """Avoid the committed fixture venv's broken jsonschema draft-03 registry."""
    if "jsonschema" in sys.modules:
        return
    jsonschema = ModuleType("jsonschema")

    class ValidationError(Exception):
        pass

    class SchemaError(Exception):
        pass

    def validate(*_args, **_kwargs):
        return None

    jsonschema.ValidationError = ValidationError
    jsonschema.SchemaError = SchemaError
    jsonschema.validate = validate
    sys.modules["jsonschema"] = jsonschema


@pytest.mark.parametrize(
    "case",
    ["ordinary", "structured", "retained_by_model", "stream", "manual", "manual_tool", "manual_changed_tool", "opt_out"],
)
def test_pydanticai_native_observations(tmp_path, case):
    _allow_broken_fixture_mcp_import()
    pytest.importorskip("pydantic_ai.models.function")
    app = tmp_path / "app.py"
    app.write_text(
        _PYDANTICAI_OPTIONAL_IMPORT_STUB + """
import asyncio
import json
import os
from dataclasses import replace
from pathlib import Path

from agenticdome_sdk import protect
from agenticdome_sdk.pydantic import CyberSecFirewall
from pydantic_ai import Agent
from pydantic_ai.capabilities import Hooks
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import DeltaToolCall, FunctionModel

case = os.environ["FIXTURE_CASE"]
app_done = Path(os.environ["FIXTURE_DONE"])
prompt = "fixture customer prompt"
answer = "fixture model output"
uses_manual = case in {"manual", "manual_tool", "manual_changed_tool"}
uses_tool = case in {"ordinary", "structured", "retained_by_model", "manual_tool", "manual_changed_tool"}
model_steps = []
tool_steps = []
assert protect()["observe_queue"]["sent"] == 0

def needs_tool(messages):
    tool_results = [part.content for message in messages for part in message.parts if isinstance(part, ToolReturnPart)]
    model_steps.append(tool_results)
    return uses_tool and not tool_results

def fixture_model(messages, info):
    if needs_tool(messages):
        return ModelResponse(parts=[ToolCallPart("get_context", {})])
    return ModelResponse(parts=[TextPart(answer)])

async def fixture_stream(messages, info):
    if needs_tool(messages):
        yield {0: DeltaToolCall(name="get_context", json_args="{}")}
        return
    yield "fixture "
    await asyncio.sleep(0.02)
    yield "model output"

def get_context() -> str | dict[str, str]:
    tool_steps.append(True)
    if case == "structured":
        return {"retrieved": "fixture retrieved text"}
    return "fixture retrieved text"

custom = Hooks(id="fixture-app")

@custom.on.after_tool_execute
async def transform_tool_result(ctx, *, call, tool_def, args, result):
    if case == "manual_changed_tool":
        return result + " after app tool hook"
    return result

@custom.on.after_run
async def transform(ctx, *, result):
    if case == "ordinary":
        return replace(result, output=result.output + " after app hook")
    return result

capabilities = [custom]
if uses_manual:
    capabilities.append(CyberSecFirewall().create_hooks())
agent = Agent(
    FunctionModel(fixture_model, stream_function=fixture_stream),
    name="fixture-agent", instructions="fixture model instruction",
    capabilities=capabilities, tools=[get_context],
)
assert len(capabilities) == (2 if uses_manual else 1)

async def main():
    if case == "stream":
        async with agent.run_stream(prompt) as streamed:
            chunks = [chunk async for chunk in streamed.stream_text(delta=True, debounce_by=None)]
        assert chunks == ["fixture ", "model output"]
    else:
        result = await agent.run(prompt)
        if uses_tool:
            assert len(model_steps) == 2 and len(tool_steps) == 1, (case, model_steps, tool_steps)
        assert result.output == {
            "ordinary": answer + " after app hook",
            "structured": answer,
            "retained_by_model": answer,
            "manual": "fixture manual review",
            "manual_tool": "fixture manual review",
            "manual_changed_tool": "fixture manual review",
            "opt_out": answer,
        }[case]
    app_done.touch()
    expected = {
        "ordinary": 5, "structured": 5, "retained_by_model": 4, "stream": 3, "manual": 2,
        "manual_tool": 3, "manual_changed_tool": 3, "opt_out": 1,
    }[case]
    for _ in range(140):
        if protect()["observe_queue"]["sent"] >= expected:
            break
        await asyncio.sleep(0.025)
    print(json.dumps(protect()))

asyncio.run(main())
"""
    )
    app_done = tmp_path / "app-complete"
    observed = []
    completed_before_verdict = []

    class FixtureSidecar(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            context = body["policy_context"]
            surface = context.get("sdk_surface")
            observed.append((self.path, body["text"], body["agent_id"], body["session_id"], context))
            if surface:
                deadline = time.monotonic() + 3
                while not app_done.exists() and time.monotonic() < deadline:
                    time.sleep(0.005)
                completed_before_verdict.append(app_done.exists())
                response = {"verdict": "BLOCKED"}
            elif case.startswith("manual") and body["text"] == "fixture model output":
                response = {"verdict": "REDACTED", "sanitized_text": "fixture manual review"}
            else:
                response = {"verdict": "ALLOWED"}
            data = json.dumps(response).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), FixtureSidecar) as sidecar:
        worker = Thread(target=sidecar.serve_forever, daemon=True)
        worker.start()
        try:
            surfaces = {
                "opt_out": "input",
                "retained_by_model": "input,model_call,output,tool_call",
            }.get(case, "input,model_call,output,tool_call,tool_result")
            completed = _launch(
                app, tmp_path, FIXTURE_CASE=case, FIXTURE_DONE=str(app_done),
                AGENTICDOME_API_BASE=f"http://127.0.0.1:{sidecar.server_port}",
                AGENTICDOME_API_KEY="fixture-only-key", AGENTICDOME_TENANT_ID="fixture-tenant",
                AGENTICDOME_MODE="live", AGENTICDOME_EVIDENCE_ENABLED="false",
                AGENTICDOME_CANARY="false",
                AGENTICDOME_SURFACES=surfaces,
            )
        finally:
            sidecar.shutdown()
            worker.join()

    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    events = [event for event in observed if event[4].get("sdk_surface")]
    assert completed_before_verdict == [True] * len(events)
    assert [event[4]["sdk_surface"] for event in events] == {
        "ordinary": ["input", "model_call", "tool_result", "model_call", "output"],
        "structured": ["input", "model_call", "tool_result", "model_call", "output"],
        "retained_by_model": ["input", "model_call", "model_call", "output"],
        "stream": ["input", "model_call", "output"],
        "manual": ["input", "model_call"],
        "manual_tool": ["input", "model_call", "model_call"],
        "manual_changed_tool": ["input", "model_call", "model_call"],
        "opt_out": ["input"],
    }[case], [(event[1], event[4].get("sdk_surface")) for event in observed]
    assert report["observe_queue"] == {"sent": len(events), "failed": 0, "dropped": 0}
    assert {event[2] for event in events} == {"fixture-agent"}
    assert len({event[3] for event in events}) == 1
    assert all(event[4]["sdk_surface_mode"] == "observe" for event in events)
    assert events[0][1] == "fixture customer prompt"
    assert "fixture customer prompt" not in completed.stderr
    assert "fixture model output" not in completed.stderr
    if case in {"ordinary", "structured", "retained_by_model"}:
        assert [event[4].get("sdk_surface") for event in observed].count(None) == 1
        assert sum("fixture retrieved text" in event[1] for event in events) == 1
        assert all("fixture customer prompt" not in event[1] for event in events[1:])
    if case == "ordinary":
        assert events[2][1] == "fixture retrieved text"
        assert events[-1][1] == "fixture model output after app hook"
    if case == "structured":
        assert json.loads(events[2][1]) == {"retrieved": "fixture retrieved text"}
    if case == "stream":
        assert events[-1][1] == "fixture model output"
    if case == "manual":
        assert sum(event[4].get("sdk_surface") is None for event in observed) == 1
        assert any(row.get("surface") == "output" and row.get("reason") == "manual_integration_present"
                   for row in report["skipped"])
    if case in {"manual_tool", "manual_changed_tool"}:
        reviews = [event for event in observed if "fixture retrieved text" in event[1]]
        assert len(reviews) == (2 if case == "manual_changed_tool" else 1)
        assert reviews[0][4]["request_purpose"] == "pydanticai_tool_output_review"
        assert "sdk_surface" not in reviews[0][4]
        if case == "manual_changed_tool":
            assert reviews[1][4]["sdk_surface"] == "model_call"
            assert "fixture retrieved text after app tool hook" in reviews[1][1]
        assert any(row.get("surface") == "tool_result" and row.get("reason") == "manual_integration_present"
                   for row in report["skipped"])
    if case == "opt_out":
        disabled = [row for row in report["disabled"] if row["framework"] == "pydanticai"]
        assert {row["surface"] for row in disabled} == {
            "handoff", "model_call", "output", "retrieval", "tool_call", "tool_result",
        }
        assert all(row["package"] == "pydantic-ai" for row in disabled)
        assert all(row["version"] == "2.31.1" for row in disabled)


def test_pydanticai_reports_unsupported_native_handoff_and_retrieval_surfaces(tmp_path):
    _allow_broken_fixture_mcp_import()
    pytest.importorskip("pydantic_ai.models.function")
    app = tmp_path / "app.py"
    app.write_text(
        _PYDANTICAI_OPTIONAL_IMPORT_STUB + """
import json

from agenticdome_sdk import protect
from pydantic_ai import Agent
from pydantic_ai.models.function import FunctionModel

agent = Agent(FunctionModel(lambda messages, info: "fixture"), name="fixture-agent")
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_EVIDENCE_ENABLED="false",
    )

    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    unavailable = {
        row["surface"]: row for row in report["not_available"]
        if row["framework"] == "pydanticai"
        and row["entry_point"] == "pydantic_ai.Agent capabilities / FunctionToolset.call_tool"
    }
    assert set(unavailable) == {"handoff", "retrieval"}
    assert "no separate agent handoff or delegation event" in unavailable["handoff"]["reason"]
    assert "manual delegation helpers" in unavailable["handoff"]["reason"]
    assert "does not expose a separate retriever completion lifecycle event" in unavailable["retrieval"]["reason"]
    assert all(row["package"] == "pydantic-ai" for row in unavailable.values())
    assert {
        row["surface"] for row in report["not_available"]
        if row["framework"] == "pydanticai"
        and row["entry_point"] == "pydantic_ai.toolsets.function.FunctionToolset.call_tool (native function-tool boundary)"
    } == {"input", "model_call", "tool_result", "handoff", "retrieval", "output"}
    assert {
        row["surface"] for row in report["hooked"]
        if row["framework"] == "pydanticai"
    } == {"input", "model_call", "output", "tool_call", "tool_result"}
    assert {
        row["package"] for row in report["hooked"]
        if row["framework"] == "pydanticai"
    } == {"pydantic-ai"}


def test_installed_pydanticai_outside_certified_range_reports_skipped_without_surface_claims(tmp_path):
    try:
        installed_version = importlib.metadata.version("pydantic-ai")
    except importlib.metadata.PackageNotFoundError:
        pytest.skip("PydanticAI package not installed")
    certification = FRAMEWORK_HOOK_CATALOG["pydanticai"]["packages"]["pydantic-ai"]
    if version_satisfies_certification(installed_version, certification) is True:
        pytest.skip(f"PydanticAI {installed_version} is inside the certified range")
    _allow_broken_fixture_mcp_import()
    app = tmp_path / "app.py"
    app.write_text(
        _PYDANTICAI_OPTIONAL_IMPORT_STUB.replace(
            """def _agenticdome_fixture_version(package):
    if package == "pydantic-ai":
        return "2.31.1"
    return _agenticdome_original_version(package)
importlib.metadata.version = _agenticdome_fixture_version
""",
            "",
        )
        + """
import json

from agenticdome_sdk import protect
import pydantic_ai

print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_EVIDENCE_ENABLED="false",
    )

    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    skipped = {
        row["surface"]: row for row in report["skipped"]
        if row["framework"] == "pydanticai"
    }
    assert set(skipped) == {"input", "model_call", "tool_call", "tool_result", "handoff", "retrieval", "output"}
    assert all(row["reason"] == "outside_certified_range" for row in skipped.values())
    assert all(row["version"] == installed_version for row in skipped.values())
    assert not [row for row in report["hooked"] if row["framework"] == "pydanticai"]
    assert not [row for row in report["not_available"] if row["framework"] == "pydanticai"]


def test_pydanticai_unavailable_surfaces_respect_opt_out(tmp_path):
    _allow_broken_fixture_mcp_import()
    pytest.importorskip("pydantic_ai.models.function")
    app = tmp_path / "app.py"
    app.write_text(
        _PYDANTICAI_OPTIONAL_IMPORT_STUB + """
import json

from agenticdome_sdk import protect
from pydantic_ai import Agent
from pydantic_ai.models.function import FunctionModel

agent = Agent(FunctionModel(lambda messages, info: "fixture"), name="fixture-agent")
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_EVIDENCE_ENABLED="false",
        AGENTICDOME_SURFACES="handoff",
    )

    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    assert any(
        row["framework"] == "pydanticai" and row["surface"] == "handoff"
        for row in report["not_available"]
    )
    assert any(
        row["framework"] == "pydanticai" and row["surface"] == "retrieval"
        for row in report["disabled"]
    )
    disabled = [row for row in report["disabled"] if row["framework"] == "pydanticai"]
    assert all(row["package"] == "pydantic-ai" for row in disabled)
    assert all(row["version"] == "2.31.1" for row in disabled)
    assert not [row for row in report["hooked"] if row["framework"] == "pydanticai"]


def test_pydanticai_unavailable_surfaces_respect_toml_opt_out(tmp_path):
    _allow_broken_fixture_mcp_import()
    pytest.importorskip("pydantic_ai.models.function")
    (tmp_path / "agenticdome.toml").write_text(
        "[surfaces]\n"
        "input = false\n"
        "model_call = false\n"
        "tool_call = false\n"
        "tool_result = false\n"
        "output = false\n",
        encoding="utf-8",
    )
    app = tmp_path / "app.py"
    app.write_text(
        _PYDANTICAI_OPTIONAL_IMPORT_STUB + """
import json

from agenticdome_sdk import protect
from pydantic_ai import Agent
from pydantic_ai.models.function import FunctionModel

agent = Agent(FunctionModel(lambda messages, info: "fixture"), name="fixture-agent")
print(json.dumps(protect()))
"""
    )

    completed = _launch(
        app,
        tmp_path,
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_EVIDENCE_ENABLED="false",
    )

    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    unavailable = {
        row["surface"]: row for row in report["not_available"]
        if row["framework"] == "pydanticai"
    }
    assert set(unavailable) == {"handoff", "retrieval"}
    assert all(row["package"] == "pydantic-ai" for row in unavailable.values())
    assert all(row["version"] == "2.31.1" for row in unavailable.values())
    disabled = [row for row in report["disabled"] if row["framework"] == "pydanticai"]
    assert {row["surface"] for row in disabled} == {
        "input", "model_call", "output", "tool_call", "tool_result",
    }
    assert all(row["package"] == "pydantic-ai" for row in disabled)
    assert all(row["version"] == "2.31.1" for row in disabled)
    assert not [row for row in report["hooked"] if row["framework"] == "pydanticai"]

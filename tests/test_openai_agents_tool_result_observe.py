import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from time import monotonic, sleep

import pytest

from test_auto import _launch


@pytest.mark.parametrize("mode", ["auto", "disabled", "manual", "manual_call_only"])
def test_openai_native_tool_output_observation(tmp_path, mode):
    pytest.importorskip("agents")
    app = tmp_path / "app.py"
    app.write_text('''import asyncio
import json
import os
from dataclasses import replace
from pathlib import Path
from time import monotonic

from agents import Agent, FunctionTool, RunConfig, Runner
from agents.items import ModelResponse
from agents.models.interface import Model
from agents.tool_guardrails import ToolGuardrailFunctionOutput, ToolOutputGuardrail
from agents.usage import Usage
from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText
from agenticdome_sdk import protect
from agenticdome_sdk.openai_agents import AgenticDomeOpenAIAgentsFirewall

mode = os.environ["FIXTURE_MODE"]
result_text = "fixture private note contents"
performed = {"tool": 0, "model": 0, "application_guardrail": 0}

class FixtureFirewall(AgenticDomeOpenAIAgentsFirewall):
    async def _call_sync(self, fn, *args, **kwargs):
        return fn(*args, **kwargs)

async def read_note(context, args):
    assert json.loads(args) == {"note_id": "sample"}
    performed["tool"] += 1
    return result_text

def application_guardrail(data):
    assert data.output == result_text
    performed["application_guardrail"] += 1
    return ToolGuardrailFunctionOutput.allow()

guards = [ToolOutputGuardrail(guardrail_function=application_guardrail)]
tool = FunctionTool(name="read_note", description="Read a fixture note", on_invoke_tool=read_note,
                    params_json_schema={"type": "object", "properties": {"note_id": {"type": "string"}}},
                    tool_output_guardrails=guards)
if mode.startswith("manual"):
    handler = FixtureFirewall().wrap_tool_handler(
        tool_name=tool.name, handler=read_note, handler_args_format="json", sanitize_output=mode == "manual",
    )
    tool = replace(tool, on_invoke_tool=handler)
assert len(guards) == 1
tool = replace(tool)
assert len(tool.tool_output_guardrails) == (2 if mode in {"auto", "manual_call_only"} else 1)

class FixtureModel(Model):
    async def get_response(self, system_instructions, input, *args, **kwargs):
        performed["model"] += 1
        if performed["model"] == 1:
            output = ResponseFunctionToolCall(
                type="function_call", name="read_note", call_id="fixture-tool-call", arguments='{"note_id":"sample"}',
            )
        else:
            assert any(item.get("type") == "function_call_output" and item.get("output") == result_text for item in input)
            Path(__file__).with_name("tool-result-reached-model").touch()
            output = ResponseOutputMessage(
                id="fixture-response", role="assistant", type="message", status="completed",
                content=[ResponseOutputText(type="output_text", text="fixture reply", annotations=[])],
            )
        return ModelResponse(output=[output], usage=Usage(), response_id=None)

    async def stream_response(self, *args, **kwargs):
        raise AssertionError("This fixture uses the non-streaming model")

async def main():
    result = await Runner.run(
        Agent(name="fixture-native-agent", model=FixtureModel(), tools=[tool]), "Read a fixture note",
        context={"session_id": "fixture-run"}, run_config=RunConfig(tracing_disabled=True),
    )
    assert result.final_output == "fixture reply"
    assert performed == {"tool": 1, "model": 2, "application_guardrail": 1}
    expected = int(mode in {"auto", "manual_call_only"})
    deadline = monotonic() + 4
    while protect()["observe_queue"]["sent"] < expected and monotonic() < deadline:
        await asyncio.sleep(0.005)
    assert protect()["observe_queue"] == {"sent": expected, "dropped": 0, "failed": 0}
    print(json.dumps(protect()))

asyncio.run(main())
''')
    seen = []

    class Runtime(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            observed = request["policy_context"].get("sdk_surface") == "tool_result"
            model_proceeded = tmp_path / "tool-result-reached-model"
            deadline = monotonic() + 2
            while observed and not model_proceeded.exists() and monotonic() < deadline:
                sleep(0.005)
            seen.append((request, model_proceeded.exists()))
            response = b'{"verdict":"BLOCKED"}' if observed else b'{"verdict":"ALLOWED"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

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
                AGENTICDOME_EVIDENCE_ENABLED="false", AGENTICDOME_OPENAI_AGENTS_REPORT_INCIDENTS="false",
                AGENTICDOME_SURFACES="tool_call" if mode == "disabled" else "tool_call,tool_result",
                FIXTURE_MODE=mode,
            )
        finally:
            runtime.shutdown()
            server.join(timeout=3)

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout.splitlines()[-1])
    purposes = [request["policy_context"]["request_purpose"] for request, _ in seen]
    assert purposes == (["openai_agents_tool_call"] if mode == "disabled" else
                        ["openai_agents_tool_call", "openai_agents_output_review"])
    if mode != "disabled":
        request, model_proceeded = seen[-1]
        assert request["text"] == "fixture private note contents"
        assert request["session_id"] == "fixture-run"
        assert request["policy_context"]["tool_name"] == "read_note"
        if mode != "manual":
            assert request["agent_id"] == "fixture-native-agent"
            assert request["policy_context"]["tool_call_id"] == "fixture-tool-call"
            assert request["policy_context"]["sdk_surface_mode"] == "observe"
            assert model_proceeded
        else:
            assert "sdk_surface" not in request["policy_context"]
            assert not model_proceeded
    bucket = "skipped" if mode == "manual" else "disabled" if mode == "disabled" else "hooked"
    entry = next(row for row in report[bucket] if row["framework"] == "openai-agents" and row["surface"] == "tool_result")
    assert "FunctionTool.tool_output_guardrails" in entry["entry_point"]
    assert "fixture private note contents" not in result.stderr

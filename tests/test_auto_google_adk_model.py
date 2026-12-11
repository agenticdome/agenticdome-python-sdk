import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.metadata import version
from threading import Thread
from time import monotonic, sleep

import pytest

from agenticdome_sdk.hook_catalog import FRAMEWORK_HOOK_CATALOG, version_satisfies_certification

from test_auto import _launch


@pytest.mark.parametrize("case", ["observe", "manual", "disabled", "short_circuit"])
def test_launcher_observes_the_native_google_adk_model_call(tmp_path, case):
    module = pytest.importorskip("google.adk.agents.llm_agent")
    constraint = FRAMEWORK_HOOK_CATALOG["google-adk"]["packages"]["google-adk"]
    if not version_satisfies_certification(version("google-adk"), constraint):
        pytest.skip("Installed ADK version is outside the supported hook range")
    if not isinstance(getattr(module.LlmAgent, "canonical_before_model_callbacks", None), property):
        pytest.skip("Installed ADK has no compatible native callback resolver")
    model_started = tmp_path / "model-started"
    app = tmp_path / "model_app.py"
    app.write_text(f'''import asyncio
import json
from pathlib import Path
from time import monotonic, sleep

from agenticdome_sdk import protect
from agenticdome_sdk.google_adk import AgenticDomeGoogleADKFirewall
from google.adk.agents import Agent
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_response import LlmResponse
from google.adk.runners import InMemoryRunner
from google.genai import types

case = {case!r}
called = Path({str(model_started)!r})

class FixtureModel(BaseLlm):
    async def generate_content_async(self, llm_request, stream=False):
        assert llm_request.contents[-1].parts[0].text == "original fixture prompt"
        assert llm_request.contents[-1].parts[1].text == "prepared by app"
        assert llm_request.contents[-1].parts[2].function_response.response == {{"value": "fixture tool result"}}
        called.touch()
        yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text="original model output")]))

async def prepare(callback_context, llm_request):
    llm_request.contents[-1].parts.extend([
        types.Part(text="prepared by app"),
        types.Part.from_function_response(name="fixture_tool", response={{"value": "fixture tool result"}}),
    ])
    if case == "short_circuit":
        return LlmResponse(content=types.Content(role="model", parts=[types.Part(text="local callback output")]))

callbacks = [prepare]
if case == "manual":
    callbacks.append(AgenticDomeGoogleADKFirewall().before_model)

async def main():
    agent = Agent(name="fixture_agent", model=FixtureModel(model="fixture"), instruction="fixture system instruction",
                  before_model_callback=callbacks)
    runner = InMemoryRunner(agent=agent, app_name="fixture")
    session = await runner.session_service.create_session(app_name="fixture", user_id="fixture-user", session_id="fixture-session")
    prompt = types.Content(role="user", parts=[types.Part(text="original fixture prompt")])
    replies = [event.content.parts[0].text async for event in runner.run_async(
        user_id="fixture-user", session_id=session.id, new_message=prompt,
    ) if event.content and event.content.role == "model"]
    assert replies == ["local callback output" if case == "short_circuit" else "original model output"]
    assert called.exists() == (case != "short_circuit")

asyncio.run(main())
deadline = monotonic() + 5
if case == "observe":
    while protect()["observe_queue"]["sent"] == 0 and monotonic() < deadline:
        sleep(0.01)
print(json.dumps(protect()))
''')
    requests = []

    class Sidecar(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append((self.path, body))
            status = 200
            if case == "observe":
                deadline = monotonic() + 3
                while not model_started.exists() and monotonic() < deadline:
                    sleep(0.01)
                if not model_started.exists():
                    status = 503
            payload = json.dumps({"verdict": "BLOCKED" if case == "observe" else "ALLOWED"}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Sidecar) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            result = _launch(
                app, tmp_path, AGENTICDOME_MODE="live",
                AGENTICDOME_CANARY="false",
                AGENTICDOME_SURFACES="tool_call" if case == "disabled" else "model_call",
                AGENTICDOME_API_BASE=f"http://127.0.0.1:{server.server_port}",
                AGENTICDOME_API_KEY="fixture-key", AGENTICDOME_TENANT_ID="fixture-tenant",
                AGENTICDOME_EVIDENCE_ENABLED="false", AGENTICDOME_REPORT_INCIDENTS="false",
            )
        finally:
            server.shutdown()
            worker.join()

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout.splitlines()[-1])
    assert report["observe_queue"] == {"sent": int(case == "observe"), "failed": 0, "dropped": 0}
    assert [path for path, _ in requests] == (["/tools/guardrail/validate"] if case in {"manual", "observe"} else [])
    if case == "observe":
        body = requests[0][1]
        assert body["agent_id"] == "fixture_agent"
        assert body["session_id"] == "fixture-session"
        parts = json.loads(body["text"])
        system, *messages = parts
        assert system["role"] == "system" and system["text"].startswith("fixture system instruction")
        assert [item["text"] for item in messages] == ["original fixture prompt", "prepared by app"]
        assert "fixture tool result" not in body["text"]
        assert body["policy_context"]["sdk_surface_mode"] == "observe"
        assert body["policy_context"]["sdk_surface"] == "model_call"
    elif case == "manual":
        assert any(row["surface"] == "model_call" and row["reason"] == "manual_integration_present"
                   for row in report["skipped"] if row["framework"] == "google-adk")
    elif case == "disabled":
        assert any(row["surface"] == "model_call" for row in report["disabled"] if row["framework"] == "google-adk")
    assert "original fixture prompt" not in result.stdout + result.stderr


def test_launcher_observes_google_adk_agent_lifecycle_input_and_output(tmp_path):
    module = pytest.importorskip("google.adk.agents.llm_agent")
    constraint = FRAMEWORK_HOOK_CATALOG["google-adk"]["packages"]["google-adk"]
    if not version_satisfies_certification(version("google-adk"), constraint):
        pytest.skip("Installed ADK version is outside the supported hook range")
    for name in ("canonical_before_agent_callbacks", "canonical_after_model_callbacks"):
        if not isinstance(getattr(module.LlmAgent, name, None), property):
            pytest.skip("Installed ADK has no compatible native agent lifecycle callback resolver")

    app = tmp_path / "agent_lifecycle_app.py"
    app.write_text('''import asyncio
import json
from time import monotonic, sleep

from agenticdome_sdk import protect
from agenticdome_sdk.client import AgenticDomeClient
from google.adk.agents import Agent
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_response import LlmResponse
from google.adk.runners import InMemoryRunner
from google.genai import types

requests = []

def guardrail_validate(self, **kwargs):
    requests.append(("/tools/guardrail/validate", kwargs))
    return {"verdict": "BLOCKED"}

def mesh_validate(self, **kwargs):
    requests.append(("/mesh/validate", kwargs))
    return {"verdict": "BLOCKED"}

AgenticDomeClient.guardrail_validate = guardrail_validate
AgenticDomeClient.mesh_validate = mesh_validate

class FixtureModel(BaseLlm):
    async def generate_content_async(self, llm_request, stream=False):
        yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text="final fixture output")]))

async def main():
    agent = Agent(name="fixture_agent", model=FixtureModel(model="fixture"))
    runner = InMemoryRunner(agent=agent, app_name="fixture")
    session = await runner.session_service.create_session(
        app_name="fixture", user_id="fixture-user", session_id="fixture-session",
    )
    prompt = types.Content(role="user", parts=[types.Part(text="fixture prompt injection marker")])
    replies = [event.content.parts[0].text async for event in runner.run_async(
        user_id="fixture-user", session_id=session.id, new_message=prompt,
    ) if event.content and event.content.role == "model"]
    assert replies == ["final fixture output"]

asyncio.run(main())
deadline = monotonic() + 5
report = protect()
while report["observe_queue"]["sent"] < 2 and monotonic() < deadline:
    sleep(0.01)
    report = protect()
summary = {
    "paths": [path for path, _ in requests],
    "input_has_prompt": bool(requests and "fixture prompt injection marker" in requests[0][1].get("text", "")),
    "output_has_text": bool(len(requests) > 1 and "final fixture output" in requests[1][1].get("text", "")),
    "input_agent_id": requests[0][1].get("agent_id") if requests else None,
    "input_session_id": requests[0][1].get("session_id") if requests else None,
    "output_agent_id": requests[1][1].get("agent_id") if len(requests) > 1 else None,
    "output_session_id": requests[1][1].get("session_id") if len(requests) > 1 else None,
    "input_surface": requests[0][1].get("policy_context", {}).get("sdk_surface") if requests else None,
    "input_mode": requests[0][1].get("policy_context", {}).get("sdk_surface_mode") if requests else None,
    "output_surface": requests[1][1].get("policy_context", {}).get("sdk_surface") if len(requests) > 1 else None,
    "output_mode": requests[1][1].get("policy_context", {}).get("sdk_surface_mode") if len(requests) > 1 else None,
}
print(json.dumps({"requests": summary, "report": report}))
''')

    result = _launch(
        app, tmp_path, AGENTICDOME_MODE="local_sim", AGENTICDOME_SURFACES="input,output",
        AGENTICDOME_EVIDENCE_ENABLED="false", AGENTICDOME_REPORT_INCIDENTS="false",
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout.splitlines()[-1])
    report = payload["report"]
    requests = payload["requests"]
    assert report["observe_queue"] == {"sent": 2, "failed": 0, "dropped": 0}
    assert requests["paths"] == ["/tools/guardrail/validate", "/mesh/validate"]
    assert requests["input_agent_id"] == "fixture_agent"
    assert requests["input_session_id"] == "fixture-session"
    assert requests["input_has_prompt"] is True
    assert requests["input_surface"] == "input"
    assert requests["input_mode"] == "observe"
    assert requests["output_agent_id"] == "fixture_agent"
    assert requests["output_session_id"] == "fixture-session"
    assert requests["output_has_text"] is True
    assert requests["output_surface"] == "output"
    assert requests["output_mode"] == "observe"
    for surface in ("input", "output"):
        assert any(row["framework"] == "google-adk" and row["surface"] == surface for row in report["hooked"])
    assert "fixture prompt injection marker" not in result.stdout + result.stderr
    assert "final fixture output" not in result.stdout + result.stderr

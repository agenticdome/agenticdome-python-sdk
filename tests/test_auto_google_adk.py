import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.metadata import version
from threading import Thread

import pytest

from agenticdome_sdk.hook_catalog import FRAMEWORK_HOOK_CATALOG, version_satisfies_certification

from test_auto import _launch


@pytest.mark.parametrize("fail_closed", [False, True])
def test_launcher_reviews_validated_google_adk_function_arguments(tmp_path, fail_closed):
    native = pytest.importorskip("google.adk.tools.function_tool")
    app = tmp_path / "app.py"
    bounds = FRAMEWORK_HOOK_CATALOG["google-adk"]["packages"]["google-adk"]
    if version_satisfies_certification(version("google-adk"), bounds) is not True:
        reason = "outside_certified_range"
    elif not callable(getattr(native.FunctionTool, "_invoke_callable", None)):
        reason = "entry_point_unavailable"
    else:
        reason = None
    if reason is not None:
        app.write_text("import json\nfrom google.adk.tools import FunctionTool\nfrom agenticdome_sdk import protect\nprint(json.dumps(protect()))\n")
        completed = _launch(app, tmp_path, AGENTICDOME_MODE="local_sim")
        assert completed.returncode == 0, completed.stderr
        report = json.loads(completed.stdout.splitlines()[-1])
        assert any(entry["framework"] == "google-adk" and entry["reason"] == reason for entry in report["skipped"])
        return
    app.write_text(
        '''import asyncio
import json
import os
from types import SimpleNamespace

from agenticdome_sdk import ExecutionSpy, protect
from agenticdome_sdk.google_adk import AgenticDomeGoogleADKFirewall, GoogleADKDenied
from google.adk.tools import FunctionTool

read = ExecutionSpy("read_note")
denied = ExecutionSpy("denied_note")
empty = ExecutionSpy("empty_note")
manual = ExecutionSpy("manual_note")
outage = ExecutionSpy("outage_note")

@read.wrap
def read_note(quantity: int, preview: bool = True):
    assert quantity == 9 and type(quantity) is int and preview is True
    return "read"

@denied.wrap
async def denied_note(note_id: str):
    return note_id

@empty.wrap
async def empty_note(note_id: str):
    return note_id

@manual.wrap
async def manual_note(note_id: str):
    return note_id

@outage.wrap
def outage_note(note_id: str):
    return note_id

def context(call_id):
    return SimpleNamespace(agent_id="fixture-agent", session_id="fixture-session", function_call_id=call_id)

async def rejected(tool, args):
    try:
        await tool.run_async(args=args, tool_context=context("rejected"))
    except GoogleADKDenied:
        return
    raise AssertionError("The denied tool ran")

async def main():
    args = {"quantity": 7, "unused": True}
    assert await FunctionTool(read_note).run_async(args=args, tool_context=context("read")) == "read"
    assert args == {"quantity": 7, "unused": True}
    await rejected(FunctionTool(denied_note), {"note_id": "fixture"})
    await rejected(FunctionTool(empty_note), {"note_id": "fixture"})

    tool = FunctionTool(manual_note)
    manual_context = context("manual")
    manual_args = {"note_id": "fixture"}
    await AgenticDomeGoogleADKFirewall().before_tool(tool, manual_args, manual_context)
    assert await tool.run_async(args=manual_args, tool_context=manual_context) == "fixture"
    assert await tool.run_async(args=manual_args, tool_context=manual_context) == "fixture"

    outage_tool = FunctionTool(outage_note)
    if os.environ["AGENTICDOME_FAIL_CLOSED"] == "1":
        await rejected(outage_tool, {"note_id": "fixture"})
        outage.assert_calls(0)
    else:
        assert await outage_tool.run_async(args={"note_id": "fixture"}, tool_context=context("outage")) == "fixture"
        outage.assert_calls(1)

    read.assert_calls(1)
    denied.assert_calls(0)
    empty.assert_calls(0)
    manual.assert_calls(2)
    print(json.dumps(protect()))

asyncio.run(main())
'''
    )
    observed = []

    class FixtureSidecar(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            name = request["tool_name"]
            observed.append((self.path, name, request["tool_args"]))
            decision = {
                "read_note": {"verdict": "REDACTED", "sanitized_tool_args": {"quantity": 9, "preview": True}},
                "denied_note": {"verdict": "APPROVAL_REQUIRED"},
                "empty_note": {},
                "manual_note": {"verdict": "ALLOWED"},
                "outage_note": {"error": "fixture unavailable"},
            }[name]
            data = json.dumps(decision).encode()
            self.send_response(503 if name == "outage_note" else 200)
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
            completed = _launch(
                app, tmp_path,
                AGENTICDOME_MODE="live",
                AGENTICDOME_CANARY="false",
                AGENTICDOME_API_BASE=f"http://127.0.0.1:{sidecar.server_port}",
                AGENTICDOME_API_KEY="fixture-only-key",
                AGENTICDOME_TENANT_ID="fixture-tenant",
                AGENTICDOME_EVIDENCE_ENABLED="false",
                AGENTICDOME_FAIL_CLOSED="1" if fail_closed else "0",
            )
        finally:
            sidecar.shutdown()
            worker.join()

    assert completed.returncode == 0, completed.stdout + completed.stderr
    report = json.loads(completed.stdout.splitlines()[-1])
    assert any(entry["framework"] == "google-adk" for entry in report["hooked"])
    assert observed == [
        ("/tools/guardrail/validate", "read_note", {"quantity": 7, "preview": True}),
        *[("/tools/guardrail/validate", name, {"note_id": "fixture"}) for name in (
            "denied_note", "empty_note", "manual_note", "manual_note", "outage_note",
        )],
    ]

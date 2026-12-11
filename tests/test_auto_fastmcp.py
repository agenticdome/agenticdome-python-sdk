import asyncio
import json
import importlib.metadata
import importlib.util
import sys
from importlib.metadata import version
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from time import monotonic, sleep
from types import ModuleType
from typing import Any

import pytest
import requests
from pydantic import BaseModel

from agenticdome_sdk import _hook_status, auto
from agenticdome_sdk.hook_catalog import FRAMEWORK_HOOK_CATALOG, version_satisfies_certification
from test_auto import _launch


def _reset_auto(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENTICDOME_MODE", "local_sim")
    monkeypatch.setenv("AGENTICDOME_API_BASE", "http://127.0.0.1:1")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "inert-fixture-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "fixture-tenant")
    monkeypatch.setenv("AGENTICDOME_MCP_HOST_ID", "fixture-host")
    monkeypatch.setenv("AGENTICDOME_CANARY", "false")
    monkeypatch.setenv("AGENTICDOME_AUTO_SKIP", "")
    monkeypatch.setenv("AGENTICDOME_EVIDENCE_ENABLED", "false")
    monkeypatch.setenv("AGENTICDOME_REPORT_INCIDENTS", "false")
    monkeypatch.setenv("AGENTICDOME_MCP_AUDIT_LOGGING", "false")
    monkeypatch.setenv("AGENTICDOME_EXECUTION_BROKER_MODE", "off")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    for name, value in _hook_status.launch_environment(tmp_path).items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(auto._startup_report, "enabled", lambda: False)
    monkeypatch.setattr(auto.sys, "meta_path", [finder for finder in auto.sys.meta_path if finder is not auto._finder])
    monkeypatch.setattr(auto, "_finder", None)


def _installed_fastmcp_base(monkeypatch):
    dist = importlib.metadata.distribution("mcp")
    source = None
    for file in importlib.metadata.files("mcp") or ():
        if str(file).endswith("server/fastmcp/tools/base.py"):
            source = Path(dist.locate_file(file))
            break
    assert source is not None and source.is_file()

    for name in list(sys.modules):
        if name == "mcp" or name.startswith("mcp."):
            monkeypatch.delitem(sys.modules, name, raising=False)
    for package in (
        "mcp",
        "mcp.server",
        "mcp.server.fastmcp",
        "mcp.server.fastmcp.tools",
        "mcp.server.fastmcp.utilities",
        "mcp.shared",
    ):
        module = ModuleType(package)
        module.__path__ = []
        monkeypatch.setitem(sys.modules, package, module)

    exceptions = ModuleType("mcp.server.fastmcp.exceptions")

    class ToolError(Exception):
        pass

    exceptions.ToolError = ToolError
    monkeypatch.setitem(sys.modules, exceptions.__name__, exceptions)

    context_injection = ModuleType("mcp.server.fastmcp.utilities.context_injection")
    context_injection.find_context_parameter = lambda _fn: None
    monkeypatch.setitem(sys.modules, context_injection.__name__, context_injection)

    func_module = ModuleType("mcp.server.fastmcp.utilities.func_metadata")

    class FuncMetadata(BaseModel):
        output_schema: dict[str, Any] | None = None

        async def call_fn_with_arg_validation(self, fn, is_async, arguments, _context):
            return await fn(**arguments) if is_async else fn(**arguments)

        def convert_result(self, result):
            return result

    func_module.FuncMetadata = FuncMetadata
    func_module.func_metadata = lambda *_args, **_kwargs: FuncMetadata()
    monkeypatch.setitem(sys.modules, func_module.__name__, func_module)

    shared_exceptions = ModuleType("mcp.shared.exceptions")
    shared_exceptions.UrlElicitationRequiredError = type("UrlElicitationRequiredError", (Exception,), {})
    monkeypatch.setitem(sys.modules, shared_exceptions.__name__, shared_exceptions)

    validation = ModuleType("mcp.shared.tool_name_validation")
    validation.validate_and_warn_tool_name = lambda _name: None
    monkeypatch.setitem(sys.modules, validation.__name__, validation)

    types_module = ModuleType("mcp.types")
    types_module.Icon = dict
    types_module.ToolAnnotations = dict
    monkeypatch.setitem(sys.modules, types_module.__name__, types_module)

    spec = importlib.util.spec_from_file_location("mcp.server.fastmcp.tools.base", source)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, module.__name__, module)
    spec.loader.exec_module(module)
    assert module.__file__ == str(source)
    return module


def test_fastmcp_server_report_marks_tool_handler_lifecycle_surfaces_unavailable(monkeypatch, tmp_path):
    module = _installed_fastmcp_base(monkeypatch)
    constraint = FRAMEWORK_HOOK_CATALOG["mcp"]["packages"]["mcp"]
    assert version_satisfies_certification(version("mcp"), constraint) is True
    original = module.Tool.run
    _reset_auto(monkeypatch, tmp_path)
    monkeypatch.setattr(module.Tool, "run", original)

    try:
        auto.protect()
        auto._finder.attach(module)
        report = auto._finder.report()
    finally:
        module.Tool.run = original
        queue = getattr(auto._finder, "_observe_queue", None)
        if queue is not None:
            queue.close()

    entry = "mcp.server.fastmcp.tools.base.Tool.run"
    assert any(
        row["framework"] == "mcp" and row["surface"] == "tool_call" and row["entry_point"] == entry
        for row in report["hooked"]
    )
    assert any(
        row["framework"] == "mcp" and row["surface"] == "tool_result" and row["entry_point"] == entry
        for row in report["hooked"]
    )
    unavailable = {
        row["surface"]: row for row in report["not_available"]
        if row["entry_point"].startswith(entry)
    }
    assert set(unavailable) == {"input", "model_call", "handoff", "retrieval", "output"}
    assert "upstream prompt" in unavailable["input"]["reason"]
    assert "does not call an LLM" in unavailable["model_call"]["reason"]
    assert "delegation" in unavailable["handoff"]["reason"]
    assert "retrieval lifecycle" in unavailable["retrieval"]["reason"]
    assert "final response" in unavailable["output"]["reason"]


def test_fastmcp_server_unavailable_surfaces_respect_opt_out(monkeypatch, tmp_path):
    module = _installed_fastmcp_base(monkeypatch)
    original = module.Tool.run
    _reset_auto(monkeypatch, tmp_path)
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_call,input")
    monkeypatch.setattr(module.Tool, "run", original)

    try:
        auto.protect()
        auto._finder.attach(module)
        report = auto._finder.report()
    finally:
        module.Tool.run = original
        queue = getattr(auto._finder, "_observe_queue", None)
        if queue is not None:
            queue.close()

    entry = "mcp.server.fastmcp.tools.base.Tool.run"
    assert any(row["entry_point"] == entry and row["surface"] == "tool_call" for row in report["hooked"])
    assert any(row["entry_point"].startswith(entry) and row["surface"] == "input" for row in report["not_available"])
    disabled = {
        row["surface"] for row in report["disabled"]
        if row["entry_point"].startswith(entry)
    }
    assert {"model_call", "handoff", "retrieval", "output"}.issubset(disabled)


def test_installed_fastmcp_tool_result_observation_preserves_native_return(monkeypatch, tmp_path):
    module = _installed_fastmcp_base(monkeypatch)
    constraint = FRAMEWORK_HOOK_CATALOG["mcp"]["packages"]["mcp"]
    assert version_satisfies_certification(version("mcp"), constraint) is True
    original = module.Tool.run
    _reset_auto(monkeypatch, tmp_path)
    monkeypatch.setenv("AGENTICDOME_MODE", "live")
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_result")
    monkeypatch.setattr(module.Tool, "run", original)

    outbound = []

    def sidecar(_session, request, **_kwargs):
        path = request.url.removeprefix("http://127.0.0.1:1")
        payload = json.loads(request.body)
        outbound.append((path, payload))
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps({"verdict": "BLOCKED"}).encode()
        return response

    monkeypatch.setattr(requests.Session, "send", sidecar)

    async def handler(note_id: str):
        return {"note_id": note_id, "message": "fixture result"}

    try:
        auto.protect()
        auto._finder.attach(module)
        tool = module.Tool(
            fn=handler,
            name="read_note",
            description="fixture",
            parameters={},
            fn_metadata=module.FuncMetadata(),
            is_async=True,
            context_kwarg=None,
        )
        returned = asyncio.run(tool.run({"note_id": "fixture-note"}))
        assert returned == {"note_id": "fixture-note", "message": "fixture result"}

        deadline = monotonic() + 3
        while monotonic() < deadline:
            report = auto._finder.report()
            queue = report["observe_queue"]
            if queue["sent"] == 1:
                break
            sleep(0.01)
        else:
            pytest.fail(f"FastMCP tool-result observation was not delivered: {queue}")
    finally:
        module.Tool.run = original
        queue = getattr(auto._finder, "_observe_queue", None)
        if queue is not None:
            queue.close()

    entry = "mcp.server.fastmcp.tools.base.Tool.run"
    report = auto._finder.report()
    assert any(row["entry_point"] == entry and row["surface"] == "tool_result" for row in report["hooked"])
    assert any(row["entry_point"] == entry and row["surface"] == "tool_call" for row in report["disabled"])
    assert outbound and outbound[0][0] == "/mesh/validate"
    mesh = outbound[0][1]
    assert mesh["agent_id"] == "fixture-host"
    assert mesh["session_id"].startswith("mcp-server-")
    assert mesh["policy_context"]["sdk_surface"] == "tool_result"
    assert mesh["policy_context"]["sdk_surface_mode"] == "observe"
    assert mesh["policy_context"]["tool_name"] == "read_note"
    content = json.loads(mesh["text"])
    assert content == {"tool_name": "read_note", "result": {"note_id": "fixture-note", "message": "fixture result"}}


@pytest.mark.parametrize("fail_closed", [False, True])
def test_launcher_reviews_native_fastmcp_handler_arguments(tmp_path, fail_closed):
    pytest.importorskip("mcp.server.fastmcp.tools.base")
    app = tmp_path / "fastmcp_app.py"
    app.write_text('''import asyncio
import json
import os

from agenticdome_sdk import ExecutionSpy, protect, tool
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.fastmcp.exceptions import ToolError

server = FastMCP("offline fixture")
read, denied, held, empty, unsafe_redaction, outage, explicit = [ExecutionSpy(name) for name in (
    "read", "denied", "held", "empty", "unsafe_redaction", "outage", "explicit",
)]

@server.tool()
@read.wrap
def read_note(quantity: int, ctx: Context, preview: bool = True) -> int:
    assert isinstance(ctx, Context)
    assert type(quantity) is int and quantity == 9 and preview is True
    return quantity

@server.tool()
@denied.wrap
async def denied_note(note_id: str) -> str:
    return note_id

@server.tool()
@held.wrap
async def held_note(note_id: str) -> str:
    return note_id

@server.tool()
@empty.wrap
async def empty_note(note_id: str) -> str:
    return note_id

@server.tool()
@unsafe_redaction.wrap
def missing_default(quantity: int, preview: bool = True) -> int:
    return quantity

@server.tool()
@outage.wrap
async def outage_note(note_id: str) -> str:
    return note_id

class ExplicitRuntime:
    def guardrail_validate(self, **request):
        assert request["tool_name"] == "manual_note"
        return {"verdict": "ALLOWED"}

@server.tool()
@tool(client=ExplicitRuntime())
@explicit.wrap
def manual_note(tool_name: str, tool_args: dict, agent_id: str, session_id: str) -> str:
    return tool_args["note_id"]

async def reject(name, payload):
    try:
        await server.call_tool(name, payload)
    except ToolError as error:
        assert "AgenticDome denied the FastMCP tool call" in str(error)
        return
    raise AssertionError("The tool was not denied before execution")

async def main():
    args = {"quantity": "7", "unused": "not forwarded"}
    await server.call_tool("read_note", args)
    assert args == {"quantity": "7", "unused": "not forwarded"}
    await reject("denied_note", {"note_id": "fixture"})
    await reject("held_note", {"note_id": "fixture"})
    await reject("empty_note", {"note_id": "fixture"})
    await reject("missing_default", {"quantity": 7})
    if os.environ["AGENTICDOME_FAIL_CLOSED"] == "1":
        await reject("outage_note", {"note_id": "fixture"})
        outage.assert_calls(0)
    else:
        await server.call_tool("outage_note", {"note_id": "fixture"})
        outage.assert_calls(1)
    await server.call_tool("manual_note", {"tool_name": "manual_note", "tool_args": {"note_id": "manual"},
                                        "agent_id": "fixture-agent", "session_id": "fixture-session"})
    read.assert_calls(1)
    explicit.assert_calls(1)
    for rejected in (denied, held, empty, unsafe_redaction):
        rejected.assert_calls(0)
    print(json.dumps(protect()))

asyncio.run(main())
''')
    observed = []

    class FixtureRuntime(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            args = body["params"]["arguments"]
            name = args["tool_name"]
            observed.append((self.path, name, args["tool_args"]))
            decision = {
                "read_note": {"verdict": "REDACTED", "sanitized_tool_args": {"quantity": 9, "preview": True}},
                "denied_note": {"verdict": "BLOCKED"},
                "held_note": {"verdict": "APPROVAL_REQUIRED"},
                "empty_note": {},
                "missing_default": {"verdict": "REDACTED", "sanitized_tool_args": {"quantity": 9}},
                "outage_note": {},
            }[name]
            payload = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": decision}).encode()
            self.send_response(503 if name == "outage_note" else 200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            return

    with ThreadingHTTPServer(("127.0.0.1", 0), FixtureRuntime) as runtime:
        server = Thread(target=runtime.serve_forever, daemon=True)
        server.start()
        try:
            complete = _launch(app, tmp_path, AGENTICDOME_API_BASE=f"http://127.0.0.1:{runtime.server_port}",
                               AGENTICDOME_API_KEY="inert-fixture-key", AGENTICDOME_TENANT_ID="fixture-only",
                               AGENTICDOME_EVIDENCE_ENABLED="false", AGENTICDOME_FAIL_CLOSED="1" if fail_closed else "0")
        finally:
            runtime.shutdown()
            server.join(timeout=5)
    assert complete.returncode == 0, complete.stderr
    report = json.loads(complete.stdout.splitlines()[-1])
    assert any(row["entry_point"] == "mcp.server.fastmcp.tools.base.Tool.run" for row in report["hooked"])
    assert observed == [
        ("/mcp", "read_note", {"quantity": 7, "preview": True}),
        ("/mcp", "denied_note", {"note_id": "fixture"}),
        ("/mcp", "held_note", {"note_id": "fixture"}),
        ("/mcp", "empty_note", {"note_id": "fixture"}),
        ("/mcp", "missing_default", {"quantity": 7, "preview": True}),
        ("/mcp", "outage_note", {"note_id": "fixture"}),
    ]

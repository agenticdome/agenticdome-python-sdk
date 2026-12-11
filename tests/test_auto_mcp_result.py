import asyncio
import json
from dataclasses import replace
from datetime import timedelta
from importlib.metadata import version
from inspect import unwrap
from threading import Event
from time import monotonic
from types import ModuleType, SimpleNamespace

import pytest
import requests

from agenticdome_sdk import _hook_status, auto, mcp_host
from agenticdome_sdk.hook_catalog import FRAMEWORK_HOOK_CATALOG, version_satisfies_certification


def _reset_auto(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENTICDOME_MODE", "local_sim")
    monkeypatch.setenv("AGENTICDOME_API_BASE", "http://127.0.0.1:1")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "inert-fixture-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "fixture-tenant")
    monkeypatch.setenv("AGENTICDOME_MCP_HOST_ID", "fixture-host")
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
    monkeypatch.setattr(mcp_host, "_native_client_attached", False)


def test_mcp_client_report_marks_raw_client_lifecycle_surfaces_unavailable(monkeypatch, tmp_path):
    constraint = FRAMEWORK_HOOK_CATALOG["mcp"]["packages"]["mcp"]
    assert version_satisfies_certification(version("mcp"), constraint) is True
    _reset_auto(monkeypatch, tmp_path)

    module = ModuleType("mcp.client.session")

    class CallToolResult:
        isError = False
        content = []
        structuredContent = None

    class ClientSession:
        async def call_tool(self, name, arguments=None):
            return CallToolResult()

    ClientSession.call_tool.__module__ = module.__name__
    module.ClientSession = ClientSession
    module.types = SimpleNamespace(CallToolResult=CallToolResult)

    try:
        auto.protect()
        auto._finder.attach(module)
        report = auto._finder.report()
    finally:
        queue = getattr(auto._finder, "_observe_queue", None)
        if queue is not None:
            queue.close()

    entry = "mcp.client.session.ClientSession.call_tool"
    hooked = {
        row["surface"] for row in report["hooked"]
        if row["entry_point"] == entry
    }
    unavailable = {
        row["surface"]: row for row in report["not_available"]
        if row["entry_point"].startswith(entry)
    }
    assert hooked == {"tool_call", "tool_result"}
    assert set(unavailable) == {"input", "model_call", "handoff", "retrieval", "output"}
    assert "upstream prompt" in unavailable["input"]["reason"]
    assert "does not call an LLM" in unavailable["model_call"]["reason"]
    assert "final response" in unavailable["output"]["reason"]


@pytest.mark.parametrize(
    "mode, expected_paths, expected_queue",
    [
        ("auto", ["/mcp", "/mesh/validate", "/mcp"], (1, 0)),
        ("result_only", ["/mesh/validate"], (1, 0)),
        ("call_only", ["/mcp"], (0, 0)),
        ("manual", ["/mcp", "/mesh/validate"], (0, 0)),
        ("manual_call_only", ["/mcp", "/mesh/validate"], (1, 0)),
        ("outage", ["/mcp", "/mesh/validate"], (0, 1)),
        ("invalid_verdict", ["/mcp", "/mesh/validate"], (0, 1)),
    ],
)
def test_native_mcp_result_observation(monkeypatch, tmp_path, capsys, mode, expected_paths, expected_queue):
    native = pytest.importorskip("mcp.client.session")
    from mcp import types
    from mcp.server.lowlevel import Server
    from mcp.shared.memory import create_connected_server_and_client_session

    surfaces = {"result_only": {"tool_result"}, "call_only": {"tool_call"}}
    selected_surfaces = surfaces.get(mode, auto._SURFACES)
    monkeypatch.setenv("AGENTICDOME_SURFACES", ",".join(sorted(selected_surfaces)))
    monkeypatch.setenv("AGENTICDOME_CANARY", "off")
    monkeypatch.setenv("AGENTICDOME_MODE", "live")
    monkeypatch.setenv("AGENTICDOME_API_BASE", "http://127.0.0.1:1")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "inert-fixture-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "fixture-tenant")
    monkeypatch.setenv("AGENTICDOME_MCP_HOST_ID", "fixture-host")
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
    monkeypatch.setattr(mcp_host, "_native_client_attached", False)
    original_call = unwrap(native.ClientSession.call_tool)
    monkeypatch.setattr(native.ClientSession, "call_tool", original_call)
    fastmcp = auto.sys.modules.get("mcp.server.fastmcp.tools.base")
    if fastmcp is not None:
        monkeypatch.setattr(fastmcp.Tool, "run", unwrap(fastmcp.Tool.run))

    app_received = Event()
    outbound = []
    result_text = "harmless observation sample"
    result = types.CallToolResult(
        content=[types.TextContent(type="text", text=result_text)],
        structuredContent={"fixture": {"value": 7}},
        _meta={"fixture": "excluded MCP metadata"},
    )

    def sidecar(_session, request, **_kwargs):
        path = request.url.removeprefix("http://127.0.0.1:1")
        payload = json.loads(request.body)
        outbound.append((path, payload))
        status = 200
        if path == "/mcp":
            name = payload["params"]["arguments"]["tool_name"]
            verdict = "ALLOWED" if name == "read_note" else "BLOCKED"
            body = {"jsonrpc": "2.0", "id": payload["id"], "result": {"verdict": verdict}}
        elif path == "/mesh/validate":
            if payload["policy_context"].get("sdk_surface") == "tool_result":
                assert app_received.wait(2), "native result waited for the observe verdict"
                if mode == "outage":
                    status = 503
                    body = {"detail": "fixture transport unavailable"}
                elif mode == "invalid_verdict":
                    body = {}
                else:
                    body = {"verdict": "BLOCKED"}
            else:
                assert mode == "manual"
                assert not app_received.is_set()
                body = {"verdict": "ALLOWED", "text": payload["text"]}
        else:
            pytest.fail(f"Unexpected fixture destination: {path}")
        response = requests.Response()
        response.status_code = status
        response._content = json.dumps(body).encode()
        return response

    monkeypatch.setattr(requests.Session, "send", sidecar)
    original = native.ClientSession.call_tool
    auto.protect()
    assert native.ClientSession.call_tool.__wrapped__ is original
    auto._finder.attach(native)
    assert native.ClientSession.call_tool.__wrapped__ is original

    server = Server("fixture")
    executions = []

    @server.list_tools()
    async def list_tools():
        return [types.Tool(name="read_note", inputSchema={"type": "object"})]

    @server.call_tool()
    async def call_tool(name, arguments):
        executions.append((name, arguments))
        return result

    async def exercise():
        async with create_connected_server_and_client_session(
            server, read_timeout_seconds=timedelta(seconds=2), raise_exceptions=True,
        ) as session:
            returned = []
            native_send = session.send_request

            async def capture(*args, **kwargs):
                reply = await native_send(*args, **kwargs)
                if isinstance(reply, types.CallToolResult):
                    returned.append(reply)
                return reply

            session.send_request = capture
            arguments = {"note_id": "fixture-note"}
            if mode.startswith("manual"):
                firewall = mcp_host.AgenticDomeMCPHostFirewall(
                    replace(mcp_host.load_config(), sanitize_tool_output=mode == "manual"),
                )
                request = {
                    "jsonrpc": "2.0", "id": 42, "method": "tools/call",
                    "params": {"name": "read_note", "arguments": arguments},
                }

                async def forward(msg):
                    reply = await session.call_tool(**msg["params"])
                    assert reply is returned[-1]
                    return firewall.jsonrpc_result(msg["id"], reply.model_dump(by_alias=True))

                response = await firewall.forward_with_firewall(
                    mcp_request=request, context={"host_id": "fixture-manual-host"}, forward_to_third_party=forward,
                )
                assert response == firewall.jsonrpc_result(42, result.model_dump(by_alias=True))
            else:
                reply = await session.call_tool(name="read_note", arguments=arguments)
                assert reply is returned[-1]
                assert reply.model_dump_json() == result.model_dump_json()
            app_received.set()

            if mode == "auto":
                with pytest.raises(mcp_host.MCPToolBlocked, match="denied"):
                    await session.call_tool("denied_note", arguments)

            deadline = monotonic() + 3
            while monotonic() < deadline:
                report, = _hook_status.status(tmp_path)["workers"]
                queue = report["observe_queue"]
                if (queue["sent"], queue["failed"]) == expected_queue:
                    return report
                await asyncio.sleep(0.01)
            pytest.fail(f"Observation was not reported: {queue}")

    try:
        report = asyncio.run(exercise())
    finally:
        app_received.set()
        queue = auto._finder._observe_queue
        if queue is not None:
            queue.close()

    assert executions == [("read_note", {"note_id": "fixture-note"})]
    assert report["observe_queue"] == {"sent": expected_queue[0], "dropped": 0, "failed": expected_queue[1]}
    assert sorted(path for path, _ in outbound) == sorted(expected_paths)
    tool_calls = [payload["params"]["arguments"] for path, payload in outbound if path == "/mcp"]
    mesh_results = [payload for path, payload in outbound if path == "/mesh/validate"]
    if tool_calls:
        assert tool_calls[0]["tool_args"] == {"note_id": "fixture-note"}
    if expected_queue != (0, 0):
        mesh, = mesh_results
        content = json.loads(mesh["text"])
        assert content["content"][0]["text"] == result_text
        assert content["structuredContent"] == {"fixture": {"value": 7}}
        assert content["isError"] is False
        assert "excluded MCP metadata" not in mesh["text"]
        host_id = "fixture-manual-host" if mode == "manual_call_only" else "fixture-host"
        assert mesh["agent_id"] == host_id
        assert mesh["session_id"].startswith("mcp-")
        if tool_calls:
            assert mesh["session_id"] == tool_calls[0]["policy_context"]["session_id"]
        policy = mesh["policy_context"]
        assert policy["sdk_surface_mode"] == "observe"
        assert policy["sdk_surface"] == "tool_result"
        assert policy["tool_name"] == "read_note"

    entry = "mcp.client.session.ClientSession.call_tool"
    for surface in ("tool_call", "tool_result"):
        bucket = "hooked" if surface in selected_surfaces else "disabled"
        row, = [row for row in report[bucket] if row["entry_point"] == entry and row["surface"] == surface]
        if surface == "tool_result" and bucket == "hooked":
            assert row["mode"] == "observe"
    unavailable = {
        row["surface"]: row for row in report["not_available"]
        if row["entry_point"].startswith(entry)
    }
    if mode in {"auto", "manual", "manual_call_only", "outage", "invalid_verdict"}:
        assert set(unavailable) == {"input", "model_call", "handoff", "retrieval", "output"}
        assert "raw MCP client" in unavailable["input"]["reason"]
        assert "final response" in unavailable["output"]["reason"]
    else:
        assert unavailable == {}
        disabled = {
            row["surface"] for row in report["disabled"]
            if row["entry_point"].startswith(entry)
        }
        assert {"input", "model_call", "handoff", "retrieval", "output"}.issubset(disabled)
    manual_skips = {
        row["surface"] for row in report["skipped"]
        if row["entry_point"] == f"{entry} (manual integration)" and row["reason"] == "manual_integration_present"
    }
    assert manual_skips == {"manual": {"tool_call", "tool_result"}, "manual_call_only": {"tool_call"}}.get(mode, set())
    assert result_text not in capsys.readouterr().err
    assert result_text not in json.dumps(report)

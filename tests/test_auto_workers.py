import json
import multiprocessing

import pytest

from agenticdome_sdk import _hook_status
from test_auto import _launch


@pytest.mark.parametrize("method", multiprocessing.get_all_start_methods())
def test_launcher_preserves_tool_protection_and_reports_every_worker(tmp_path, method):
    pytest.importorskip("mcp.client.session")
    app = tmp_path / "workers.py"
    app.write_text(
        """import asyncio
import json
import multiprocessing
import os
import sys

from mcp import types
from mcp.client.session import ClientSession
from agenticdome_sdk import ExecutionSpy
from agenticdome_sdk.mcp_host import AgenticDomeMCPHostFirewall, MCPToolBlocked


async def decide(self, *, tool_name, tool_args, context):
    return {"verdict": "ALLOWED" if tool_name == "read_note" else "BLOCKED"}


async def protect_worker():
    AgenticDomeMCPHostFirewall.authorize_mcp_tool_call = decide
    calls = ExecutionSpy("native request handler")

    @calls.wrap
    async def send(request, *args, **kwargs):
        return types.CallToolResult(content=[types.TextContent(type="text", text="fixture note")])

    session = ClientSession.__new__(ClientSession)
    session.send_request = send
    session._tool_output_schemas = {"read_note": None}
    await session.call_tool("read_note", {"note_id": "fixture"})
    try:
        await session.call_tool("denied_note", {"note_id": "fixture"})
    except MCPToolBlocked:
        pass
    else:
        raise AssertionError("Denied call reached the worker's native request handler")
    calls.assert_calls(1)


def worker():
    asyncio.run(protect_worker())


if __name__ == "__main__":
    context = multiprocessing.get_context(os.environ["FIXTURE_START_METHOD"])
    workers = [context.Process(target=worker) for _ in range(2)]
    for item in workers:
        item.start()
    print(json.dumps([item.pid for item in workers]), flush=True)
    for item in workers:
        item.join(12)
        if item.exitcode is None:
            item.terminate()
            item.join()
        if item.exitcode != 0:
            sys.exit(1)
"""
    )

    completed = _launch(app, tmp_path, AGENTICDOME_MODE="local_sim", FIXTURE_START_METHOD=method)

    assert completed.returncode == 0, completed.stderr
    worker_pids = set(json.loads(completed.stdout))
    reports = [json.loads(line) for line in completed.stderr.splitlines() if line.startswith("{")]
    assert len(worker_pids) == 2
    assert worker_pids <= {
        report["pid"] for report in reports if any(item["framework"] == "mcp" for item in report["hooked"])
    }


def test_usage_status_accepts_a_node_worker_report_for_the_same_workload(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    workload = tmp_path / "project"
    workload.mkdir()
    cache = _hook_status._cache_directory(_hook_status.workload_key(workload), create=True)
    report = {
        "schema": "agenticdome.typescript-hooks.v1", "pid": 42, "thread_id": 3, "observed_at": 1234,
        "hooked": [{"framework": "mcp-ts", "entry_point": "Client.callTool"}], "skipped": [], "not_found": [],
    }
    (cache / "ts-42-3.json").write_text(json.dumps(report))
    (cache / "ts-42-4.json").write_text(json.dumps(report))

    assert _hook_status.status(workload)["workers"] == [report]
    assert _hook_status.status(tmp_path)["workers"] == []


def test_status_identifies_a_new_hook_on_the_next_start(tmp_path, monkeypatch):
    pytest.importorskip("mcp.client.session")
    cache = tmp_path / "cache"
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
    workload = tmp_path / "project"
    workload.mkdir()
    app = workload / "app.py"
    app.write_text("pass\n")
    settings = {"XDG_CACHE_HOME": str(cache), "AGENTICDOME_MODE": "local_sim"}
    previous = _launch(app, workload, **settings)
    assert previous.returncode == 0, previous.stderr
    assert _hook_status.status(workload)["new_since_last_start"] == []

    app.write_text("from mcp.client.session import ClientSession\n")
    current = _launch(app, workload, **settings)
    assert current.returncode == 0, current.stderr
    status = _hook_status.status(workload)

    assert len({worker["launch_id"] for worker in status["workers"]}) == 2
    assert all(entry["framework"] == "mcp" for entry in status["new_since_last_start"])
    entries = {entry["entry_point"] for entry in status["new_since_last_start"]}
    assert "mcp.client.session.ClientSession.call_tool" in entries
    # MCP releases can import FastMCP as a dependency of the client module.
    assert entries <= {"mcp.client.session.ClientSession.call_tool", "mcp.server.fastmcp.tools.base.Tool.run"}

import os
import signal
import subprocess
import sys

import pytest

from agenticdome_sdk import _hook_status
from test_auto import SDK_ROOT


@pytest.mark.skipif(sys.platform != "linux", reason="The prefork fixture uses Linux process groups")
def test_launcher_checks_native_tools_in_both_celery_prefork_children(tmp_path, monkeypatch):
    celery = pytest.importorskip("celery")
    pytest.importorskip("mcp.client.session")
    for name in ("messages", "control", "results"):
        (tmp_path / name).mkdir()

    (tmp_path / "fixture_tasks.py").write_text('''import asyncio
import os
from pathlib import Path
from time import sleep

from celery import Celery
from mcp import types
from mcp.client.session import ClientSession
from agenticdome_sdk import ExecutionSpy
from agenticdome_sdk.mcp_host import AgenticDomeMCPHostFirewall, MCPToolBlocked

root = Path(__file__).parent
app = Celery("fixture", broker="filesystem://", backend=f"file://{root / 'results'}")
app.conf.broker_transport_options = {
    "data_folder_in": str(root / "messages"), "data_folder_out": str(root / "messages"),
    "control_folder": str(root / "control"), "polling_interval": 0.05,
}

async def decide(self, *, tool_name, tool_args, context):
    return {"verdict": "ALLOWED" if tool_name == "read_note" else "BLOCKED"}

async def exercise():
    AgenticDomeMCPHostFirewall.authorize_mcp_tool_call = decide
    invoked = ExecutionSpy("native MCP client")

    @invoked.wrap
    async def native_handler(request, *args, **kwargs):
        return types.CallToolResult(content=[types.TextContent(type="text", text="fixture result")])

    session = ClientSession.__new__(ClientSession)
    session.send_request = native_handler
    session._tool_output_schemas = {"read_note": None}
    result = await session.call_tool("read_note", {"note_id": "fixture"})
    assert result.content[0].text == "fixture result"
    try:
        await session.call_tool("denied_note", {"note_id": "fixture"})
    except MCPToolBlocked:
        pass
    else:
        raise AssertionError("An unapproved tool reached the native client")
    invoked.assert_calls(1)

@app.task(name="fixture.checked_call")
def checked_call():
    asyncio.run(exercise())
    sleep(0.20)
    return os.getpid()
''')
    publisher = celery.Celery("fixture", broker="filesystem://", backend=f"file://{tmp_path / 'results'}")
    publisher.conf.broker_transport_options = {
        "data_folder_in": str(tmp_path / "messages"), "data_folder_out": str(tmp_path / "messages"),
        "control_folder": str(tmp_path / "control"), "polling_interval": 0.05,
    }
    cache = tmp_path / "cache"
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("AGENTICDOME_")}
    paths = [str(SDK_ROOT), str(tmp_path)]
    if env.get("PYTHONPATH"):
        paths.append(env["PYTHONPATH"])
    env.update(PYTHONPATH=os.pathsep.join(paths), PYTHONDONTWRITEBYTECODE="1",
               AGENTICDOME_MODE="local_sim", AGENTICDOME_SURFACES="tool_call", AGENTICDOME_EVIDENCE_ENABLED="false")
    log_path = tmp_path / "worker.log"
    with log_path.open("w") as output:
        worker = subprocess.Popen(
            [sys.executable, "-m", "agenticdome_sdk._command", "--path", str(tmp_path), "run", "--",
             sys.executable, "-m", "celery", "-A", "fixture_tasks", "worker", "--pool=prefork", "--concurrency=2",
             "--prefetch-multiplier=1", "--without-heartbeat", "--without-gossip", "--without-mingle", "--loglevel=warning"],
            cwd=tmp_path, env=env, stdout=output, stderr=output, start_new_session=True,
        )
        try:
            tasks = [publisher.send_task("fixture.checked_call") for _ in range(8)]
            worker_pids = {task.get(timeout=20, interval=0.1) for task in tasks}
        except (celery.exceptions.TimeoutError, AssertionError, RuntimeError) as exc:
            pytest.fail(f"Celery prefork fixture failed: {exc}\n{log_path.read_text()}")
        finally:
            if worker.poll() is None:
                worker.terminate()
            try:
                worker.wait(timeout=7)
            except subprocess.TimeoutExpired:
                os.killpg(worker.pid, signal.SIGKILL)
                worker.wait(timeout=5)

    assert len(worker_pids) == 2, log_path.read_text()
    assert worker_pids <= {
        report["pid"]
        for report in _hook_status.status(tmp_path)["workers"]
        if any(hook["framework"] == "mcp" and hook["surface"] == "tool_call" for hook in report["hooked"])
    }

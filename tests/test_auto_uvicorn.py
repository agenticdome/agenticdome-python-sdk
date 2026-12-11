import json
import os
import signal
import socket
import subprocess
import sys
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import ProxyHandler, build_opener

import pytest

from test_auto import SDK_ROOT


@pytest.mark.skipif(os.name != "posix", reason="Fixture passes a private listening socket to uvicorn")
@pytest.mark.parametrize("mode", ["workers", "reload", "gunicorn", "gunicorn-preload"])
def test_asgi_workers_deny_tools_and_report_attachment(tmp_path, mode):
    pytest.importorskip("fastapi")
    pytest.importorskip("uvicorn")
    pytest.importorskip("mcp.client.session")
    if mode.startswith("gunicorn"):
        pytest.importorskip("gunicorn")
    application = tmp_path / "application.py"
    source = """import os
from fastapi import FastAPI
from mcp import types
from mcp.client.session import ClientSession
from agenticdome_sdk import ExecutionSpy, protect
from agenticdome_sdk.mcp_host import AgenticDomeMCPHostFirewall, MCPToolBlocked

app = FastAPI()

async def decide(self, *, tool_name, tool_args, context):
    return {'verdict': 'ALLOWED' if tool_name == 'read_note' else 'BLOCKED'}

AgenticDomeMCPHostFirewall.authorize_mcp_tool_call = decide

@app.get('/fixture')
async def fixture():
    native = ClientSession.__new__(ClientSession)
    native._tool_output_schemas = {'read_note': None}
    calls = ExecutionSpy('fixture handler')

    @calls.wrap
    async def send(request, *args, **kwargs):
        return types.CallToolResult(content=[types.TextContent(type='text', text='fixture')])

    native.send_request = send
    await native.call_tool('read_note')
    try:
        await native.call_tool('denied_note')
    except MCPToolBlocked:
        calls.assert_calls(1)
        return {'pid': os.getpid(), 'denied': True, 'hook_report': protect(), 'revision': 'initial'}
    raise RuntimeError('Denied tool reached the fixture handler')
"""
    application.write_text(source)
    env = {name: value for name, value in os.environ.items() if not name.upper().startswith("AGENTICDOME_")}
    fixture_path = os.pathsep.join(filter(None, (str(SDK_ROOT), os.environ.get("AGENTICDOME_TEST_GUNICORN_PATH", ""))))
    env.update(
        AGENTICDOME_MODE="local_sim", PYTHONPATH=fixture_path, PYTHONDONTWRITEBYTECODE="1",
        XDG_CACHE_HOME=str(tmp_path / "cache"),
    )
    seen = {}
    client = build_opener(ProxyHandler({}))
    log = tmp_path / "uvicorn.log"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener, log.open("wb") as output:
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        port = listener.getsockname()[1]
        if mode.startswith("gunicorn"):
            command = ["gunicorn", "application:app", "--workers", "2", "--bind", f"fd://{listener.fileno()}",
                       "--worker-class", "uvicorn.workers.UvicornWorker"]
            if mode == "gunicorn-preload":
                command.append("--preload")
        else:
            options = ["--workers", "2"] if mode == "workers" else ["--reload", "--reload-dir", str(tmp_path)]
            command = ["uvicorn", "application:app", *options, "--fd", str(listener.fileno())]
        supervisor = subprocess.Popen(
            [sys.executable, "-m", "agenticdome_sdk.onboarding_cli", "--path", str(tmp_path), "run", "--",
             sys.executable, "-m", *command],
            cwd=tmp_path, env=env, stdout=output, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            pass_fds=(listener.fileno(),), start_new_session=True,
        )
        try:
            deadline = monotonic() + 22
            while monotonic() < deadline and len(seen) < 2 and supervisor.poll() is None:
                try:
                    with client.open(f"http://127.0.0.1:{port}/fixture", timeout=0.35) as response:
                        result = json.load(response)
                except (URLError, TimeoutError, ConnectionError):
                    sleep(0.10)
                    continue
                assert result["denied"] is True
                assert result["pid"] == result["hook_report"]["pid"]
                assert any(entry["framework"] == "mcp" for entry in result["hook_report"]["hooked"])
                if mode == "reload":
                    if not seen:
                        assert result["revision"] == "initial"
                        application.write_text(source.replace("'initial'", "'reloaded'"))
                    elif result["revision"] != "reloaded" or result["pid"] in seen:
                        continue
                seen[result["pid"]] = result["revision"]
        finally:
            if supervisor.poll() is None:
                os.killpg(supervisor.pid, signal.SIGTERM)
            try:
                supervisor.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(supervisor.pid, signal.SIGKILL)
                supervisor.wait(timeout=5)
    assert len(seen) == 2, log.read_text()
    if mode == "reload":
        assert set(seen.values()) == {"initial", "reloaded"}

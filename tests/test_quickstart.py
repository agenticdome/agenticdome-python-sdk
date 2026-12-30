"""Connect through the public CLI, with only the portal transport replaced."""
import json
from pathlib import Path

import pytest

from agenticdome_sdk import _command, connect, quickstart
from agenticdome_sdk.onboarding_cli import inspect_repository


@pytest.fixture
def portal(monkeypatch, tmp_path):
    calls = []
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(connect.time, "sleep", lambda _: None)

    def request(url, data, *args, **kwargs):
        assert url.startswith("https://tenant.test/api/agentguard/connect/")
        assert kwargs["no_redirect"]
        calls.append(data)
        if url.endswith("/device"):
            return {"verification_uri_complete": "https://tenant.test/device", "user_code": "AAAA-BBBB", "device_code": "fixture"}
        if url.endswith("/token"):
            return {"tenant_id": "31", "session_uuid": "fixture", "runtime": {"api_base": "https://runtime.test"},
                    "access_token": "private-token"}
        assert url.endswith("/workloads") and args == ("private-token",)
        return {"workload_uuid": data["workload_uuid"], "workload_key": "a" * 64, "journey": "mcp" if "mcp" in data["frameworks"] else "general"}
    monkeypatch.setattr(connect, "_request", request)
    return calls


CMD = ["connect", "--portal", "https://tenant.test", "--no-browser", "--yes"]


def test_browser_to_mcp_launch(portal, capsys):
    source = "from mcp import ClientSession\nif __name__ == '__main__':\n    raise RuntimeError('never import me')\n"
    Path("client.py").write_text(source)
    _command.main(CMD)
    out = capsys.readouterr().out
    assert "agenticdome run -- python client.py" in out
    assert "/mcp-onboarding?workload=" in out
    assert portal[0]["scopes"] == ["workload:write"]
    assert portal[2]["capabilities"]["onboarding"]["roles"] == ["client"]
    state = Path(".agenticdome/connect-session.json").read_text()
    assert "private-token" not in state + out
    assert "never import me" not in json.dumps(portal)
    assert Path("client.py").read_text() == source
    assert not Path(".agenticdome/scaffold").exists()
    _command.main(CMD)
    assert portal[5]["workload_uuid"] == portal[2]["workload_uuid"]
    assert portal[5]["attestation_public_key"] == portal[2]["attestation_public_key"]
    with pytest.raises(SystemExit, match="different portal"):
        _command.main(CMD + ["--environment", "production"])


def test_fixed_start_and_explicit_guards(portal, capsys):
    Path("main.py").write_text("from fastapi import FastAPI\napp = FastAPI()\ndef execute_tool(): pass\n")
    _command.main(CMD + ["--fixed-startup"])
    out = capsys.readouterr().out
    assert "agenticdome.protect()" in out and "AI Instruction" in out
    assert "agenticdome run -- python" not in out
    assert "python -m uvicorn main:app" in out
    assert portal[2]["capabilities"]["onboarding"]["automatic"] == 0
    Path("main.py").write_text("import agenticdome as ad\nad.protect()\nif __name__ == '__main__': pass\n")
    _command.main(CMD)
    out = capsys.readouterr().out
    assert "Found protect()" in out and "agenticdome run --" not in out


def test_ambiguous_entry_and_untrusted_script(portal, capsys):
    Path("package.json").write_text(json.dumps({"scripts": {"start": "do-not-publish-this private-argument"}}))
    Path("agent.py").write_text("if __name__ == '__main__': pass\n")
    _command.main(CMD)
    out = capsys.readouterr().out
    assert "Confirm the service entry point" in out and "Suggested start" not in out
    assert "private-argument" not in out + json.dumps(portal)


def test_rejected_metadata(portal, monkeypatch):
    Path("agent.py").write_text("import agenticdome\n")
    monkeypatch.setattr("builtins.input", lambda _: "n")
    with pytest.raises(SystemExit, match="No workload registered"):
        _command.main(CMD[:-1])
    assert len(portal) == 2 and not Path(".agenticdome/connect-session.json").exists()


def test_mixed_mcp_and_custom_dispatcher(tmp_path, monkeypatch):
    (tmp_path / "server.py").write_text("from mcp.server.fastmcp import FastMCP\ndef dispatch_tool(x): pass\n")
    facts = quickstart.Signals()
    report = inspect_repository(tmp_path, remote_analysis=False, signals=facts)
    monkeypatch.setattr(quickstart.importlib.metadata, "version", lambda _: "0.0.1")
    plan = quickstart.assess(report, facts, tmp_path)
    assert plan["automatic"] and plan["mcp"]
    assert {"dependencies", "custom"}.issubset(plan["reasons"])
    assert "Never duplicate" in quickstart.instruction(plan, "test")


@pytest.mark.parametrize("url", ["http://remote.test", "https://tenant.test/path", "https://user:pw@tenant.test", "https://tenant.test?key=1"])
def test_unsafe_portal(url):
    with pytest.raises(SystemExit):
        quickstart.origin(url, local=True)


def test_existing_supervisor_not_prefixed_again(portal, capsys):
    Path("launch.py").write_text('launcher = "agenticdome"\ncommand = [launcher, "run", "--", "python", "main.py"]')
    _command.main(CMD)
    assert "Do not wrap it again" in capsys.readouterr().out
    assert portal[2]["capabilities"]["onboarding"]["method"] == "launcher"


def test_desktop_config_recommends_routing(portal, capsys):
    Path("mcp.json").write_text(json.dumps({"mcpServers": {"internal": {"command": "private-command"}}}))
    _command.main(CMD)
    output = capsys.readouterr().out
    assert "mcp wrap --help" in output and "private-command" not in output + json.dumps(portal)
    assert portal[2]["capabilities"]["onboarding"]["method"] == "gateway"


def test_node_mcp_client_checks_both_packages(portal, capsys):
    Path("client.js").write_text("import {Client} from '@modelcontextprotocol/sdk/client/index.js';")
    _command.main(CMD)
    assert "agenticdome run -- node client.js" in capsys.readouterr().out
    assert "dependencies" in portal[2]["capabilities"]["onboarding"]["reasons"]


@pytest.mark.parametrize("blocked", ["root", "state"])
def test_unusable_folder_stops_before_browser_approval(portal, tmp_path, monkeypatch, blocked):
    state = tmp_path / ".agenticdome"
    state.mkdir()
    denied = tmp_path if blocked == "root" else state
    real_access = connect.os.access
    monkeypatch.setattr(connect.os, "access", lambda path, mode: Path(path) != denied and real_access(path, mode))
    with pytest.raises(SystemExit, match="agenticdome --path"):
        _command.main(CMD)
    assert portal == []
    assert not list(state.iterdir())


def test_explicit_path_registers_only_the_selected_workload(portal, tmp_path):
    app = tmp_path / "service"
    app.mkdir()
    (app / "app.py").write_text("print('fixture')")
    _command.main(["--path", str(app), *CMD])
    assert (app / ".agenticdome/connect-session.json").is_file()
    assert not (tmp_path / ".agenticdome").exists()


def test_optional_inputs_are_bounded_and_do_not_export_values(portal, capsys):
    Path("app.py").write_text("""
@server.tool(name="docs.read")
def read(query: str, limit: int = 12389, secret_token: str = 'do-not-publish'):
    raise RuntimeError("not imported")
client.check(tool_name="ops.send", tool_platform="python", tool_args={"user_id": "never-upload", "password": "hidden"})
client.check(tool_name=dynamic, tool_args={"wrong": "not collected"})
""")
    _command.main(CMD)
    assert "tool_inputs" not in portal[-1]["capabilities"]["onboarding"]
    _command.main(CMD + ["--include-tool-inputs"])
    rows = portal[-1]["capabilities"]["onboarding"]["tool_inputs"]
    assert rows == [
        {"tool": "docs.read", "source": "signature", "fields": [
            {"name": "query", "type": "string", "required": True},
            {"name": "limit", "type": "integer", "required": False}]},
        {"tool": "ops.send", "platform": "python", "source": "call", "fields": [
            {"name": "user_id", "type": "unknown"}]},
    ]
    sent = json.dumps(portal) + capsys.readouterr().out
    for value in ("never-upload", "do-not-publish", "secret_token", "12389"):
        assert value not in sent


def test_optional_inputs_respect_scope_and_limits():
    s = quickstart.Signals()
    s.include_tool_inputs = True
    code = "\n".join(f"@tool\ndef task{i}(" + ",".join(f"arg{j}" for j in range(30)) + "): pass" for i in range(40))
    s.observe("tests/mock.py", code)
    assert not s.tool_inputs
    s.observe("app.py", code)
    assert len(s.tool_inputs) == 25
    assert all(len(t["fields"]) == 20 for t in s.tool_inputs)


def test_specialists_connect_explicit_names_only(portal):
    Path("agents.json").write_text(json.dumps({"agents":[{"id":"finance", "framework":"python", "prompt":"never export"}]}))
    Path("agent_routes.json").write_text(json.dumps({"routes":{"forecast":"never export"}}))
    Path("main.py").write_text('from agents import Agent\nAGENT_HANDLERS={"stats": handle}\n'
                               'a=Agent(name="assistant",instructions="never export this text")\n')
    Path("agenticdome.specialists.json").write_text(json.dumps({
        "schema":"agenticdome.specialists.v1", "specialists":[
            {"id":"reporter","framework":"python","parent":"assistant","task":"report","tool":"reports.read"}]}))
    _command.main(CMD)
    assert "specialists" not in portal[2]["capabilities"]["onboarding"]
    _command.main(CMD + ["--include-specialists"])
    info = portal[5]["capabilities"]["onboarding"]
    assert {r["source"] for r in info["specialists"]} == {"manifest", "route", "definition"}
    assert "never export" not in json.dumps(info)
    assert info["specialists"][0]["parent"] == "assistant"
    assert {"finance", "forecast", "assistant", "stats"} <= {s["id"] for s in info["specialists"]}
    Path("agenticdome.specialists.json").write_text('{"schema":"agenticdome.specialists.v1","specialists":[{"id":"reporter","framework":"python","token":"secret"}]}')
    with pytest.raises(SystemExit, match="specialists.json"):
        _command.main(CMD + ["--include-specialists"])


def test_runtime_specialists_opt_in_bound_and_dedupe(monkeypatch):
    from agenticdome_sdk import specialists as s
    monkeypatch.setattr(s, "_rows", [])
    notifications = []
    monkeypatch.setattr(s, "_notify", lambda: notifications.append(True))
    monkeypatch.setenv("AGENTICDOME_SPECIALIST_DISCOVERY", "0")
    assert not s.register_specialist("chat", "python")
    monkeypatch.setenv("AGENTICDOME_SPECIALIST_DISCOVERY", "1")
    assert not s.register_specialist("admi_"+"b"*64, "python")
    assert s.register_specialist("chat","python",parent="router",tool="reply")
    assert not s.register_specialist("chat","python",parent="router",tool="reply")
    assert s.snapshot()[0]["tool"] == "reply"
    for i in range(60):
        s.observe("runtime",f"worker_{i}","python")
    assert len(s.snapshot()) == 41 and len(notifications) == 61
    assert s.snapshot()[0]["id"] == "worker_59"

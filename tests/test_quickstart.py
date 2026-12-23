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

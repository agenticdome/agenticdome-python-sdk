import json
import hashlib
import importlib.util
from io import BytesIO
from pathlib import Path

from agenticdome_sdk.mcp_config_wrap import (
    APPDATA_CONFIGS,
    HOME_CONFIGS,
    PROJECT_CONFIGS,
    MCP_STDIO_MAX_FRAME_BYTES,
    MCP_STDIO_MAX_HEADER_BYTES,
    _direct_gateway_session,
    _load_config,
    _read_stdio_frame,
    _stdio_exec_spec,
    _stdio_gateway_headers,
    _stdio_gateway_record_response_headers,
    _stdio_gateway_spec,
    known_config_paths,
    unwrap_configs,
    wrap_configs,
)
from agenticdome_sdk.onboarding_cli import main as onboarding_main


def test_mcp_wrap_known_locations_match_discovery_collector(platform_checkout):
    collector_path = platform_checkout / "discovery" / "agenticdome_discover.py"
    spec = importlib.util.spec_from_file_location("agenticdome_discover_fixture", collector_path)
    assert spec is not None and spec.loader is not None
    collector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(collector)

    assert tuple(path for path, _client in HOME_CONFIGS) == collector.LOCAL_MCP_CONFIGS
    assert tuple(path for path, _client in APPDATA_CONFIGS) == collector.APPDATA_MCP_CONFIGS
    assert tuple(path for path, _client in PROJECT_CONFIGS) == collector.PROJECT_MCP_CONFIGS


def test_mcp_wrap_default_discovery_wraps_collector_known_locations_and_restores(tmp_path: Path, monkeypatch):
    home = tmp_path / "home"
    appdata = tmp_path / "appdata"
    root = tmp_path / "project"
    root.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setenv("APPDATA", str(appdata))

    codex = home / ".codex/config.toml"
    gemini = home / ".gemini/settings.json"
    openclaw = home / ".openclaw/openclaw.json"
    vscode = appdata / "Code/User/mcp.json"
    vscode_insiders = appdata / "Code - Insiders/User/mcp.json"
    claude_root = root / ".claude.json"
    claude_settings = root / ".claude/settings.json"
    codex_workspace = root / ".codex/config.toml"
    openclaw_workspace = root / ".openclaw/openclaw.json"
    gemini_workspace = root / ".gemini/settings.json"
    claude_workspace = root / ".mcp.json"
    cursor_workspace = root / ".cursor/mcp.json"
    vscode_workspace = root / ".vscode/mcp.json"
    codex.parent.mkdir(parents=True)
    gemini.parent.mkdir(parents=True)
    openclaw.parent.mkdir(parents=True)
    vscode.parent.mkdir(parents=True)
    vscode_insiders.parent.mkdir(parents=True)
    claude_root.parent.mkdir(parents=True, exist_ok=True)
    claude_settings.parent.mkdir(parents=True)
    codex_workspace.parent.mkdir(parents=True)
    openclaw_workspace.parent.mkdir(parents=True)
    gemini_workspace.parent.mkdir(parents=True)
    claude_workspace.parent.mkdir(parents=True, exist_ok=True)
    cursor_workspace.parent.mkdir(parents=True)
    vscode_workspace.parent.mkdir(parents=True)

    originals = {
        codex: b'[mcp.servers.codex]\nurl = "https://codex.example.test/mcp"\n',
        gemini: json.dumps({"mcpServers": {"gemini": {"url": "https://gemini.example.test/mcp"}}}, indent=2).encode() + b"\n",
        openclaw: json.dumps({"mcpServers": {"openclaw": {"command": "node", "args": ["openclaw-mcp.js"]}}}, indent=2).encode() + b"\n",
        vscode: json.dumps({"servers": {"vscode": {"serverUrl": "https://vscode.example.test/mcp"}}}, indent=2).encode() + b"\n",
        vscode_insiders: json.dumps({"servers": {"vscode-insiders": {"serverUrl": "https://vscode-insiders.example.test/mcp"}}}, indent=2).encode() + b"\n",
        claude_root: json.dumps({"mcpServers": {"claude-root": {"url": "https://claude-root.example.test/mcp"}}}, indent=2).encode() + b"\n",
        claude_settings: json.dumps({"mcpServers": {"claude-settings": {"url": "https://claude-settings.example.test/mcp"}}}, indent=2).encode() + b"\n",
        codex_workspace: b'[mcp.servers.codex_workspace]\nurl = "https://codex-workspace.example.test/mcp"\n',
        openclaw_workspace: json.dumps({"mcpServers": {"openclaw-workspace": {"url": "https://openclaw-workspace.example.test/mcp"}}}, indent=2).encode() + b"\n",
        gemini_workspace: json.dumps({"mcpServers": {"gemini-workspace": {"url": "https://gemini-workspace.example.test/mcp"}}}, indent=2).encode() + b"\n",
        claude_workspace: json.dumps({"mcpServers": {"claude-workspace": {"url": "https://claude-workspace.example.test/mcp"}}}, indent=2).encode() + b"\n",
        cursor_workspace: json.dumps({"mcpServers": {"cursor-workspace": {"url": "https://cursor-workspace.example.test/mcp"}}}, indent=2).encode() + b"\n",
        vscode_workspace: json.dumps({"servers": {"workspace": {"serverUrl": "https://workspace.example.test/mcp"}}}, indent=2).encode() + b"\n",
    }
    for path, content in originals.items():
        path.write_bytes(content)

    wrapped = wrap_configs(root, gateway_url="https://gateway.example.test/gateway/v1", apply=True)

    assert wrapped["status"] == "wrapped"
    changed_paths = {Path(change["path"]) for change in wrapped["changes"] if change.get("changed")}
    assert changed_paths == set(originals)
    assert _load_config(codex)["mcp"]["servers"]["codex"]["url"] == "https://gateway.example.test/gateway/v1/mcp/codex"
    assert _load_config(gemini)["mcpServers"]["gemini"]["url"] == "https://gateway.example.test/gateway/v1/mcp/gemini"
    assert _load_config(openclaw)["mcpServers"]["openclaw"]["agenticdome_wrapped"] is True
    assert _load_config(vscode)["servers"]["vscode"]["serverUrl"] == "https://gateway.example.test/gateway/v1/mcp/vscode"
    assert _load_config(vscode_insiders)["servers"]["vscode-insiders"]["serverUrl"] == "https://gateway.example.test/gateway/v1/mcp/vscode-insiders"
    assert _load_config(claude_root)["mcpServers"]["claude-root"]["url"] == "https://gateway.example.test/gateway/v1/mcp/claude-root"
    assert _load_config(claude_settings)["mcpServers"]["claude-settings"]["url"] == "https://gateway.example.test/gateway/v1/mcp/claude-settings"
    assert _load_config(codex_workspace)["mcp"]["servers"]["codex_workspace"]["url"] == "https://gateway.example.test/gateway/v1/mcp/codex-workspace"
    assert _load_config(openclaw_workspace)["mcpServers"]["openclaw-workspace"]["url"] == "https://gateway.example.test/gateway/v1/mcp/openclaw-workspace"
    assert _load_config(gemini_workspace)["mcpServers"]["gemini-workspace"]["url"] == "https://gateway.example.test/gateway/v1/mcp/gemini-workspace"
    assert _load_config(claude_workspace)["mcpServers"]["claude-workspace"]["url"] == "https://gateway.example.test/gateway/v1/mcp/claude-workspace"
    assert _load_config(cursor_workspace)["mcpServers"]["cursor-workspace"]["url"] == "https://gateway.example.test/gateway/v1/mcp/cursor-workspace"
    assert _load_config(vscode_workspace)["servers"]["workspace"]["serverUrl"] == "https://gateway.example.test/gateway/v1/mcp/workspace"

    restored = unwrap_configs(root, apply=True)

    assert restored["status"] == "unwrapped"
    for path, content in originals.items():
        assert path.read_bytes() == content


def test_mcp_wrap_diffs_without_writing_and_redacts_secrets(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = {
        "mcpServers": {
            "crm": {
                "url": "https://user:password@crm.example.test/mcp?token=secret-token-value",
                "headers": {"Authorization": "Bearer secret-token-value"},
            },
            "fragmented": {"url": "https://fragment.example.test/mcp#fixture-session-fragment"},
            "local": {"command": "node", "args": ["server.js", "--api-key=private"]},
        }
    }
    config.write_text(json.dumps(original), encoding="utf-8")

    result = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["crm", "fragmented"],
        apply=False,
    )

    assert result["status"] == "diff_only"
    assert json.loads(config.read_text(encoding="utf-8")) == original
    diff = result["changes"][0]["diff"]
    assert "https://gateway.example.test/gateway/v1/mcp/crm" in diff
    assert "secret-token-value" not in diff
    assert "user:password" not in diff
    assert "fixture-session-fragment" not in diff
    assert "#[redacted]" in diff
    assert "[redacted]" in diff
    assert '"Authorization": "[redacted]"' in diff


def test_mcp_wrap_rejects_blank_explicit_server_selector_without_wrapping_all(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = {
        "mcpServers": {
            "crm": {"url": "https://crm.example.test/mcp"},
            "billing": {"url": "https://billing.example.test/mcp"},
        }
    }
    raw = json.dumps(original, indent=2).encode() + b"\n"
    config.write_bytes(raw)

    for apply in (False, True):
        try:
            wrap_configs(
                tmp_path,
                gateway_url="https://gateway.example.test/gateway/v1",
                configs=[config],
                servers=["  "],
                apply=apply,
            )
        except ValueError as exc:
            assert "must not be blank" in str(exc)
        else:
            raise AssertionError("blank MCP server selector was accepted")

        assert config.read_bytes() == raw


def test_mcp_wrap_rejects_path_unsafe_explicit_server_selectors_without_state(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = {
        "mcpServers": {
            "crm": {"url": "https://crm.example.test/mcp"},
        }
    }
    raw = json.dumps(original, indent=2).encode() + b"\n"
    config.write_bytes(raw)

    for selector in ("../crm", "crm/../admin", "crm%2F..%2Fadmin", "crm%5C..%5Cadmin", "-crm"):
        try:
            wrap_configs(
                tmp_path,
                gateway_url="https://gateway.example.test/gateway/v1",
                configs=[config],
                servers=[selector],
                apply=True,
            )
        except ValueError as exc:
            assert "traversal segments or option-like prefixes" in str(exc)
        else:
            raise AssertionError(f"path-unsafe MCP server selector was accepted: {selector}")

        assert config.read_bytes() == raw
        assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()
        assert not (tmp_path / ".agenticdome/mcp-wrap-backups").exists()


def test_mcp_wrap_sanitizes_discovered_path_like_server_names_and_still_unwraps(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = {
        "mcpServers": {
            "../crm": {"url": "https://crm.example.test/mcp"},
            "ops%2Fadmin": {"url": "https://ops.example.test/mcp"},
            "valid": {"url": "https://valid.example.test/mcp"},
        }
    }
    raw = json.dumps(original, indent=2).encode() + b"\n"
    config.write_bytes(raw)

    preview = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        apply=False,
    )
    applied = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["valid"],
        apply=True,
    )

    rendered_preview = json.dumps(preview, sort_keys=True)
    changed = _load_config(config)
    assert preview["status"] == "diff_only"
    assert "https://gateway.example.test/gateway/v1/mcp/crm" in rendered_preview
    assert "https://gateway.example.test/gateway/v1/mcp/ops-2fadmin" in rendered_preview
    assert applied["status"] == "wrapped"
    assert changed["mcpServers"]["valid"]["url"] == "https://gateway.example.test/gateway/v1/mcp/valid"
    assert changed["mcpServers"]["../crm"] == original["mcpServers"]["../crm"]
    assert changed["mcpServers"]["ops%2Fadmin"] == original["mcpServers"]["ops%2Fadmin"]

    restored = unwrap_configs(tmp_path, apply=True)

    assert restored["status"] == "unwrapped"
    assert config.read_bytes() == raw


def test_mcp_wrap_redacts_percent_encoded_sensitive_query_keys(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = {
        "mcpServers": {
            "crm": {
                "url": "https://crm.example.test/mcp?api%5Fkey=encoded-secret-value&region=us",
            },
        }
    }
    raw = json.dumps(original, indent=2).encode() + b"\n"
    config.write_bytes(raw)

    preview = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["crm"],
        apply=False,
    )
    applied = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["crm"],
        apply=True,
    )

    assert preview["status"] == "diff_only"
    assert "encoded-secret-value" not in preview["changes"][0]["diff"]
    assert "api%5Fkey=[redacted]" in preview["changes"][0]["diff"]
    assert applied["status"] == "no_changes"
    assert applied["changes"] == [{
        "path": str(config.resolve()),
        "client": "explicit",
        "changed": False,
        "skipped": [{"server": "crm", "reason": "inline_secret_backup_refused"}],
    }]
    assert config.read_bytes() == raw
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()
    assert "encoded-secret-value" not in json.dumps(applied, sort_keys=True)


def test_mcp_wrap_redacts_sensitive_http_headers_and_refuses_backup(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = {
        "mcpServers": {
            "crm": {
                "url": "https://crm.example.test/mcp",
                "headers": {
                    "Authorization": "Basic fixture-basic-value",
                    "X-API-Key": "fixture-x-api-key-value",
                },
            },
        }
    }
    raw = json.dumps(original, indent=2).encode() + b"\n"
    config.write_bytes(raw)

    preview = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["crm"],
        apply=False,
    )
    applied = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["crm"],
        apply=True,
    )

    rendered_preview = json.dumps(preview, sort_keys=True)
    rendered_applied = json.dumps(applied, sort_keys=True)
    assert preview["status"] == "diff_only"
    assert "fixture-basic-value" not in rendered_preview
    assert "fixture-x-api-key-value" not in rendered_preview
    assert '"Authorization": "[redacted]"' in preview["changes"][0]["diff"]
    assert '"X-API-Key": "[redacted]"' in preview["changes"][0]["diff"]
    assert applied["status"] == "no_changes"
    assert applied["changes"] == [{
        "path": str(config.resolve()),
        "client": "explicit",
        "changed": False,
        "skipped": [{"server": "crm", "reason": "inline_secret_backup_refused"}],
    }]
    assert config.read_bytes() == raw
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()
    assert not (tmp_path / ".agenticdome/mcp-wrap-backups").exists()
    assert "fixture-basic-value" not in rendered_applied
    assert "fixture-x-api-key-value" not in rendered_applied


def test_mcp_wrap_redacts_percent_encoded_sensitive_http_header_names_and_refuses_backup(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = {
        "mcpServers": {
            "crm": {
                "url": "https://crm.example.test/mcp",
                "headers": {
                    "X%2DAPI%2DKey": "fixture-encoded-header-value",
                    "region": "fixture-public-region",
                },
            },
        }
    }
    raw = json.dumps(original, indent=2).encode() + b"\n"
    config.write_bytes(raw)

    preview = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["crm"],
        apply=False,
    )
    applied = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["crm"],
        apply=True,
    )

    rendered_preview = json.dumps(preview, sort_keys=True)
    rendered_applied = json.dumps(applied, sort_keys=True)
    assert preview["status"] == "diff_only"
    assert "fixture-encoded-header-value" not in rendered_preview
    assert '"X%2DAPI%2DKey": "[redacted]"' in preview["changes"][0]["diff"]
    assert '"region": "fixture-public-region"' in preview["changes"][0]["diff"]
    assert applied["status"] == "no_changes"
    assert applied["changes"] == [{
        "path": str(config.resolve()),
        "client": "explicit",
        "changed": False,
        "skipped": [{"server": "crm", "reason": "inline_secret_backup_refused"}],
    }]
    assert config.read_bytes() == raw
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()
    assert not (tmp_path / ".agenticdome/mcp-wrap-backups").exists()
    assert "fixture-encoded-header-value" not in rendered_applied


def test_mcp_wrap_apply_refuses_to_store_inline_secrets_in_backup(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = {
        "mcpServers": {
            "crm": {
                "url": "https://user:password@crm.example.test/mcp?token=secret-token-value",
                "headers": {"Authorization": "Bearer secret-token-value"},
            },
            "local": {"command": "node", "args": ["server.js"]},
        }
    }
    raw = json.dumps(original, indent=2).encode() + b"\n"
    config.write_bytes(raw)

    preview = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["crm"],
        apply=False,
    )
    applied = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["crm"],
        apply=True,
    )

    assert preview["status"] == "diff_only"
    assert "secret-token-value" not in preview["changes"][0]["diff"]
    assert applied["status"] == "no_changes"
    assert applied["changes"] == [{
        "path": str(config.resolve()),
        "client": "explicit",
        "changed": False,
        "skipped": [{"server": "crm", "reason": "inline_secret_backup_refused"}],
    }]
    assert config.read_bytes() == raw
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()
    assert not (tmp_path / ".agenticdome/mcp-wrap-backups").exists()
    assert "secret-token-value" not in json.dumps(applied, sort_keys=True)


def test_mcp_wrap_hashes_secret_like_server_names_in_output_routes_and_shim_args(tmp_path: Path):
    secret_server = "api_key=fixture-secret-value"
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps({
        "mcpServers": {
            secret_server: {"url": "https://crm.example.test/mcp"},
            "stdio": {"command": "python", "args": ["server.py"]},
        }
    }), encoding="utf-8")

    http_preview = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=[secret_server],
        apply=False,
    )

    rendered_preview = json.dumps(http_preview, sort_keys=True)
    assert "fixture-secret-value" not in rendered_preview
    assert "[redacted]" in rendered_preview
    assert f"https://gateway.example.test/gateway/v1/mcp/mcp-{hashlib.sha256(secret_server.encode()).hexdigest()[:12]}" in rendered_preview
    assert "api-key-fixture-secret-value" not in rendered_preview

    stdio_config = tmp_path / "stdio.json"
    original_stdio = json.dumps({"mcpServers": {secret_server: {"command": "python", "args": ["server.py"]}}})
    stdio_config.write_text(original_stdio, encoding="utf-8")
    stdio_wrapped = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[stdio_config],
        servers=[secret_server],
        apply=True,
    )

    assert stdio_wrapped["status"] == "no_changes"
    assert stdio_wrapped["changes"][0]["skipped"] == [{"server": "[redacted]", "reason": "inline_secret_backup_refused"}]
    assert "fixture-secret-value" not in json.dumps(stdio_wrapped, sort_keys=True)
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()
    assert stdio_config.read_text(encoding="utf-8") == original_stdio


def test_mcp_wrap_redacts_percent_encoded_secret_like_server_names(tmp_path: Path):
    secret_server = "api%5Fkey=fixture-secret-value"
    config = tmp_path / "mcp.json"
    original = json.dumps({
        "mcpServers": {
            secret_server: {"url": "https://crm.example.test/mcp"},
        }
    }, indent=2).encode() + b"\n"
    config.write_bytes(original)

    preview = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=[secret_server],
        apply=False,
    )
    applied = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=[secret_server],
        apply=True,
    )

    rendered_preview = json.dumps(preview, sort_keys=True)
    rendered_applied = json.dumps(applied, sort_keys=True)
    route_hash = hashlib.sha256(secret_server.encode()).hexdigest()[:12]
    assert preview["status"] == "diff_only"
    assert preview["selected_servers"] == ["[redacted]"]
    assert "fixture-secret-value" not in rendered_preview
    assert "api%5Fkey" not in rendered_preview
    assert f"https://gateway.example.test/gateway/v1/mcp/mcp-{route_hash}" in rendered_preview
    assert applied["status"] == "no_changes"
    assert applied["changes"] == [{
        "path": str(config.resolve()),
        "client": "explicit",
        "changed": False,
        "skipped": [{"server": "[redacted]", "reason": "inline_secret_backup_refused"}],
    }]
    assert config.read_bytes() == original
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()
    assert "fixture-secret-value" not in rendered_applied
    assert "api%5Fkey" not in rendered_applied


def test_mcp_wrap_stdio_entry_points_at_gateway_route_not_original_command(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = {
        "mcpServers": {
            "local": {"command": "python", "args": ["server.py"]},
        }
    }
    config.write_text(json.dumps(original), encoding="utf-8")

    wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        apply=True,
    )

    changed = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]["local"]
    args = changed["args"]
    assert changed["command"]
    assert "stdio-gateway-shim" in args
    assert "--gateway-url" in args
    assert args[args.index("--gateway-url") + 1] == "https://gateway.example.test/gateway/v1/mcp/local"
    assert "server.py" not in json.dumps(changed)
    assert "python" not in args[args.index("stdio-gateway-shim") + 1 :]

    gateway_url, cwd, command = _stdio_gateway_spec(
        tmp_path / ".agenticdome/mcp-wrap-manifest.json",
        str(config),
        "https://gateway.example.test/gateway/v1/mcp/local",
        "local",
    )
    assert gateway_url == "https://gateway.example.test/gateway/v1/mcp/local"
    assert cwd is None
    assert command == "python"


def test_mcp_stdio_frame_reader_reads_exact_valid_payload():
    payload = b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
    frame = b"Content-Length: " + str(len(payload)).encode("ascii") + b"\r\n\r\n" + payload

    assert _read_stdio_frame(BytesIO(frame)) == payload


def test_mcp_stdio_frame_reader_rejects_oversized_length_before_payload_read():
    class GuardedSource(BytesIO):
        def read(self, size=-1):  # noqa: ANN001
            raise AssertionError("payload should not be read for an oversized frame")

    frame = (
        b"Content-Length: "
        + str(MCP_STDIO_MAX_FRAME_BYTES + 1).encode("ascii")
        + b"\r\n\r\n"
    )

    try:
        _read_stdio_frame(GuardedSource(frame))
    except ValueError as exc:
        assert "frame limit" in str(exc)
    else:
        raise AssertionError("oversized MCP stdio frame was accepted")


def test_mcp_stdio_frame_reader_rejects_duplicate_content_length_before_payload_read():
    class GuardedSource(BytesIO):
        def read(self, size=-1):  # noqa: ANN001
            raise AssertionError("payload should not be read for duplicate content length")

    frame = b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}"

    try:
        _read_stdio_frame(GuardedSource(frame))
    except ValueError as exc:
        assert "Duplicate" in str(exc)
    else:
        raise AssertionError("duplicate MCP stdio Content-Length header was accepted")


def test_mcp_stdio_frame_reader_rejects_oversized_header_before_payload_read():
    class GuardedSource(BytesIO):
        def read(self, size=-1):  # noqa: ANN001
            raise AssertionError("payload should not be read for oversized headers")

    frame = (
        b"X-AgenticDome-Fixture: "
        + (b"a" * (MCP_STDIO_MAX_HEADER_BYTES + 1))
        + b"\r\nContent-Length: 2\r\n\r\n{}"
    )

    try:
        _read_stdio_frame(GuardedSource(frame))
    except ValueError as exc:
        assert "header limit" in str(exc)
    else:
        raise AssertionError("oversized MCP stdio frame headers were accepted")


def test_mcp_stdio_frame_reader_rejects_invalid_and_truncated_lengths():
    for frame in (
        b"Content-Length: not-a-number\r\n\r\n{}",
        b"Content-Length: 10\r\n\r\n{}",
    ):
        try:
            _read_stdio_frame(BytesIO(frame))
        except ValueError as exc:
            assert "frame" in str(exc)
        else:
            raise AssertionError("invalid MCP stdio frame was accepted")


def test_mcp_stdio_gateway_headers_preserve_protocol_version_and_session():
    state = {}
    initialize = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-11-25"},
    }).encode()

    first = _stdio_gateway_headers(initialize, state)

    assert first["mcp-protocol-version"] == "2025-11-25"
    assert "mcp-session-id" not in first
    assert state["mcp-protocol-version"] == "2025-11-25"

    state["mcp-session-id"] = "fixture-session"
    call = json.dumps({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "crm.lookup", "arguments": {}},
    }).encode()

    next_headers = _stdio_gateway_headers(call, state)

    assert next_headers["mcp-protocol-version"] == "2025-11-25"
    assert next_headers["mcp-session-id"] == "fixture-session"


def test_mcp_stdio_gateway_headers_accept_current_protocol_meta_override():
    state = {"mcp-protocol-version": "2025-11-25", "mcp-session-id": "fixture-session"}
    payload = json.dumps({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "crm.lookup",
            "arguments": {},
            "_meta": {"modelcontextprotocol.io/protocolVersion": "2026-07-28"},
        },
    }).encode()

    headers = _stdio_gateway_headers(payload, state)

    assert headers["mcp-protocol-version"] == "2026-07-28"
    assert headers["mcp-session-id"] == "fixture-session"


def test_mcp_stdio_gateway_response_headers_update_session_state():
    state = {"mcp-protocol-version": "2025-11-25"}

    _stdio_gateway_record_response_headers({
        "mcp-session-id": "fixture-session",
        "mcp-protocol-version": "2026-07-28",
    }, state)

    assert state == {
        "mcp-session-id": "fixture-session",
        "mcp-protocol-version": "2026-07-28",
    }


def test_mcp_stdio_gateway_session_ignores_ambient_proxy_environment(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://localhost:9")
    monkeypatch.setenv("NO_PROXY", "")

    session = _direct_gateway_session()

    assert session.trust_env is False


def test_mcp_wrap_and_unwrap_restore_json_byte_identical(tmp_path: Path):
    config = tmp_path / "claude_desktop_config.json"
    original = (
        '{\n'
        '  "mcpServers": {\n'
        '    "crm": {"url": "https://crm.example.test/mcp"},\n'
        '    "local": {"command": "python", "args": ["server.py"]}\n'
        "  }\n"
        "}\n"
    ).encode()
    config.write_bytes(original)

    wrapped = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        apply=True,
    )

    changed = json.loads(config.read_text(encoding="utf-8"))
    assert wrapped["status"] == "wrapped"
    assert changed["mcpServers"]["crm"]["url"] == "https://gateway.example.test/gateway/v1/mcp/crm"
    assert changed["mcpServers"]["local"]["command"]
    assert changed["mcpServers"]["local"]["agenticdome_wrapped"] is True
    assert (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()

    dry = unwrap_configs(tmp_path, apply=False)
    assert dry["status"] == "would_unwrap"
    assert dry["changes"][0]["restored"] is True

    restored = unwrap_configs(tmp_path, apply=True)
    assert restored["status"] == "unwrapped"
    assert config.read_bytes() == original


def test_mcp_wrap_marks_local_manifest_and_backups_as_git_ignored(tmp_path: Path):
    state_dir = tmp_path / ".agenticdome"
    state_dir.mkdir()
    ignore = state_dir / ".gitignore"
    ignore.write_text("existing-local-file\n", encoding="utf-8")
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}), encoding="utf-8")

    wrapped = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        apply=True,
    )
    second = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        apply=True,
    )

    lines = ignore.read_text(encoding="utf-8").splitlines()
    assert wrapped["status"] == "wrapped"
    assert second["status"] == "no_changes"
    assert "existing-local-file" in lines
    assert lines.count("mcp-wrap-manifest.json") == 1
    assert lines.count("mcp-wrap-backups/") == 1


def test_mcp_wrap_refuses_symlinked_local_gitignore(tmp_path: Path):
    state_dir = tmp_path / ".agenticdome"
    state_dir.mkdir()
    outside = tmp_path / "outside-ignore"
    outside.write_text("", encoding="utf-8")
    (state_dir / ".gitignore").symlink_to(outside)
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}), encoding="utf-8")

    try:
        wrap_configs(
            tmp_path,
            gateway_url="https://gateway.example.test/gateway/v1",
            configs=[config],
            apply=True,
        )
    except ValueError as exc:
        assert "ignore file is a symlink" in str(exc)
    else:
        raise AssertionError("symlinked local MCP wrap .gitignore was accepted")
    assert "mcp-wrap-manifest.json" not in outside.read_text(encoding="utf-8")


def test_mcp_wrap_cli_resolves_relative_config_against_selected_path(tmp_path: Path, monkeypatch, capsys):
    project = tmp_path / "project"
    elsewhere = tmp_path / "elsewhere"
    project.mkdir()
    elsewhere.mkdir()
    config = project / "mcp.json"
    original = (
        '{\n'
        '  "mcpServers": {\n'
        '    "crm": {"url": "https://crm.example.test/mcp"}\n'
        "  }\n"
        "}\n"
    ).encode()
    config.write_bytes(original)
    monkeypatch.chdir(elsewhere)

    wrap_exit = onboarding_main([
        "--path",
        str(project),
        "mcp",
        "wrap",
        "--gateway-url",
        "https://gateway.example.test/gateway/v1",
        "--config",
        "mcp.json",
        "--server",
        "crm",
        "--apply",
    ])
    wrapped = json.loads(capsys.readouterr().out)

    assert wrap_exit == 0
    assert wrapped["status"] == "wrapped"
    assert wrapped["changes"][0]["path"] == str(config.absolute())
    assert json.loads(config.read_text(encoding="utf-8"))["mcpServers"]["crm"]["url"] == "https://gateway.example.test/gateway/v1/mcp/crm"
    assert not (elsewhere / "mcp.json").exists()

    unwrap_exit = onboarding_main([
        "--path",
        str(project),
        "mcp",
        "unwrap",
        "--config",
        "mcp.json",
        "--apply",
    ])
    restored = json.loads(capsys.readouterr().out)

    assert unwrap_exit == 0
    assert restored["status"] == "unwrapped"
    assert restored["changes"] == [{"path": str(config.resolve()), "restored": True}]
    assert config.read_bytes() == original


def test_mcp_wrap_cli_apply_requires_explicit_server_selection(tmp_path: Path, monkeypatch, capsys):
    project = tmp_path / "project"
    project.mkdir()
    config = project / "mcp.json"
    original = json.dumps({
        "mcpServers": {
            "crm": {"url": "https://crm.example.test/mcp"},
            "billing": {"url": "https://billing.example.test/mcp"},
        }
    }, indent=2).encode() + b"\n"
    config.write_bytes(original)
    monkeypatch.chdir(project)

    preview_exit = onboarding_main([
        "--path",
        str(project),
        "mcp",
        "wrap",
        "--gateway-url",
        "https://gateway.example.test/gateway/v1",
        "--config",
        "mcp.json",
    ])
    preview = json.loads(capsys.readouterr().out)

    assert preview_exit == 0
    assert preview["status"] == "diff_only"
    assert {server for change in preview["changes"] for server in change.get("servers", [])} == {"crm", "billing"}
    assert config.read_bytes() == original

    try:
        onboarding_main([
            "--path",
            str(project),
            "mcp",
            "wrap",
            "--gateway-url",
            "https://gateway.example.test/gateway/v1",
            "--config",
            "mcp.json",
            "--apply",
        ])
    except SystemExit as exc:
        assert "Choose at least one MCP server with --server" in str(exc)
    else:
        raise AssertionError("CLI mcp wrap --apply accepted an implicit all-server selection")

    assert capsys.readouterr().out == ""
    assert config.read_bytes() == original
    assert not (project / ".agenticdome/mcp-wrap-manifest.json").exists()
    assert not (project / ".agenticdome/mcp-wrap-backups").exists()


def test_mcp_wrap_cli_rejects_relative_config_traversal_without_writing(tmp_path: Path, capsys):
    project = tmp_path / "project"
    outside = tmp_path / "outside"
    project.mkdir()
    outside.mkdir()
    outside_config = outside / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    outside_config.write_bytes(original)

    try:
        onboarding_main([
            "--path",
            str(project),
            "mcp",
            "wrap",
            "--gateway-url",
            "https://gateway.example.test/gateway/v1",
            "--config",
            "../outside/mcp.json",
            "--server",
            "crm",
            "--apply",
        ])
    except SystemExit as exc:
        assert "Relative MCP config paths must stay inside the selected project root" in str(exc)
    else:
        raise AssertionError("relative MCP config traversal was accepted")

    assert outside_config.read_bytes() == original
    assert not (project / ".agenticdome/mcp-wrap-manifest.json").exists()
    assert capsys.readouterr().out == ""


def test_mcp_wrap_rejects_absolute_config_outside_project_without_writing(tmp_path: Path):
    project = tmp_path / "project"
    outside = tmp_path / "outside"
    project.mkdir()
    outside.mkdir()
    outside_config = outside / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    outside_config.write_bytes(original)

    try:
        wrap_configs(
            project,
            gateway_url="https://gateway.example.test/gateway/v1",
            configs=[outside_config],
            servers=["crm"],
            apply=True,
        )
    except ValueError as exc:
        assert "must stay inside the selected project root" in str(exc)
    else:
        raise AssertionError("absolute MCP config outside the selected root was accepted")

    assert outside_config.read_bytes() == original
    assert not (project / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_allows_explicit_known_home_and_appdata_configs(tmp_path: Path, monkeypatch):
    project = tmp_path / "project"
    home = tmp_path / "home"
    appdata = tmp_path / "appdata"
    project.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setenv("APPDATA", str(appdata))

    claude = home / ".claude.json"
    vscode = appdata / "Code/User/mcp.json"
    claude.parent.mkdir(parents=True)
    vscode.parent.mkdir(parents=True)
    claude_original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}, indent=2).encode() + b"\n"
    vscode_original = json.dumps({"servers": {"ops": {"serverUrl": "https://ops.example.test/mcp"}}}, indent=2).encode() + b"\n"
    claude.write_bytes(claude_original)
    vscode.write_bytes(vscode_original)

    wrapped = wrap_configs(
        project,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[claude, vscode],
        apply=True,
    )

    assert wrapped["status"] == "wrapped"
    assert {Path(change["path"]) for change in wrapped["changes"] if change.get("changed")} == {claude.resolve(), vscode.resolve()}
    assert _load_config(claude)["mcpServers"]["crm"]["url"] == "https://gateway.example.test/gateway/v1/mcp/crm"
    assert _load_config(vscode)["servers"]["ops"]["serverUrl"] == "https://gateway.example.test/gateway/v1/mcp/ops"

    restored = unwrap_configs(project, configs=[claude, vscode], apply=True)

    assert restored["status"] == "unwrapped"
    assert claude.read_bytes() == claude_original
    assert vscode.read_bytes() == vscode_original


def test_mcp_unwrap_rejects_absolute_config_outside_project_without_state_change(tmp_path: Path):
    project = tmp_path / "project"
    outside = tmp_path / "outside"
    project.mkdir()
    outside.mkdir()
    outside_config = outside / "mcp.json"
    outside_config.write_text(json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}), encoding="utf-8")

    try:
        unwrap_configs(project, configs=[outside_config], apply=True)
    except ValueError as exc:
        assert "must stay inside the selected project root" in str(exc)
    else:
        raise AssertionError("absolute MCP unwrap config outside the selected root was accepted")

    assert not (project / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_creates_private_local_state_directories(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    config.write_bytes(original)

    wrapped = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        apply=True,
    )

    state_dir = tmp_path / ".agenticdome"
    backup_dir = state_dir / "mcp-wrap-backups"
    manifest = state_dir / "mcp-wrap-manifest.json"
    backup_path = Path(json.loads(manifest.read_text(encoding="utf-8"))["files"][0]["backup"])

    assert wrapped["status"] == "wrapped"
    assert state_dir.stat().st_mode & 0o777 == 0o700
    assert backup_dir.stat().st_mode & 0o777 == 0o700
    assert manifest.stat().st_mode & 0o777 == 0o600
    assert backup_path.stat().st_mode & 0o777 == 0o600

    restored = unwrap_configs(tmp_path, apply=True)

    assert restored["status"] == "unwrapped"
    assert config.read_bytes() == original
    assert not backup_path.exists()
    assert state_dir.stat().st_mode & 0o777 == 0o700
    assert backup_dir.stat().st_mode & 0o777 == 0o700


def test_mcp_unwrap_removes_only_restored_backups_for_partial_unwrap(tmp_path: Path):
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    first_original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    second_original = json.dumps({"mcpServers": {"ops": {"url": "https://ops.example.test/mcp"}}}).encode()
    first.write_bytes(first_original)
    second.write_bytes(second_original)

    wrapped = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[first, second],
        apply=True,
    )
    manifest = tmp_path / ".agenticdome/mcp-wrap-manifest.json"
    entries = {Path(item["path"]): Path(item["backup"]) for item in json.loads(manifest.read_text(encoding="utf-8"))["files"]}
    first_backup = entries[first.resolve()]
    second_backup = entries[second.resolve()]

    restored = unwrap_configs(tmp_path, configs=[first], apply=True)
    remaining = json.loads(manifest.read_text(encoding="utf-8"))["files"]

    assert wrapped["status"] == "wrapped"
    assert restored["status"] == "partial_unwrap"
    assert first.read_bytes() == first_original
    assert not first_backup.exists()
    assert second_backup.exists()
    assert [item["path"] for item in remaining] == [str(second.resolve())]


def test_mcp_wrap_preserves_server_url_key_and_unwraps_byte_identical(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = (
        '{\n'
        '  "mcpServers": {\n'
        '    "remote": {"serverUrl": "https://remote.example.test/mcp"},\n'
        '    "explicit": {"url": "https://explicit.example.test/mcp"}\n'
        "  }\n"
        "}\n"
    ).encode()
    config.write_bytes(original)

    wrapped = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["remote"],
        apply=True,
    )

    changed = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]
    assert wrapped["status"] == "wrapped"
    assert changed["remote"]["serverUrl"] == "https://gateway.example.test/gateway/v1/mcp/remote"
    assert "url" not in changed["remote"]
    assert changed["explicit"]["url"] == "https://explicit.example.test/mcp"

    restored = unwrap_configs(tmp_path, configs=[config], apply=True)

    assert restored["status"] == "unwrapped"
    assert config.read_bytes() == original


def test_mcp_wrap_applies_only_selected_servers_and_redacts_stdio_env(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = {
        "mcpServers": {
            "crm": {"url": "https://crm.example.test/mcp"},
            "local": {
                "command": "node",
                "args": ["server.js"],
                "env": {"API_KEY": "fixture-secret-value"},
            },
        }
    }
    config.write_text(json.dumps(original, indent=2), encoding="utf-8")

    diff_only = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["local"],
        apply=False,
    )

    diff = diff_only["changes"][0]["diff"]
    assert "fixture-secret-value" not in diff
    assert "[redacted]" in diff

    clean_config = tmp_path / "clean.json"
    clean_original = {
        "mcpServers": {
            "crm": {"url": "https://crm.example.test/mcp"},
            "local": {
                "command": "node",
                "args": ["server.js"],
                "env": {"LABEL": "fixture"},
            },
        }
    }
    clean_config.write_text(json.dumps(clean_original, indent=2), encoding="utf-8")

    wrapped = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[clean_config],
        servers=["crm"],
        apply=True,
    )

    changed = json.loads(clean_config.read_text(encoding="utf-8"))
    assert wrapped["changes"][0]["servers"] == ["crm"]
    assert changed["mcpServers"]["crm"]["url"] == "https://gateway.example.test/gateway/v1/mcp/crm"
    assert changed["mcpServers"]["local"] == clean_original["mcpServers"]["local"]


def test_mcp_wrap_trims_selected_server_names_without_rewriting_unselected(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = (
        '{\n'
        '  "mcpServers": {\n'
        '    "crm": {"url": "https://crm.example.test/mcp"},\n'
        '    "local": {"command": "node", "args": ["server.js"]}\n'
        "  }\n"
        "}\n"
    ).encode()
    config.write_bytes(original)

    wrapped = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=[" crm ", "", "crm"],
        apply=True,
    )

    changed = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]
    assert wrapped["selected_servers"] == ["crm"]
    assert wrapped["changes"][0]["servers"] == ["crm"]
    assert changed["crm"]["url"] == "https://gateway.example.test/gateway/v1/mcp/crm"
    assert changed["local"]["command"] == "node"

    restored = unwrap_configs(tmp_path, configs=[config], apply=True)

    assert restored["status"] == "unwrapped"
    assert config.read_bytes() == original


def test_mcp_wrap_redacts_separate_stdio_flag_values_from_diff(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = {
        "mcpServers": {
            "local": {
                "command": "node",
                "args": ["server.js", "--token", "fixture-separated-value", "--api-key", "fixture-key-value"],
            }
        }
    }
    config.write_text(json.dumps(original, indent=2), encoding="utf-8")

    result = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["local"],
        apply=False,
    )

    diff = result["changes"][0]["diff"]
    assert "fixture-separated-value" not in diff
    assert "fixture-key-value" not in diff
    assert '"--token",' in diff
    assert '"[redacted]"' in diff
    assert json.loads(config.read_text(encoding="utf-8")) == original


def test_mcp_wrap_reports_selected_missing_server_without_rewriting(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = {"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}
    config.write_text(json.dumps(original), encoding="utf-8")

    result = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["missing"],
        apply=True,
    )

    assert result["status"] == "no_changes"
    assert result["changes"][0]["changed"] is False
    assert result["changes"][0]["skipped"] == [{"server": "missing", "reason": "not_found"}]
    assert json.loads(config.read_text(encoding="utf-8")) == original
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_skips_control_character_server_names_without_rewriting(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = {
        "mcpServers": {
            "crm\n--apply": {"url": "https://crm.example.test/mcp"},
            "local\tshim": {"command": "python", "args": ["server.py"]},
        }
    }
    raw = json.dumps(original, indent=2).encode() + b"\n"
    config.write_bytes(raw)

    result = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        apply=True,
    )

    assert result["status"] == "no_changes"
    assert result["changes"] == [{
        "path": str(config),
        "client": "explicit",
        "changed": False,
        "skipped": [
            {"server": "[unsafe control characters]", "reason": "unsafe_server_name"},
            {"server": "[unsafe control characters]", "reason": "unsafe_server_name"},
        ],
    }]
    assert config.read_bytes() == raw
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()
    assert "\n--apply" not in json.dumps(result)


def test_mcp_wrap_does_not_echo_missing_control_character_selector(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = {"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}
    config.write_text(json.dumps(original), encoding="utf-8")

    result = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["crm\n--apply"],
        apply=True,
    )

    assert result["status"] == "no_changes"
    assert result["changes"][0]["skipped"] == [{"server": "[unsafe control characters]", "reason": "not_found"}]
    assert json.loads(config.read_text(encoding="utf-8")) == original
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()
    assert "\n--apply" not in json.dumps(result)


def test_mcp_wrap_processes_aliasing_candidate_paths_once(tmp_path: Path):
    profile = tmp_path / "profile"
    profile.mkdir()
    alias = tmp_path / "alias-profile"
    alias.symlink_to(profile, target_is_directory=True)
    config = profile / "mcp.json"
    config.write_text(json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}), encoding="utf-8")

    result = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config, alias / "mcp.json"],
        apply=True,
    )

    changed = [change for change in result["changes"] if change.get("changed")]
    manifest = json.loads((tmp_path / ".agenticdome/mcp-wrap-manifest.json").read_text(encoding="utf-8"))
    assert len(changed) == 1
    assert changed[0]["path"] == str(config.absolute())
    assert changed[0]["servers"] == ["crm"]
    assert len(manifest["files"]) == 1
    assert manifest["files"][0]["path"] == str(config.absolute())
    assert json.loads(config.read_text(encoding="utf-8"))["mcpServers"]["crm"]["url"] == "https://gateway.example.test/gateway/v1/mcp/crm"


def test_mcp_wrap_known_config_under_symlinked_home_unwraps_byte_identical(tmp_path: Path, monkeypatch):
    real_home = tmp_path / "real-home"
    linked_home = tmp_path / "linked-home"
    project = tmp_path / "project"
    real_home.mkdir()
    project.mkdir()
    linked_home.symlink_to(real_home, target_is_directory=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: linked_home))
    config = real_home / ".cursor/mcp.json"
    original = (
        '{\n'
        '  "mcpServers": {\n'
        '    "crm": {"url": "https://crm.example.test/mcp"}\n'
        "  }\n"
        "}\n"
    ).encode()
    config.parent.mkdir(parents=True)
    config.write_bytes(original)

    wrapped = wrap_configs(
        project,
        gateway_url="https://gateway.example.test/gateway/v1",
        apply=True,
    )
    manifest = json.loads((project / ".agenticdome/mcp-wrap-manifest.json").read_text(encoding="utf-8"))

    assert wrapped["status"] == "wrapped"
    assert wrapped["changes"][0]["path"] == str(config.resolve())
    assert manifest["files"][0]["path"] == str(config.resolve())
    assert json.loads(config.read_text(encoding="utf-8"))["mcpServers"]["crm"]["url"] == "https://gateway.example.test/gateway/v1/mcp/crm"

    restored = unwrap_configs(project, apply=True)

    assert restored["status"] == "unwrapped"
    assert restored["changes"] == [{"path": str(config.resolve()), "restored": True}]
    assert config.read_bytes() == original


def test_mcp_unwrap_uses_original_resolved_path_after_parent_symlink_swap(tmp_path: Path):
    first_profile = tmp_path / "profile-one"
    second_profile = tmp_path / "profile-two"
    first_profile.mkdir()
    second_profile.mkdir()
    alias = tmp_path / "active-profile"
    alias.symlink_to(first_profile, target_is_directory=True)
    config = alias / "mcp.json"
    first_real_config = first_profile / "mcp.json"
    second_real_config = second_profile / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    first_real_config.write_bytes(original)

    wrapped = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        apply=True,
    )
    wrapped_bytes = first_real_config.read_bytes()
    manifest = json.loads((tmp_path / ".agenticdome/mcp-wrap-manifest.json").read_text(encoding="utf-8"))

    assert wrapped["status"] == "wrapped"
    assert manifest["files"][0]["path"] == str(first_real_config.resolve())

    alias.unlink()
    alias.symlink_to(second_profile, target_is_directory=True)
    second_real_config.write_bytes(wrapped_bytes)

    restored = unwrap_configs(tmp_path, apply=True)

    assert restored["status"] == "unwrapped"
    assert restored["changes"] == [{"path": str(first_real_config.resolve()), "restored": True}]
    assert first_real_config.read_bytes() == original
    assert second_real_config.read_bytes() == wrapped_bytes


def test_mcp_wrap_gateway_url_uses_safe_route_segment_not_raw_server_name(tmp_path: Path):
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps({
        "mcpServers": {
            "../ CRM.Tools_v1 ..": {"url": "https://crm.example.test/mcp"},
            "...___---": {"url": "https://fallback.example.test/mcp"},
        }
    }), encoding="utf-8")

    wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        apply=True,
    )

    changed = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]
    assert changed["../ CRM.Tools_v1 .."]["url"] == "https://gateway.example.test/gateway/v1/mcp/crm-tools-v1"
    assert changed["...___---"]["url"] == "https://gateway.example.test/gateway/v1/mcp/mcp"


def test_mcp_wrap_caps_long_route_segments_with_deterministic_suffix(tmp_path: Path):
    first = "CRM " + ("very long route component " * 8) + "one"
    second = "CRM " + ("very long route component " * 8) + "two"
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps({
        "mcpServers": {
            first: {"url": "https://crm-one.example.test/mcp"},
            second: {"url": "https://crm-two.example.test/mcp"},
        }
    }), encoding="utf-8")

    wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        apply=True,
    )

    changed = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]
    first_segment = changed[first]["url"].rsplit("/", 1)[-1]
    second_segment = changed[second]["url"].rsplit("/", 1)[-1]
    assert len(first_segment) == 80
    assert len(second_segment) == 80
    assert first_segment != second_segment
    assert first_segment.startswith("crm-very-long-route-component")
    assert second_segment.startswith("crm-very-long-route-component")


def test_mcp_wrap_refuses_route_segment_collisions_without_writing(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps(
        {
            "mcpServers": {
                "CRM Tools": {"url": "https://crm.example.test/mcp"},
                "crm/tools": {"url": "https://crm-alt.example.test/mcp"},
                "local": {"command": "python", "args": ["server.py"]},
            }
        },
        indent=2,
    ).encode() + b"\n"
    config.write_bytes(original)

    result = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        apply=True,
    )

    assert result["status"] == "no_changes"
    assert result["changes"][0]["changed"] is False
    assert result["changes"][0]["reason"] == "route_name_collision"
    assert result["changes"][0]["skipped"] == [
        {
            "server": "crm/tools",
            "reason": "route_name_collision",
            "collides_with": "CRM Tools",
            "route_segment": "crm-tools",
        }
    ]
    assert config.read_bytes() == original
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_unsafe_server_names_do_not_poison_route_collision_preflight(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps(
        {
            "mcpServers": {
                "CRM\nTools": {"url": "https://unsafe.example.test/mcp"},
                "CRM Tools": {"url": "https://crm.example.test/mcp"},
            }
        },
        indent=2,
    ).encode() + b"\n"
    config.write_bytes(original)

    result = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        apply=True,
    )

    changed = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]
    assert result["status"] == "wrapped"
    assert result["changes"][0]["servers"] == ["CRM Tools"]
    assert result["changes"][0]["skipped"] == [{"server": "[unsafe control characters]", "reason": "unsafe_server_name"}]
    assert changed["CRM Tools"]["url"] == "https://gateway.example.test/gateway/v1/mcp/crm-tools"
    assert changed["CRM\nTools"]["url"] == "https://unsafe.example.test/mcp"
    assert "\nTools" not in json.dumps(result)


def test_mcp_wrap_allows_colliding_names_when_only_one_http_server_is_selected(tmp_path: Path):
    config = tmp_path / "mcp.json"
    config.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "CRM Tools": {"url": "https://crm.example.test/mcp"},
                    "crm/tools": {"url": "https://crm-alt.example.test/mcp"},
                }
            }
        ),
        encoding="utf-8",
    )

    result = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["crm/tools"],
        apply=True,
    )

    changed = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]
    assert result["changes"][0]["changed"] is True
    assert result["changes"][0]["servers"] == ["crm/tools"]
    assert changed["CRM Tools"]["url"] == "https://crm.example.test/mcp"
    assert changed["crm/tools"]["url"] == "https://gateway.example.test/gateway/v1/mcp/crm-tools"


def test_mcp_wrap_refuses_cross_config_route_segment_collisions_without_writing(tmp_path: Path):
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    first_original = json.dumps({"mcpServers": {"CRM Tools": {"url": "https://crm.example.test/mcp"}}}, indent=2).encode() + b"\n"
    second_original = json.dumps({"mcpServers": {"crm/tools": {"url": "https://billing.example.test/mcp"}}}, indent=2).encode() + b"\n"
    first.write_bytes(first_original)
    second.write_bytes(second_original)

    result = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[first, second],
        apply=True,
    )

    assert result["status"] == "no_changes"
    assert result["changes"] == [{
        "changed": False,
        "reason": "cross_config_route_name_collision",
        "skipped": [{
            "path": str(second.absolute()),
            "server": "crm/tools",
            "reason": "cross_config_route_name_collision",
            "collides_with_path": str(first.absolute()),
            "collides_with_server": "CRM Tools",
            "route_segment": "crm-tools",
        }],
    }]
    assert first.read_bytes() == first_original
    assert second.read_bytes() == second_original
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_redacts_secret_like_cross_config_collision_names(tmp_path: Path):
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    secret_server = "api_key=fixture-secret-value"
    first_original = json.dumps({"mcpServers": {secret_server: {"url": "https://crm.example.test/mcp"}}}, indent=2).encode() + b"\n"
    second_original = json.dumps({"mcpServers": {secret_server: {"url": "https://billing.example.test/mcp"}}}, indent=2).encode() + b"\n"
    first.write_bytes(first_original)
    second.write_bytes(second_original)

    result = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[first, second],
        servers=[secret_server],
        apply=True,
    )

    rendered = json.dumps(result, sort_keys=True)
    assert result["status"] == "no_changes"
    assert result["changes"][0]["reason"] == "cross_config_route_name_collision"
    assert result["changes"][0]["skipped"][0]["server"] == "[redacted]"
    assert result["changes"][0]["skipped"][0]["collides_with_server"] == "[redacted]"
    assert result["changes"][0]["skipped"][0]["route_segment"].startswith("mcp-")
    assert "fixture-secret-value" not in rendered
    assert "api_key" not in rendered
    assert first.read_bytes() == first_original
    assert second.read_bytes() == second_original
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_unsafe_cross_config_names_do_not_echo_or_block_safe_routes(tmp_path: Path):
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    first_original = json.dumps({"mcpServers": {"CRM\nTools": {"url": "https://unsafe.example.test/mcp"}}}, indent=2).encode() + b"\n"
    second_original = json.dumps({"mcpServers": {"CRM Tools": {"url": "https://crm.example.test/mcp"}}}, indent=2).encode() + b"\n"
    first.write_bytes(first_original)
    second.write_bytes(second_original)

    result = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[first, second],
        apply=True,
    )

    changed = json.loads(second.read_text(encoding="utf-8"))["mcpServers"]
    assert result["status"] == "wrapped"
    assert result["changes"][0]["changed"] is False
    assert result["changes"][0]["skipped"] == [{"server": "[unsafe control characters]", "reason": "unsafe_server_name"}]
    assert result["changes"][1]["servers"] == ["CRM Tools"]
    assert changed["CRM Tools"]["url"] == "https://gateway.example.test/gateway/v1/mcp/crm-tools"
    assert first.read_bytes() == first_original
    assert "\nTools" not in json.dumps(result)


def test_mcp_wrap_allows_cross_config_same_route_when_upstream_matches(tmp_path: Path):
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    upstream = "https://crm.example.test/mcp"
    first_original = json.dumps({"mcpServers": {"CRM Tools": {"url": upstream}}}, indent=2).encode() + b"\n"
    second_original = json.dumps({"mcpServers": {"crm/tools": {"url": upstream}}}, indent=2).encode() + b"\n"
    first.write_bytes(first_original)
    second.write_bytes(second_original)

    wrapped = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[first, second],
        apply=True,
    )

    assert wrapped["status"] == "wrapped"
    assert [change["servers"] for change in wrapped["changes"] if change.get("changed")] == [["CRM Tools"], ["crm/tools"]]
    assert json.loads(first.read_text(encoding="utf-8"))["mcpServers"]["CRM Tools"]["url"] == "https://gateway.example.test/gateway/v1/mcp/crm-tools"
    assert json.loads(second.read_text(encoding="utf-8"))["mcpServers"]["crm/tools"]["url"] == "https://gateway.example.test/gateway/v1/mcp/crm-tools"

    restored = unwrap_configs(tmp_path, apply=True)

    assert restored["status"] == "unwrapped"
    assert first.read_bytes() == first_original
    assert second.read_bytes() == second_original


def test_mcp_wrap_rejects_gateway_url_query_or_fragment_without_writing(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    config.write_bytes(original)

    for gateway_url in (
        "https://gateway.example.test/gateway/v1?token=fixture",
        "https://gateway.example.test/gateway/v1#runtime",
    ):
        try:
            wrap_configs(
                tmp_path,
                gateway_url=gateway_url,
                configs=[config],
                apply=True,
            )
        except ValueError as exc:
            assert "without embedded credentials, query strings or fragments" in str(exc)
        else:
            raise AssertionError("Gateway URL with query or fragment was accepted")

        assert config.read_bytes() == original
        assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_rejects_bad_gateway_url_before_stdio_only_result_can_echo_it(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"local": {"command": "python", "args": ["server.py"]}}}).encode()
    config.write_bytes(original)

    try:
        wrap_configs(
            tmp_path,
            gateway_url="https://user:fixture-password@gateway.example.test/gateway/v1",
            configs=[config],
            apply=False,
        )
    except ValueError as exc:
        assert "without embedded credentials, query strings or fragments" in str(exc)
    else:
        raise AssertionError("Gateway URL with embedded credentials was accepted for a stdio-only config")

    assert config.read_bytes() == original
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_rejects_bad_gateway_url_before_empty_scan_result_can_echo_it(tmp_path: Path):
    try:
        wrap_configs(
            tmp_path,
            gateway_url="https://gateway.example.test/gateway/v1#fixture-fragment",
            configs=[tmp_path / "missing.json"],
            apply=False,
        )
    except ValueError as exc:
        assert "without embedded credentials, query strings or fragments" in str(exc)
    else:
        raise AssertionError("Gateway URL with fragment was accepted before scanning configs")


def test_mcp_wrap_rejects_gateway_url_control_characters_before_writing(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    config.write_bytes(original)

    for gateway_url in (
        "https://gateway.example.test/gateway/v1\nX-Injected: yes",
        "https://gateway.example.test/gateway/v 1",
        "https://gateway.example.test/gateway/%0aX-Injected",
        "https://gateway.example.test/gateway/%250dX-Injected",
        "https://gateway.example.test%0a.evil/gateway/v1",
    ):
        try:
            wrap_configs(
                tmp_path,
                gateway_url=gateway_url,
                configs=[config],
                apply=True,
            )
        except ValueError as exc:
            assert "without whitespace or control characters" in str(exc)
        else:
            raise AssertionError("Gateway URL with whitespace or control characters was accepted")

        assert config.read_bytes() == original
        assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_rejects_encoded_gateway_url_authority_smuggling_before_writing(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    config.write_bytes(original)

    for gateway_url in (
        "https://gateway.example.test%40evil.example/gateway/v1",
        "https://gateway.example.test%2fevil.example/gateway/v1",
        "https://gateway.example.test%5cevil.example/gateway/v1",
        "https://api_key%3Dfixture-secret-value@gateway.example.test/gateway/v1",
    ):
        try:
            wrap_configs(
                tmp_path,
                gateway_url=gateway_url,
                configs=[config],
                apply=True,
            )
        except ValueError as exc:
            assert "without embedded credentials, query strings or fragments" in str(exc)
        else:
            raise AssertionError("Gateway URL with encoded authority smuggling was accepted")

        assert config.read_bytes() == original
        assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_rejects_gateway_url_invalid_host_before_writing(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    config.write_bytes(original)

    for gateway_url in (
        "https://bad_host.example.test/gateway/v1",
        "https://-gateway.example.test/gateway/v1",
        "https://gateway..example.test/gateway/v1",
    ):
        try:
            wrap_configs(
                tmp_path,
                gateway_url=gateway_url,
                configs=[config],
                apply=True,
            )
        except ValueError as exc:
            assert "valid host name or IP address" in str(exc)
        else:
            raise AssertionError("Gateway URL with invalid host syntax was accepted")

        assert config.read_bytes() == original
        assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_rejects_gateway_url_secret_like_path_before_writing(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    config.write_bytes(original)

    for gateway_url in (
        "https://gateway.example.test/api_key=fixture-secret-value/gateway/v1",
        "https://gateway.example.test/api%5Fkey%3Dfixture-secret-value/gateway/v1",
    ):
        try:
            wrap_configs(
                tmp_path,
                gateway_url=gateway_url,
                configs=[config],
                apply=True,
            )
        except ValueError as exc:
            assert "without secret-like path segments" in str(exc)
        else:
            raise AssertionError("Gateway URL with secret-like path text was accepted")

        assert config.read_bytes() == original
        assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_rejects_gateway_url_path_traversal_before_writing(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    config.write_bytes(original)

    for gateway_url in (
        "https://gateway.example.test/gateway/../admin",
        "https://gateway.example.test/gateway/%2e%2e/admin",
        "https://gateway.example.test/gateway/%252e%252e/admin",
        "https://gateway.example.test/gateway%252f..%252fadmin",
        "https://gateway.example.test/gateway%5cadmin",
        "https://gateway.example.test/gateway%255cadmin",
    ):
        try:
            wrap_configs(
                tmp_path,
                gateway_url=gateway_url,
                configs=[config],
                apply=True,
            )
        except ValueError as exc:
            assert "without path traversal segments" in str(exc)
        else:
            raise AssertionError("Gateway URL with path traversal was accepted")

        assert config.read_bytes() == original
        assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_rejects_explicit_symlink_config_without_following(tmp_path: Path):
    target = tmp_path / "target.json"
    symlink = tmp_path / "linked.json"
    target.write_text(json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}), encoding="utf-8")
    symlink.symlink_to(target)

    try:
        wrap_configs(
            tmp_path,
            gateway_url="https://gateway.example.test/gateway/v1",
            configs=[symlink],
            apply=True,
        )
    except ValueError as exc:
        assert "selected MCP config path is a symlink" in str(exc)
    else:
        raise AssertionError("symlinked wrap config selector was accepted")

    assert json.loads(target.read_text(encoding="utf-8"))["mcpServers"]["crm"]["url"] == "https://crm.example.test/mcp"
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_rejects_explicit_directory_selector_without_scanning(tmp_path: Path):
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}), encoding="utf-8")
    directory = tmp_path / "config-dir"
    directory.mkdir()

    try:
        wrap_configs(
            tmp_path,
            gateway_url="https://gateway.example.test/gateway/v1",
            configs=[directory],
            apply=True,
        )
    except ValueError as exc:
        assert "selected MCP config path is not a file" in str(exc)
    else:
        raise AssertionError("directory wrap config selector was accepted")

    assert json.loads(config.read_text(encoding="utf-8"))["mcpServers"]["crm"]["url"] == "https://crm.example.test/mcp"
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_rejects_explicit_config_inside_agenticdome_state_before_writing(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}, indent=2).encode() + b"\n"
    config.write_bytes(original)
    state_config = tmp_path / ".agenticdome" / "mcp-wrap-backups" / "mcp.json"
    state_config.parent.mkdir(parents=True)
    state_config.write_text(json.dumps({"mcpServers": {"state": {"url": "https://state.example.test/mcp"}}}), encoding="utf-8")

    try:
        wrap_configs(
            tmp_path,
            gateway_url="https://gateway.example.test/gateway/v1",
            configs=[state_config],
            apply=True,
        )
    except ValueError as exc:
        assert "inside AgenticDome local wrap state" in str(exc)
    else:
        raise AssertionError("AgenticDome local state was accepted as an MCP config")

    assert config.read_bytes() == original
    assert json.loads(state_config.read_text(encoding="utf-8"))["mcpServers"]["state"]["url"] == "https://state.example.test/mcp"
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_and_unwrap_codex_toml_round_trip(tmp_path: Path):
    config = tmp_path / "config.toml"
    original = (
        "[mcp.servers.crm]\n"
        'url = "https://crm.example.test/mcp"\n'
        "\n"
        "[mcp.servers.local]\n"
        'command = "python"\n'
        'args = ["server.py"]\n'
    ).encode()
    config.write_bytes(original)

    wrapped = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["crm"],
        apply=True,
    )

    changed = config.read_text(encoding="utf-8")
    assert wrapped["status"] == "wrapped"
    assert 'url = "https://gateway.example.test/gateway/v1/mcp/crm"' in changed
    assert 'agenticdome_wrapped = true' in changed
    assert 'command = "python"' in changed

    restored = unwrap_configs(tmp_path, configs=[config], apply=True)

    assert restored["status"] == "unwrapped"
    assert config.read_bytes() == original


def test_mcp_wrap_preserves_valid_codex_toml_for_quoted_server_names(tmp_path: Path):
    config = tmp_path / "config.toml"
    original = (
        '[mcp.servers."CRM Tools"]\n'
        'url = "https://crm.example.test/mcp"\n'
        "\n"
        '[mcp.servers."ops/tools.v1"]\n'
        'url = "https://ops.example.test/mcp"\n'
    ).encode()
    config.write_bytes(original)

    wrapped = wrap_configs(
        tmp_path,
        gateway_url="https://gateway.example.test/gateway/v1",
        configs=[config],
        servers=["CRM Tools"],
        apply=True,
    )

    rendered = config.read_text(encoding="utf-8")
    reparsed = _load_config(config)
    assert wrapped["status"] == "wrapped"
    assert '[mcp.servers."CRM Tools"]' in rendered
    assert '[mcp.servers."ops/tools.v1"]' in rendered
    assert reparsed["mcp"]["servers"]["CRM Tools"]["url"] == "https://gateway.example.test/gateway/v1/mcp/crm-tools"
    assert reparsed["mcp"]["servers"]["ops/tools.v1"]["url"] == "https://ops.example.test/mcp"

    restored = unwrap_configs(tmp_path, configs=[config], apply=True)

    assert restored["status"] == "unwrapped"
    assert config.read_bytes() == original


def test_mcp_unwrap_refuses_after_manual_change(tmp_path: Path):
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}), encoding="utf-8")
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[config], apply=True)
    config.write_text(json.dumps({"mcpServers": {"crm": {"url": "https://manual.example.test/mcp"}}}), encoding="utf-8")

    result = unwrap_configs(tmp_path, apply=True)

    assert result["status"] == "no_changes"
    assert result["changes"][0]["restored"] is False
    assert result["changes"][0]["reason"] == "changed_since_wrap"
    assert "manual.example.test" in config.read_text(encoding="utf-8")
    assert (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_unwrap_apply_removes_manifest_after_complete_restore(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}, indent=2).encode() + b"\n"
    config.write_bytes(original)
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[config], apply=True)
    manifest_path = tmp_path / ".agenticdome/mcp-wrap-manifest.json"
    backup_path = Path(json.loads(manifest_path.read_text(encoding="utf-8"))["files"][0]["backup"])

    result = unwrap_configs(tmp_path, apply=True)

    assert result["status"] == "unwrapped"
    assert result["changes"] == [{"path": str(config.resolve()), "restored": True}]
    assert config.read_bytes() == original
    assert not manifest_path.exists()
    assert not backup_path.exists()


def test_mcp_unwrap_apply_keeps_manifest_for_partial_restore(tmp_path: Path):
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    first.write_text(json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}), encoding="utf-8")
    second.write_text(json.dumps({"mcpServers": {"billing": {"url": "https://billing.example.test/mcp"}}}), encoding="utf-8")
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[first, second], apply=True)
    manifest_path = tmp_path / ".agenticdome/mcp-wrap-manifest.json"

    result = unwrap_configs(tmp_path, configs=[first], apply=True)

    assert result["status"] == "partial_unwrap"
    assert manifest_path.exists()
    retained = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert [item["path"] for item in retained["files"]] == [str(second.resolve())]


def test_mcp_unwrap_dry_run_reports_backup_hash_mismatch(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    config.write_bytes(original)
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[config], apply=True)
    manifest = json.loads((tmp_path / ".agenticdome/mcp-wrap-manifest.json").read_text(encoding="utf-8"))
    backup = Path(manifest["files"][0]["backup"])
    backup.write_bytes(b'{"mcpServers":{"crm":{"url":"https://tampered.example.test/mcp"}}}')
    wrapped = config.read_bytes()

    result = unwrap_configs(tmp_path, apply=False)

    assert result["status"] == "would_unwrap"
    assert result["changes"] == [{"path": str(config.resolve()), "restored": False, "reason": "backup_hash_mismatch"}]
    assert config.read_bytes() == wrapped


def test_mcp_unwrap_rejects_manifest_backup_path_not_bound_to_config(tmp_path: Path):
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    first_original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    second_original = json.dumps({"mcpServers": {"billing": {"url": "https://billing.example.test/mcp"}}}).encode()
    first.write_bytes(first_original)
    second.write_bytes(second_original)
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[first, second], apply=True)
    first_wrapped = first.read_bytes()
    second_wrapped = second.read_bytes()
    manifest_path = tmp_path / ".agenticdome/mcp-wrap-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    backups = {Path(item["path"]): item["backup"] for item in manifest["files"]}
    for item in manifest["files"]:
        if item["path"] == str(first.resolve()):
            item["backup"] = backups[second.resolve()]
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    try:
        unwrap_configs(tmp_path, apply=True)
    except ValueError as exc:
        assert "backup does not match its config path" in str(exc)
    else:
        raise AssertionError("tampered MCP manifest backup path was accepted")

    assert first.read_bytes() == first_wrapped
    assert second.read_bytes() == second_wrapped


def test_mcp_unwrap_preflights_selected_set_before_restoring_any_file(tmp_path: Path):
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    first_original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    second_original = json.dumps({"mcpServers": {"billing": {"url": "https://billing.example.test/mcp"}}}).encode()
    first.write_bytes(first_original)
    second.write_bytes(second_original)
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[first, second], apply=True)
    first_wrapped = first.read_bytes()
    second_wrapped = second.read_bytes()
    manifest_path = tmp_path / ".agenticdome/mcp-wrap-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    second_entry = next(item for item in manifest["files"] if item["path"] == str(second.resolve()))
    Path(second_entry["backup"]).write_bytes(b'{"mcpServers":{"billing":{"url":"https://tampered.example.test/mcp"}}}')

    result = unwrap_configs(tmp_path, apply=True)

    assert result["status"] == "no_changes"
    assert result["changes"] == [
        {"path": str(first.resolve()), "restored": False, "reason": "blocked_by_failed_selected_entry"},
        {"path": str(second.resolve()), "restored": False, "reason": "backup_hash_mismatch"},
    ]
    assert first.read_bytes() == first_wrapped
    assert second.read_bytes() == second_wrapped
    retained = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert [item["path"] for item in retained["files"]] == [str(first.resolve()), str(second.resolve())]


def test_mcp_unwrap_reports_no_changes_when_selected_config_has_no_manifest_entry(tmp_path: Path):
    wrapped_config = tmp_path / "wrapped.json"
    other_config = tmp_path / "other.json"
    wrapped_config.write_text(json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}), encoding="utf-8")
    other_config.write_text(json.dumps({"mcpServers": {"other": {"url": "https://other.example.test/mcp"}}}), encoding="utf-8")
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[wrapped_config], apply=True)
    wrapped_bytes = wrapped_config.read_bytes()

    result = unwrap_configs(tmp_path, configs=[other_config], apply=True)

    assert result["status"] == "no_changes"
    assert result["changes"] == []
    assert wrapped_config.read_bytes() == wrapped_bytes
    manifest = json.loads((tmp_path / ".agenticdome/mcp-wrap-manifest.json").read_text(encoding="utf-8"))
    assert len(manifest["files"]) == 1
    assert manifest["files"][0]["path"] == str(wrapped_config.resolve())


def test_mcp_unwrap_reports_no_changes_when_selected_config_is_missing(tmp_path: Path):
    wrapped_config = tmp_path / "wrapped.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    wrapped_config.write_bytes(original)
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[wrapped_config], apply=True)
    wrapped_bytes = wrapped_config.read_bytes()

    result = unwrap_configs(tmp_path, configs=[tmp_path / "missing.json"], apply=True)

    assert result["status"] == "no_changes"
    assert result["changes"] == []
    assert wrapped_config.read_bytes() == wrapped_bytes
    manifest = json.loads((tmp_path / ".agenticdome/mcp-wrap-manifest.json").read_text(encoding="utf-8"))
    assert manifest["files"][0]["path"] == str(wrapped_config.resolve())


def test_mcp_unwrap_rejects_explicit_directory_selector_without_restoring(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    config.write_bytes(original)
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[config], apply=True)
    wrapped = config.read_bytes()
    directory = tmp_path / "config-dir"
    directory.mkdir()

    try:
        unwrap_configs(tmp_path, configs=[directory], apply=True)
    except ValueError as exc:
        assert "selected MCP config path is not a file" in str(exc)
    else:
        raise AssertionError("directory unwrap config selector was accepted")

    assert config.read_bytes() == wrapped
    assert config.read_bytes() != original


def test_mcp_unwrap_rejects_explicit_config_inside_agenticdome_state_without_restoring(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}, indent=2).encode() + b"\n"
    config.write_bytes(original)
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[config], apply=True)
    wrapped = config.read_bytes()
    state_config = tmp_path / ".agenticdome" / "mcp-wrap-backups" / "selected.json"
    state_config.write_text(json.dumps({"mcpServers": {"state": {"url": "https://state.example.test/mcp"}}}), encoding="utf-8")

    try:
        unwrap_configs(tmp_path, configs=[state_config], apply=True)
    except ValueError as exc:
        assert "inside AgenticDome local wrap state" in str(exc)
    else:
        raise AssertionError("AgenticDome local state was accepted as an unwrap config selector")

    assert config.read_bytes() == wrapped
    assert config.read_bytes() != original
    assert json.loads(state_config.read_text(encoding="utf-8"))["mcpServers"]["state"]["url"] == "https://state.example.test/mcp"


def test_mcp_unwrap_reports_partial_when_only_selected_file_restores(tmp_path: Path):
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    first_original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    second_original = json.dumps({"mcpServers": {"billing": {"url": "https://billing.example.test/mcp"}}}).encode()
    first.write_bytes(first_original)
    second.write_bytes(second_original)
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[first, second], apply=True)

    result = unwrap_configs(tmp_path, configs=[first], apply=True)

    assert result["status"] == "partial_unwrap"
    assert result["changes"] == [{"path": str(first.resolve()), "restored": True}]
    assert first.read_bytes() == first_original
    assert second.read_bytes() != second_original
    manifest = json.loads((tmp_path / ".agenticdome/mcp-wrap-manifest.json").read_text(encoding="utf-8"))
    assert [item["path"] for item in manifest["files"]] == [str(second.resolve())]


def test_mcp_unwrap_rejects_explicit_symlink_config_selector_without_restoring(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}, indent=2).encode() + b"\n"
    config.write_bytes(original)
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[config], apply=True)
    wrapped = config.read_bytes()
    symlink = tmp_path / "linked.json"
    symlink.symlink_to(config)

    try:
        unwrap_configs(tmp_path, configs=[symlink], apply=True)
    except ValueError as exc:
        assert "selected MCP config path is a symlink" in str(exc)
    else:
        raise AssertionError("symlinked unwrap config selector was accepted")

    assert config.read_bytes() == wrapped
    assert config.read_bytes() != original


def test_stdio_shim_preserves_original_env_args_and_cwd_without_logging(tmp_path: Path, monkeypatch):
    config = tmp_path / "mcp.json"
    workdir = tmp_path / "server-workdir"
    workdir.mkdir()
    config.write_text(json.dumps({
        "mcpServers": {
            "local": {
                "command": "python",
                "args": ["server.py", 7, True],
                "cwd": str(workdir),
                "env": {"MODE": "fixture-mode", "COUNT": 3, "ENABLED": False},
            }
        }
    }), encoding="utf-8")
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[config], apply=True)
    monkeypatch.setenv("OUTER", "kept")

    command, argv, env, cwd = _stdio_exec_spec(
        tmp_path / ".agenticdome/mcp-wrap-manifest.json",
        str(config),
        "local",
    )

    assert command == "python"
    assert argv == ["python", "server.py", "7", "True"]
    assert cwd == str(workdir)
    assert env["OUTER"] == "kept"
    assert env["MODE"] == "fixture-mode"
    assert env["COUNT"] == "3"
    assert env["ENABLED"] == "False"


def test_known_config_paths_cover_supported_local_clients(tmp_path: Path, monkeypatch):
    appdata = tmp_path / "AppData"
    monkeypatch.setenv("APPDATA", str(appdata))

    paths = {(candidate.client, candidate.path.relative_to(tmp_path).as_posix()) for candidate in known_config_paths(tmp_path)}

    assert ("Claude", ".claude.json") in paths
    assert ("Claude", ".claude/settings.json") in paths
    assert ("Cursor", ".cursor/mcp.json") in paths
    assert ("Codex", ".codex/config.toml") in paths
    assert ("Gemini", ".gemini/settings.json") in paths
    assert ("OpenClaw", ".openclaw/openclaw.json") in paths
    assert ("VS Code", ".config/Code/User/mcp.json") in paths
    assert ("VS Code", "Library/Application Support/Code/User/mcp.json") in paths
    assert ("VS Code Insiders", "Library/Application Support/Code - Insiders/User/mcp.json") in paths
    assert any(candidate.client == "Claude" and str(candidate.path).endswith("Claude/claude_desktop_config.json") for candidate in known_config_paths(tmp_path))


def test_known_config_paths_match_laptop_collector_locations(platform_checkout):
    collector_path = platform_checkout / "discovery" / "agenticdome_discover.py"
    spec = importlib.util.spec_from_file_location("agenticdome_discover_constants", collector_path)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    assert {relative for relative, _client in HOME_CONFIGS} == set(module.LOCAL_MCP_CONFIGS)
    assert {relative for relative, _client in APPDATA_CONFIGS} == set(module.APPDATA_MCP_CONFIGS)


def test_mcp_wrap_round_trips_each_known_client_config_shape(tmp_path: Path, monkeypatch):
    appdata = tmp_path / "AppData"
    monkeypatch.setenv("APPDATA", str(appdata))
    originals = {}
    candidates = known_config_paths(tmp_path)
    for candidate in candidates:
        candidate.path.parent.mkdir(parents=True, exist_ok=True)
        if candidate.path.suffix == ".toml":
            raw = (
                "[mcp.servers.crm]\n"
                'url = "https://crm.example.test/mcp"\n'
            ).encode()
        else:
            raw = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}, indent=2).encode() + b"\n"
        candidate.path.write_bytes(raw)
        originals[str(candidate.path)] = raw

    wrapped = wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[candidate.path for candidate in candidates], apply=True)

    changed = [change for change in wrapped["changes"] if change.get("changed")]
    assert len(changed) == len(originals)
    assert all(change["servers"] == ["crm"] for change in changed)
    assert "https://gateway.example.test/gateway/v1/mcp/crm" in "\n".join(change["diff"] for change in changed)

    restored = unwrap_configs(tmp_path, apply=True)

    assert restored["status"] == "unwrapped"
    assert all(change["restored"] is True for change in restored["changes"])
    for path, original in originals.items():
        assert Path(path).read_bytes() == original


def test_mcp_unwrap_rejects_manifest_backup_outside_local_backup_dir(tmp_path: Path):
    manifest = tmp_path / ".agenticdome/mcp-wrap-manifest.json"
    manifest.parent.mkdir()
    config = tmp_path / "mcp.json"
    config.write_text("{}", encoding="utf-8")
    outside = tmp_path / "outside.bak"
    outside.write_text("{}", encoding="utf-8")
    manifest.write_text(json.dumps({
        "schema": "agenticdome.mcp-local-wrap.v1",
        "files": [{
            "path": str(config),
            "backup": str(outside),
            "original_sha256": "0" * 64,
            "wrapped_sha256": "0" * 64,
            "servers": ["local"],
        }],
    }), encoding="utf-8")

    try:
        unwrap_configs(tmp_path, apply=True)
    except ValueError as exc:
        assert "outside the local AgenticDome backup directory" in str(exc)
    else:
        raise AssertionError("unsafe manifest backup path was accepted")


def test_mcp_unwrap_rejects_manifest_config_outside_project_and_known_locations(tmp_path: Path):
    project = tmp_path / "project"
    outside = tmp_path / "outside"
    project.mkdir()
    outside.mkdir()
    config = outside / "mcp.json"
    original = b'{"mcpServers":{"crm":{"url":"https://crm.example.test/mcp"}}}'
    config.write_bytes(original)
    backup_root = project / ".agenticdome/mcp-wrap-backups"
    backup_root.mkdir(parents=True)
    backup = backup_root / (hashlib.sha256(str(config.resolve()).encode()).hexdigest() + ".bak")
    backup.write_bytes(original)
    manifest = project / ".agenticdome/mcp-wrap-manifest.json"
    manifest.write_text(json.dumps({
        "schema": "agenticdome.mcp-local-wrap.v1",
        "files": [{
            "path": str(config),
            "backup": str(backup),
            "original_sha256": hashlib.sha256(original).hexdigest(),
            "wrapped_sha256": hashlib.sha256(original).hexdigest(),
            "servers": ["crm"],
        }],
    }), encoding="utf-8")

    try:
        unwrap_configs(project, apply=True)
    except ValueError as exc:
        assert "known local MCP config location" in str(exc)
    else:
        raise AssertionError("manifest config path outside project and known locations was accepted")

    assert config.read_bytes() == original
    assert backup.read_bytes() == original


def test_mcp_unwrap_rejects_manifest_config_inside_local_state(tmp_path: Path):
    manifest = tmp_path / ".agenticdome/mcp-wrap-manifest.json"
    backup_root = tmp_path / ".agenticdome/mcp-wrap-backups"
    backup_root.mkdir(parents=True)
    config = tmp_path / ".agenticdome/mcp-wrap-backups/selected.json"
    backup = backup_root / "selected.bak"
    original = b'{"mcpServers":{"state":{"url":"https://state.example.test/mcp"}}}'
    config.write_bytes(original)
    backup.write_bytes(original)
    manifest.write_text(json.dumps({
        "schema": "agenticdome.mcp-local-wrap.v1",
        "files": [{
            "path": str(config),
            "backup": str(backup),
            "original_sha256": hashlib.sha256(original).hexdigest(),
            "wrapped_sha256": hashlib.sha256(original).hexdigest(),
            "servers": ["state"],
        }],
    }), encoding="utf-8")

    try:
        unwrap_configs(tmp_path, apply=True)
    except ValueError as exc:
        assert "inside AgenticDome local wrap state" in str(exc)
    else:
        raise AssertionError("manifest config inside local state was accepted")


def test_mcp_unwrap_rejects_manifest_config_directory_before_reading(tmp_path: Path):
    manifest = tmp_path / ".agenticdome/mcp-wrap-manifest.json"
    backup_root = tmp_path / ".agenticdome/mcp-wrap-backups"
    backup_root.mkdir(parents=True)
    config_dir = tmp_path / "config-dir"
    config_dir.mkdir()
    backup = backup_root / "config.bak"
    original = b'{"mcpServers":{"crm":{"url":"https://crm.example.test/mcp"}}}'
    backup.write_bytes(original)
    manifest.write_text(json.dumps({
        "schema": "agenticdome.mcp-local-wrap.v1",
        "files": [{
            "path": str(config_dir),
            "backup": str(backup),
            "original_sha256": hashlib.sha256(original).hexdigest(),
            "wrapped_sha256": "0" * 64,
            "servers": ["crm"],
        }],
    }), encoding="utf-8")

    try:
        unwrap_configs(tmp_path, apply=True)
    except ValueError as exc:
        assert "wrapped MCP config path is not a file" in str(exc)
    else:
        raise AssertionError("manifest config directory was accepted")


def test_mcp_unwrap_rejects_manifest_backup_directory_before_reading(tmp_path: Path):
    manifest = tmp_path / ".agenticdome/mcp-wrap-manifest.json"
    backup_root = tmp_path / ".agenticdome/mcp-wrap-backups"
    backup_root.mkdir(parents=True)
    config = tmp_path / "mcp.json"
    original = b'{"mcpServers":{"crm":{"url":"https://crm.example.test/mcp"}}}'
    config.write_bytes(original)
    backup = backup_root / (hashlib.sha256(str(config.resolve()).encode()).hexdigest() + ".bak")
    backup.mkdir()
    manifest.write_text(json.dumps({
        "schema": "agenticdome.mcp-local-wrap.v1",
        "files": [{
            "path": str(config),
            "backup": str(backup),
            "original_sha256": hashlib.sha256(original).hexdigest(),
            "wrapped_sha256": hashlib.sha256(original).hexdigest(),
            "servers": ["crm"],
        }],
    }), encoding="utf-8")

    try:
        unwrap_configs(tmp_path, apply=True)
    except ValueError as exc:
        assert "backup path is not a file" in str(exc)
    else:
        raise AssertionError("manifest backup directory was accepted")

    assert config.read_bytes() == original


def test_mcp_unwrap_rejects_symlinked_backup_inside_local_backup_dir(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    config.write_bytes(original)
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[config], apply=True)
    manifest = json.loads((tmp_path / ".agenticdome/mcp-wrap-manifest.json").read_text(encoding="utf-8"))
    backup = Path(manifest["files"][0]["backup"])
    replacement = backup.with_suffix(".replacement")
    replacement.write_bytes(original)
    backup.unlink()
    backup.symlink_to(replacement)

    try:
        unwrap_configs(tmp_path, apply=True)
    except ValueError as exc:
        assert "backup path is a symlink" in str(exc)
    else:
        raise AssertionError("symlinked backup path was accepted")


def test_mcp_wrap_rejects_symlinked_manifest_without_rewriting_config(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    config.write_bytes(original)
    state = tmp_path / ".agenticdome"
    state.mkdir()
    outside = tmp_path / "outside-manifest.json"
    outside.write_text(json.dumps({"schema": "agenticdome.mcp-local-wrap.v1", "files": []}), encoding="utf-8")
    (state / "mcp-wrap-manifest.json").symlink_to(outside)

    try:
        wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[config], apply=True)
    except ValueError as exc:
        assert "manifest is a symlink" in str(exc)
    else:
        raise AssertionError("symlinked wrap manifest was accepted")

    assert config.read_bytes() == original


def test_mcp_wrap_rejects_symlinked_backup_directory_without_rewriting_config(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    config.write_bytes(original)
    state = tmp_path / ".agenticdome"
    state.mkdir()
    outside = tmp_path / "outside-backups"
    outside.mkdir()
    (state / "mcp-wrap-backups").symlink_to(outside, target_is_directory=True)

    try:
        wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[config], apply=True)
    except ValueError as exc:
        assert "backup directory is a symlink" in str(exc)
    else:
        raise AssertionError("symlinked backup directory was accepted")

    assert config.read_bytes() == original


def test_mcp_wrap_refuses_to_clobber_untracked_existing_backup_file(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    config.write_bytes(original)
    backup_root = tmp_path / ".agenticdome" / "mcp-wrap-backups"
    backup_root.mkdir(parents=True)
    backup = backup_root / (hashlib.sha256(str(config.absolute()).encode()).hexdigest() + ".bak")
    existing_backup = b"pre-existing local backup bytes"
    backup.write_bytes(existing_backup)

    try:
        wrap_configs(
            tmp_path,
            gateway_url="https://gateway.example.test/gateway/v1",
            configs=[config],
            apply=True,
        )
    except ValueError as exc:
        assert "already exists without a manifest entry" in str(exc)
    else:
        raise AssertionError("untracked existing backup file was overwritten")

    assert config.read_bytes() == original
    assert backup.read_bytes() == existing_backup
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_preflights_all_backups_before_any_multi_config_write(tmp_path: Path):
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    first_original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    second_original = json.dumps({"mcpServers": {"billing": {"url": "https://billing.example.test/mcp"}}}).encode()
    first.write_bytes(first_original)
    second.write_bytes(second_original)
    backup_root = tmp_path / ".agenticdome" / "mcp-wrap-backups"
    backup_root.mkdir(parents=True)
    second_backup = backup_root / (hashlib.sha256(str(second.absolute()).encode()).hexdigest() + ".bak")
    second_backup.write_bytes(b"pre-existing local backup bytes")

    try:
        wrap_configs(
            tmp_path,
            gateway_url="https://gateway.example.test/gateway/v1",
            configs=[first, second],
            apply=True,
        )
    except ValueError as exc:
        assert "already exists without a manifest entry" in str(exc)
    else:
        raise AssertionError("multi-config wrap wrote before detecting an unsafe later backup")

    assert first.read_bytes() == first_original
    assert second.read_bytes() == second_original
    assert second_backup.read_bytes() == b"pre-existing local backup bytes"
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_mcp_wrap_rejects_symlinked_backup_file_without_rewriting_config(tmp_path: Path):
    config = tmp_path / "mcp.json"
    original = json.dumps({"mcpServers": {"crm": {"url": "https://crm.example.test/mcp"}}}).encode()
    config.write_bytes(original)
    backup_root = tmp_path / ".agenticdome" / "mcp-wrap-backups"
    backup_root.mkdir(parents=True)
    outside = tmp_path / "outside-backup.json"
    outside.write_text("outside", encoding="utf-8")
    backup_name = hashlib.sha256(str(config.absolute()).encode()).hexdigest() + ".bak"
    (backup_root / backup_name).symlink_to(outside)

    try:
        wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[config], apply=True)
    except ValueError as exc:
        assert "backup path is a symlink" in str(exc)
    else:
        raise AssertionError("symlinked backup file was accepted")

    assert config.read_bytes() == original
    assert outside.read_text(encoding="utf-8") == "outside"
    assert not (tmp_path / ".agenticdome/mcp-wrap-manifest.json").exists()


def test_stdio_shim_rejects_non_agenticdome_manifest_location(tmp_path: Path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"schema": "agenticdome.mcp-local-wrap.v1", "files": []}), encoding="utf-8")

    try:
        _stdio_exec_spec(manifest, str(tmp_path / "mcp.json"), "local")
    except ValueError as exc:
        assert "not an AgenticDome local manifest" in str(exc)
    else:
        raise AssertionError("non-AgenticDome manifest path was accepted")


def test_stdio_shim_rejects_tampered_backup_before_exec(tmp_path: Path):
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps({"mcpServers": {"local": {"command": "python", "args": ["server.py"]}}}), encoding="utf-8")
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[config], apply=True)
    manifest = json.loads((tmp_path / ".agenticdome/mcp-wrap-manifest.json").read_text(encoding="utf-8"))
    backup = Path(manifest["files"][0]["backup"])
    backup.write_text(json.dumps({"mcpServers": {"local": {"command": "python", "args": ["changed.py"]}}}), encoding="utf-8")

    try:
        _stdio_exec_spec(tmp_path / ".agenticdome/mcp-wrap-manifest.json", str(config), "local")
    except ValueError as exc:
        assert "backup is missing or does not match" in str(exc)
    else:
        raise AssertionError("tampered backup was accepted by the stdio shim")


def test_stdio_shim_rejects_changed_wrapped_config_before_exec(tmp_path: Path):
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps({"mcpServers": {"local": {"command": "python", "args": ["server.py"]}}}), encoding="utf-8")
    wrap_configs(tmp_path, gateway_url="https://gateway.example.test/gateway/v1", configs=[config], apply=True)
    config.write_text(json.dumps({"mcpServers": {"local": {"command": "python", "args": ["manual.py"]}}}), encoding="utf-8")

    try:
        _stdio_exec_spec(tmp_path / ".agenticdome/mcp-wrap-manifest.json", str(config), "local")
    except ValueError as exc:
        assert "wrapped MCP config changed" in str(exc)
    else:
        raise AssertionError("changed wrapped config was accepted by the stdio shim")

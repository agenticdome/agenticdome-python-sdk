"""mcp wrap with real desktop clients: NDJSON stdio, Gateway credential, variable-reference headers."""

import json
from io import BytesIO
from pathlib import Path

import pytest

from agenticdome_sdk.mcp_config_wrap import (
    _read_stdio_message,
    _stdio_gateway_error,
    _stdio_gateway_headers,
    _stdio_gateway_loop,
    _stdio_gateway_token,
    _write_stdio_message,
    unwrap_configs,
    wrap_configs,
)
from agenticdome_sdk.onboarding_cli import main as onboarding_main

GATEWAY = "https://gateway.example.test/gateway/v1"


def _write(path: Path, data: dict) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(data, indent=2) + "\n").encode()
    path.write_bytes(raw)
    return raw


# --- G1: newline-delimited JSON framing -------------------------------------------------


def test_stdio_reader_accepts_ndjson_and_skips_blank_lines():
    source = BytesIO(b'\n{"jsonrpc":"2.0","id":1,"method":"initialize"}\n{"jsonrpc":"2.0","method":"notifications/initialized"}\n')

    first, framing = _read_stdio_message(source)
    second, _ = _read_stdio_message(source)
    end, _ = _read_stdio_message(source)

    assert framing == "ndjson"
    assert json.loads(first)["method"] == "initialize"
    assert json.loads(second)["method"] == "notifications/initialized"
    assert end == b""


def test_stdio_reader_still_accepts_content_length_frames():
    body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
    source = BytesIO(b"Content-Length: %d\r\n\r\n" % len(body) + body)

    payload, framing = _read_stdio_message(source)

    assert framing == "content-length"
    assert payload == body


def test_stdio_writer_replies_on_one_line_for_ndjson():
    sink = BytesIO()

    _write_stdio_message(sink, b'{\n  "jsonrpc": "2.0",\n  "id": 1,\n  "result": {"text": "a\\nb"}\n}', "ndjson")

    out = sink.getvalue()
    assert out.endswith(b"\n") and out.count(b"\n") == 1
    assert json.loads(out)["result"]["text"] == "a\nb"


class _Response:
    def __init__(self, status: int, body: dict | None, headers: dict | None = None):
        self.status_code = status
        self.content = json.dumps(body).encode() if body is not None else b""
        self.headers = headers or {}


class _Session:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def post(self, url, data, headers, timeout, allow_redirects):
        self.calls.append({"url": url, "data": data, "headers": headers})
        return self.responses.pop(0)


def test_stdio_gateway_loop_bridges_ndjson_with_gateway_credential():
    source = BytesIO(
        b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}\n'
        b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
        b'{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'
    )
    sink = BytesIO()
    session = _Session([
        _Response(200, {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18"}}, {"mcp-session-id": "s-1"}),
        _Response(202, None),
        _Response(200, {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "lookup_order"}]}}),
    ])

    assert _stdio_gateway_loop(source, sink, session, GATEWAY + "/mcp/retail-local", "gw-fixture") == 0

    replies = [json.loads(line) for line in sink.getvalue().splitlines()]
    assert [reply["id"] for reply in replies] == [1, 2]
    assert all(call["headers"]["Authorization"] == "Bearer gw-fixture" for call in session.calls)
    assert session.calls[2]["headers"]["mcp-session-id"] == "s-1"


def test_stdio_gateway_loop_turns_a_gateway_refusal_into_a_json_rpc_error():
    source = BytesIO(
        b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"export_notes"}}\n'
        b'{"jsonrpc":"2.0","method":"notifications/cancelled"}\n'
    )
    sink = BytesIO()
    session = _Session([_Response(403, {"detail": "Tool is not allowed on this route"}), _Response(401, {"detail": "no"})])

    assert _stdio_gateway_loop(source, sink, session, GATEWAY + "/mcp/retail-local") == 0

    replies = [json.loads(line) for line in sink.getvalue().splitlines()]
    assert len(replies) == 1  # notifications get no reply
    assert replies[0]["id"] == 7
    assert "HTTP 403" in replies[0]["error"]["message"]
    assert "Tool is not allowed" in replies[0]["error"]["message"]
    assert "Authorization" not in session.calls[0]["headers"]


def test_stdio_gateway_error_passes_through_a_json_rpc_error_body():
    error = _stdio_gateway_error(b'{"jsonrpc":"2.0","id":"a","method":"tools/call"}', 403, b'{"jsonrpc":"2.0","id":"a","error":{"code":-32003,"message":"Blocked by policy"}}')

    assert json.loads(error)["error"] == {"code": -32003, "message": "Blocked by policy"}


# --- G2: Gateway credential from an environment reference --------------------------------


def test_stdio_gateway_token_reads_env_then_file(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("AGENTICDOME_GATEWAY_TOKEN", raising=False)
    monkeypatch.delenv("AGENTICDOME_GATEWAY_TOKEN_FILE", raising=False)
    assert _stdio_gateway_token("AGENTICDOME_GATEWAY_TOKEN", GATEWAY) == ""

    token_file = tmp_path / "gateway-token"
    token_file.write_text("from-file\n", encoding="utf-8")
    monkeypatch.setenv("AGENTICDOME_GATEWAY_TOKEN_FILE", str(token_file))
    assert _stdio_gateway_token("AGENTICDOME_GATEWAY_TOKEN", GATEWAY) == "from-file"

    monkeypatch.setenv("AGENTICDOME_GATEWAY_TOKEN", "from-env")
    assert _stdio_gateway_token("AGENTICDOME_GATEWAY_TOKEN", GATEWAY) == "from-env"


def test_stdio_gateway_token_refuses_plain_http_to_public_host(monkeypatch):
    monkeypatch.setenv("RANGE_TOKEN", "fixture")

    with pytest.raises(ValueError, match="HTTPS"):
        _stdio_gateway_token("RANGE_TOKEN", "http://gateway.example.test/mcp/x")
    assert _stdio_gateway_token("RANGE_TOKEN", "http://range-gateway:8080/mcp/x") == "fixture"
    assert _stdio_gateway_token("RANGE_TOKEN", "http://10.0.0.5/mcp/x") == "fixture"


def test_stdio_gateway_token_rejects_bad_names_and_values(monkeypatch):
    with pytest.raises(ValueError):
        _stdio_gateway_token("NOT A NAME", GATEWAY)
    monkeypatch.setenv("RANGE_TOKEN", "two words")
    with pytest.raises(ValueError, match="single bearer token"):
        _stdio_gateway_token("RANGE_TOKEN", GATEWAY)


def test_stdio_gateway_headers_without_token_are_unchanged():
    assert "Authorization" not in _stdio_gateway_headers(b"{}", {})


def test_wrapped_stdio_server_names_a_custom_token_env(tmp_path: Path):
    config = tmp_path / "claude_desktop_config.json"
    _write(config, {"mcpServers": {"retail-local": {"command": "python", "args": ["retail.py"]}}})

    wrap_configs(tmp_path, gateway_url=GATEWAY, configs=[config], servers=["retail-local"], apply=True, gateway_token_env="RANGE_GATEWAY_TOKEN")

    args = json.loads(config.read_text())["mcpServers"]["retail-local"]["args"]
    assert args[args.index("--gateway-token-env") + 1] == "RANGE_GATEWAY_TOKEN"
    assert "RANGE_GATEWAY_TOKEN" not in json.loads(config.read_text())["mcpServers"]["retail-local"].get("env", {})


def test_wrap_rejects_an_invalid_token_env_name(tmp_path: Path):
    with pytest.raises(ValueError, match="environment variable name"):
        wrap_configs(tmp_path, gateway_url=GATEWAY, configs=[], gateway_token_env="${env:X}")


# --- G3: variable-reference auth headers --------------------------------------------------


@pytest.mark.parametrize("reference", ["Bearer ${env:RETAIL_MCP_TOKEN}", "${input:retail-token}", "${RETAIL_MCP_TOKEN}"])
def test_wrap_applies_when_auth_headers_are_variable_references(tmp_path: Path, reference: str):
    config = tmp_path / ".cursor" / "mcp.json"
    original = _write(config, {
        "mcpServers": {
            "retail": {
                "url": "https://retail.example.test/mcp",
                "headers": {"Authorization": reference, "X-Tenant": "acme"},
            }
        }
    })

    result = wrap_configs(tmp_path, gateway_url=GATEWAY, configs=[config], servers=["retail"], apply=True)

    assert result["status"] == "wrapped"
    server = json.loads(config.read_text())["mcpServers"]["retail"]
    assert server["url"] == GATEWAY + "/mcp/retail"
    # The upstream credential reference is not forwarded to the Gateway.
    assert server["headers"] == {"Authorization": "Bearer ${env:AGENTICDOME_GATEWAY_TOKEN}", "X-Tenant": "acme"}
    assert unwrap_configs(tmp_path, apply=True)["status"] == "unwrapped"
    assert config.read_bytes() == original


def test_wrap_vscode_servers_block_with_env_reference(tmp_path: Path):
    config = tmp_path / ".vscode" / "mcp.json"
    _write(config, {
        "inputs": [{"type": "promptString", "id": "retail-token", "password": True}],
        "servers": {"retail": {"type": "http", "url": "https://retail.example.test/mcp", "headers": {"X-API-Key": "${input:retail-token}"}}},
    })

    result = wrap_configs(tmp_path, gateway_url=GATEWAY, configs=[config], servers=["retail"], apply=True)

    assert result["status"] == "wrapped"
    headers = json.loads(config.read_text())["servers"]["retail"]["headers"]
    assert headers == {"Authorization": "Bearer ${env:AGENTICDOME_GATEWAY_TOKEN}"}


def test_wrap_still_refuses_a_real_secret_next_to_a_reference(tmp_path: Path):
    config = tmp_path / "mcp.json"
    _write(config, {
        "mcpServers": {
            "retail": {
                "url": "https://retail.example.test/mcp",
                "headers": {"Authorization": "Bearer ${env:RETAIL_MCP_TOKEN}", "X-API-Key": "fixture-live-key-value"},
            }
        }
    })

    result = wrap_configs(tmp_path, gateway_url=GATEWAY, configs=[config], servers=["retail"], apply=True)

    assert result["changes"][0]["skipped"] == [{"server": "retail", "reason": "inline_secret_backup_refused"}]


@pytest.mark.parametrize("value", ["Bearer ${env:X}extra", "prefix-${env:X}", "Bearer sk-${env:X}"])
def test_partial_references_are_still_treated_as_secrets(tmp_path: Path, value: str):
    config = tmp_path / "mcp.json"
    _write(config, {"mcpServers": {"retail": {"url": "https://retail.example.test/mcp", "headers": {"Authorization": value}}}})

    result = wrap_configs(tmp_path, gateway_url=GATEWAY, configs=[config], servers=["retail"], apply=True)

    assert result["changes"][0]["skipped"] == [{"server": "retail", "reason": "inline_secret_backup_refused"}]


def test_second_wrap_over_a_wrapped_file_is_not_refused(tmp_path: Path):
    config = tmp_path / "mcp.json"
    _write(config, {"mcpServers": {
        "retail": {"url": "https://retail.example.test/mcp"},
        "crm": {"url": "https://crm.example.test/mcp", "headers": {"Authorization": "Bearer ${env:CRM_TOKEN}"}},
    }})

    wrap_configs(tmp_path, gateway_url=GATEWAY, configs=[config], servers=["retail"], apply=True)
    result = wrap_configs(tmp_path, gateway_url=GATEWAY, configs=[config], servers=["crm"], apply=True)

    assert result["status"] == "wrapped"


def test_cli_wrap_passes_the_gateway_token_env(tmp_path: Path, capsys):
    config = tmp_path / ".cursor" / "mcp.json"
    _write(config, {"mcpServers": {"retail": {"url": "https://retail.example.test/mcp"}}})

    code = onboarding_main([
        "--path", str(tmp_path), "mcp", "wrap", "--gateway-url", GATEWAY, "--config", str(config),
        "--server", "retail", "--apply", "--gateway-token-env", "RANGE_GATEWAY_TOKEN",
    ])

    assert code == 0
    headers = json.loads(config.read_text())["mcpServers"]["retail"]["headers"]
    assert headers["Authorization"] == "Bearer ${env:RANGE_GATEWAY_TOKEN}"

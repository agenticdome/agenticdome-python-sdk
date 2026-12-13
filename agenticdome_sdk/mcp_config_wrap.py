"""Reversible local MCP client configuration wrapping.

The wrapper is deliberately local-only: it reads known client config files,
prints redacted diffs, writes exact local backups, and can restore those files
byte-for-byte. It does not contact AgenticDome or any MCP server.
"""

from __future__ import annotations

import difflib
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple
from urllib.parse import unquote, urlsplit

import requests

try:  # Python 3.11+
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover - exercised by the Python 3.10 fixture venv
    import tomli as tomllib  # type: ignore[import-not-found]


WRAP_SCHEMA = "agenticdome.mcp-local-wrap.v1"
SENSITIVE_RE = re.compile(
    r"(Bearer\s+[^\s\"',}]+|(?:sk-|admi_|ghp_|github_pat_)[\w-]{12,}|AKIA[A-Z0-9]{16}|"
    r"eyJ[\w-]+\.[\w-]+\.[\w-]+|(?i:api[_-]?key|access[_-]?token|password|secret)\s*[=:]\s*[^\s\"',}]+)"
)
ENV_SENSITIVE_RE = re.compile(r"(?i)(key|token|secret|password|credential)")
HEADER_SENSITIVE_RE = re.compile(
    r"(?i)(authorization|proxy-authorization|cookie|set-cookie|x-api-key|"
    r"(?:[\w-]+[-_])?(?:api[-_]?key|access[-_]?token|token|password|secret|credential)[\w-]*)"
)
MCP_STDIO_MAX_FRAME_BYTES = 8 * 1024 * 1024
MCP_STDIO_MAX_HEADER_BYTES = 64 * 1024
DEFAULT_GATEWAY_TOKEN_ENV = "AGENTICDOME_GATEWAY_TOKEN"
GATEWAY_TOKEN_ENV_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
# A config value that is only a client-side variable reference, optionally after an auth scheme.
# VS Code and Cursor resolve ${env:NAME} and ${input:NAME}; other clients use ${NAME}.
VARIABLE_REFERENCE_VALUE_RE = re.compile(
    r"(?:(?:Bearer|Basic|Token)\s+)?\$\{(?:env:|input:)?[A-Za-z_][A-Za-z0-9_.-]{0,127}\}"
)
LOCAL_STATE_GITIGNORE_ENTRIES = ("mcp-wrap-manifest.json", "mcp-wrap-backups/")


@dataclass(frozen=True)
class ConfigCandidate:
    path: Path
    client: str


HOME_CONFIGS: Tuple[Tuple[str, str], ...] = (
    (".claude.json", "Claude"),
    (".claude/settings.json", "Claude"),
    (".cursor/mcp.json", "Cursor"),
    (".codex/config.toml", "Codex"),
    (".openclaw/openclaw.json", "OpenClaw"),
    (".gemini/settings.json", "Gemini"),
    (".config/Claude/claude_desktop_config.json", "Claude"),
    ("Library/Application Support/Claude/claude_desktop_config.json", "Claude"),
    (".config/Code/User/mcp.json", "VS Code"),
    (".config/Code - Insiders/User/mcp.json", "VS Code Insiders"),
    ("Library/Application Support/Code/User/mcp.json", "VS Code"),
    ("Library/Application Support/Code - Insiders/User/mcp.json", "VS Code Insiders"),
)
APPDATA_CONFIGS: Tuple[Tuple[str, str], ...] = (
    ("Claude/claude_desktop_config.json", "Claude"),
    ("Code/User/mcp.json", "VS Code"),
    ("Code - Insiders/User/mcp.json", "VS Code Insiders"),
)
PROJECT_CONFIGS: Tuple[Tuple[str, str], ...] = (
    (".claude.json", "Claude Code workspace"),
    (".claude/settings.json", "Claude workspace"),
    (".codex/config.toml", "Codex workspace"),
    (".openclaw/openclaw.json", "OpenClaw workspace"),
    (".gemini/settings.json", "Gemini workspace"),
    (".mcp.json", "Claude Code workspace"),
    (".cursor/mcp.json", "Cursor workspace"),
    (".vscode/mcp.json", "VS Code workspace"),
)


def known_config_paths(home: Path | None = None, project_root: Path | None = None) -> List[ConfigCandidate]:
    home = home or Path.home()
    paths = [ConfigCandidate(home / relative, client) for relative, client in HOME_CONFIGS]
    if os.environ.get("APPDATA"):
        appdata = Path(os.environ["APPDATA"])
        paths.extend(ConfigCandidate(appdata / relative, client) for relative, client in APPDATA_CONFIGS)
    if project_root is not None:
        paths.extend(ConfigCandidate(project_root / relative, client) for relative, client in PROJECT_CONFIGS)
    return paths


def _redact(value: str) -> str:
    return SENSITIVE_RE.sub("[redacted]", value)


def _decoded_contains_basic_secret(value: str) -> bool:
    current = value
    for _ in range(5):
        if _redact(current) != current:
            return True
        decoded = unquote(current)
        if decoded == current:
            return False
        current = decoded
    return _redact(current) != current


def _decoded_sensitive_field_name(value: str) -> bool:
    current = str(value).strip().strip("\"'")
    for _ in range(5):
        if HEADER_SENSITIVE_RE.fullmatch(current) or HEADER_SENSITIVE_RE.search(current):
            return True
        decoded = unquote(current)
        if decoded == current:
            return False
        current = decoded
    return bool(HEADER_SENSITIVE_RE.fullmatch(current) or HEADER_SENSITIVE_RE.search(current))


def _redacted_text(text: str) -> str:
    redacted = _redact(text)
    redacted = re.sub(
        r'"((?:[^"\\]|\\.)*)"\s*:',
        lambda match: '"[redacted]":'
        if _decoded_contains_basic_secret(match.group(1))
        else match.group(0),
        redacted,
    )
    redacted = re.sub(r"(https?://)[^/\s\"'@]+@", r"\1[redacted]@", redacted, flags=re.I)
    redacted = re.sub(
        r"((?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*)[^\"',}\]\s]+",
        r"\1[redacted]",
        redacted,
        flags=re.I,
    )
    redacted = re.sub(r"([?&](?:api[_-]?key|access[_-]?token|token|password|secret|credential)=)[^&\s\"']+", r"\1[redacted]", redacted, flags=re.I)
    redacted = re.sub(
        r"([?&]([^=&#\s\"']+)=)([^&\s\"']+)",
        lambda match: match.group(1) + "[redacted]"
        if HEADER_SENSITIVE_RE.search(unquote(match.group(2)))
        else match.group(0),
        redacted,
    )
    redacted = re.sub(r"(https?://[^\s\"']+)#[^\s\"']+", r"\1#[redacted]", redacted, flags=re.I)
    redacted = re.sub(
        r'((?:"--?(?:api[_-]?key|access[_-]?token|token|password|secret|credential)"|--?(?:api[_-]?key|access[_-]?token|token|password|secret|credential))\s*,\s*)("[^"]*"|\'[^\']*\'|[^\s,\]]+)',
        r'\1"[redacted]"',
        redacted,
        flags=re.I,
    )
    redacted = re.sub(
        r'((?:^|\s)--?(?:api[_-]?key|access[_-]?token|token|password|secret|credential)\s+)("[^"]*"|\'[^\']*\'|[^\s,\]]+)',
        r'\1[redacted]',
        redacted,
        flags=re.I,
    )
    redacted = re.sub(
        r'("?[^"\s:=]*?(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[_-]?key|access[_-]?token|token|password|secret|credential)[\w-]*"?\s*[:=]\s*)("[^"]*"|\S+)',
        lambda match: match.group(1) + ('"[redacted]"' if match.group(2).startswith('"') else "[redacted]"),
        redacted,
        flags=re.I,
    )
    redacted = re.sub(
        r'("?([^"\s:=]+)"?\s*[:=]\s*)("[^"]*"|[^\s,}\]]+)',
        lambda match: match.group(1) + ('"[redacted]"' if match.group(3).startswith('"') else "[redacted]")
        if _decoded_sensitive_field_name(match.group(2))
        else match.group(0),
        redacted,
    )
    return redacted


def _load_config(path: Path) -> Dict[str, Any]:
    raw = path.read_bytes()
    if path.suffix == ".toml":
        data = tomllib.loads(raw.decode("utf-8"))
    else:
        data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("MCP config root must be an object")
    return data


def _dump_config(path: Path, data: Dict[str, Any]) -> bytes:
    if path.suffix == ".toml":
        return _dump_toml(data).encode("utf-8")
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _dump_toml(data: Dict[str, Any]) -> str:
    lines: List[str] = []

    def emit_table(prefix: List[str], table: Dict[str, Any]) -> None:
        scalars = {k: v for k, v in table.items() if not isinstance(v, dict)}
        children = {k: v for k, v in table.items() if isinstance(v, dict)}
        if prefix:
            lines.append("[" + ".".join(_toml_key(part) for part in prefix) + "]")
        for key, value in scalars.items():
            lines.append(f"{_toml_key(key)} = {_toml_value(value)}")
        if scalars:
            lines.append("")
        for key, value in children.items():
            emit_table([*prefix, key], value)

    emit_table([], data)
    return "\n".join(lines).rstrip() + "\n"


def _toml_key(key: str) -> str:
    key = str(key)
    if re.fullmatch(r"[A-Za-z0-9_-]+", key):
        return key
    return json.dumps(key)


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    return json.dumps("" if value is None else str(value))


def _servers_container(data: Dict[str, Any]) -> Dict[str, Any] | None:
    for key in ("mcpServers", "mcp_servers", "servers"):
        if isinstance(data.get(key), dict):
            return data[key]
    mcp = data.get("mcp")
    if isinstance(mcp, dict) and isinstance(mcp.get("servers"), dict):
        return mcp["servers"]
    return None


def _server_transport(server: Dict[str, Any]) -> str:
    if any(isinstance(server.get(key), str) and server.get(key) for key in ("url", "serverUrl")):
        return "http"
    if isinstance(server.get("command"), str) and server.get("command"):
        return "stdio"
    return "unknown"


def _manifest_path(root: Path) -> Path:
    return root / ".agenticdome" / "mcp-wrap-manifest.json"


def _backup_dir(root: Path) -> Path:
    return root / ".agenticdome" / "mcp-wrap-backups"


def _ensure_local_state_paths(root: Path) -> None:
    state_dir = root / ".agenticdome"
    manifest = _manifest_path(root)
    backup_root = _backup_dir(root)
    if state_dir.is_symlink():
        raise ValueError("The local AgenticDome MCP wrap state directory is a symlink; refusing to use it")
    if manifest.is_symlink():
        raise ValueError("The local AgenticDome MCP wrap manifest is a symlink; refusing to use it")
    if backup_root.is_symlink():
        raise ValueError("The local AgenticDome MCP wrap backup directory is a symlink; refusing to use it")


def _ensure_private_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        path.chmod(0o700)
    except OSError:
        pass


def _prepare_local_state(root: Path) -> None:
    _ensure_local_state_paths(root)
    _ensure_private_directory(root / ".agenticdome")
    _ensure_private_directory(_backup_dir(root))
    _ensure_local_state_gitignore(root)
    _ensure_local_state_paths(root)


def _ensure_local_state_gitignore(root: Path) -> None:
    ignore_path = root / ".agenticdome" / ".gitignore"
    if ignore_path.is_symlink():
        raise ValueError("The local AgenticDome MCP wrap ignore file is a symlink; refusing to use it")
    existing = ignore_path.read_text(encoding="utf-8") if ignore_path.exists() else ""
    lines = existing.splitlines()
    missing = [entry for entry in LOCAL_STATE_GITIGNORE_ENTRIES if entry not in lines]
    if not missing:
        return
    body = existing
    if body and not body.endswith("\n"):
        body += "\n"
    if body and lines and lines[-1].strip() != "":
        body += "\n"
    body += "# AgenticDome local MCP wrap rollback state\n"
    body += "\n".join(missing) + "\n"
    ignore_path.write_text(body, encoding="utf-8")
    try:
        ignore_path.chmod(0o600)
    except OSError:
        pass


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except (OSError, ValueError):
        return False


def _manifest_root(manifest_path: Path) -> Path:
    if manifest_path.is_symlink():
        raise ValueError("The MCP wrap manifest path is a symlink; refusing to use it")
    resolved = manifest_path.resolve()
    if resolved.name != "mcp-wrap-manifest.json" or resolved.parent.name != ".agenticdome":
        raise ValueError("The MCP wrap manifest path is not an AgenticDome local manifest")
    return resolved.parent.parent


def _candidate_key(path: Path) -> str:
    if path.is_symlink():
        return "symlink:" + str(path.absolute())
    try:
        return str(path.resolve())
    except OSError:
        return str(path.absolute())


def _unique_candidates(candidates: Sequence[ConfigCandidate]) -> List[ConfigCandidate]:
    seen: set[str] = set()
    unique: List[ConfigCandidate] = []
    for candidate in candidates:
        key = _candidate_key(candidate.path)
        if key in seen:
            continue
        seen.add(key)
        unique.append(candidate)
    return unique


def _canonical_existing_config_path(path: Path) -> Path:
    if path.is_symlink():
        return path
    try:
        return path.resolve()
    except OSError:
        return path.absolute()


def _validate_explicit_config_paths(root: Path, configs: Sequence[Path]) -> List[Path]:
    state_dir = (root / ".agenticdome").resolve()
    validated: List[Path] = []
    for path in configs:
        expanded = path.expanduser().absolute()
        try:
            resolved = expanded.resolve(strict=False)
        except OSError:
            resolved = expanded
        if expanded.is_symlink():
            raise ValueError("The selected MCP config path is a symlink; refusing to use it")
        if not _manifest_config_path_allowed(root, resolved):
            raise ValueError("The selected MCP config path must stay inside the selected project root or match a known local MCP config location; refusing to use it")
        if resolved == state_dir or _is_relative_to(resolved, state_dir):
            raise ValueError("The selected MCP config path is inside AgenticDome local wrap state; refusing to use it")
        if expanded.exists() and not expanded.is_file():
            raise ValueError("The selected MCP config path is not a file; refusing to use it")
        validated.append(resolved)
    return validated


def _manifest_config_path_allowed(root: Path, resolved_path: Path) -> bool:
    if _is_relative_to(resolved_path, root):
        return True
    for candidate in known_config_paths(project_root=root):
        try:
            allowed = candidate.path.expanduser().absolute().resolve(strict=False)
        except OSError:
            allowed = candidate.path.expanduser().absolute()
        if resolved_path == allowed:
            return True
    return False


def _load_manifest(root: Path) -> Dict[str, Any]:
    _ensure_local_state_paths(root)
    path = _manifest_path(root)
    if not path.exists():
        return {"schema": WRAP_SCHEMA, "files": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != WRAP_SCHEMA or not isinstance(data.get("files"), list):
        raise ValueError("The MCP wrap manifest is not an AgenticDome manifest")
    return data


def _validated_manifest_files(root: Path, manifest: Dict[str, Any]) -> List[Dict[str, Any]]:
    backup_root = _backup_dir(root)
    state_dir = (root / ".agenticdome").resolve()
    validated: List[Dict[str, Any]] = []
    for item in manifest["files"]:
        if not isinstance(item, dict):
            raise ValueError("The MCP wrap manifest contains an invalid file entry")
        path = Path(str(item.get("path") or "")).expanduser()
        backup = Path(str(item.get("backup") or "")).expanduser()
        if not path.is_absolute() or not backup.is_absolute():
            raise ValueError("The MCP wrap manifest must use absolute local paths")
        if path.is_symlink():
            raise ValueError("The wrapped MCP config path is a symlink; refusing to restore it")
        try:
            resolved_path = path.resolve(strict=False)
        except OSError:
            resolved_path = path.absolute()
        if resolved_path == state_dir or _is_relative_to(resolved_path, state_dir):
            raise ValueError("The wrapped MCP config path is inside AgenticDome local wrap state; refusing to restore it")
        if path.exists() and not path.is_file():
            raise ValueError("The wrapped MCP config path is not a file; refusing to restore it")
        if not _manifest_config_path_allowed(root, resolved_path):
            raise ValueError("The wrapped MCP config path is not inside the selected project root or a known local MCP config location; refusing to restore it")
        if not _is_relative_to(backup, backup_root):
            raise ValueError("The MCP wrap backup path is outside the local AgenticDome backup directory")
        if backup.is_symlink():
            raise ValueError("The MCP wrap backup path is a symlink; refusing to restore it")
        if backup.exists() and not backup.is_file():
            raise ValueError("The MCP wrap backup path is not a file; refusing to restore it")
        expected_backup_name = hashlib.sha256(str(resolved_path).encode()).hexdigest() + ".bak"
        if backup.name != expected_backup_name:
            raise ValueError("The MCP wrap manifest backup does not match its config path; refusing to restore it")
        copy = dict(item)
        copy["path"] = str(resolved_path)
        copy["backup"] = str(backup.resolve())
        validated.append(copy)
    return validated


def _save_manifest(root: Path, manifest: Dict[str, Any]) -> None:
    _prepare_local_state(root)
    path = _manifest_path(root)
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass


def _selected(name: str, selected: Sequence[str]) -> bool:
    return not selected or name in selected


def _normalized_selection(selected: Sequence[str]) -> List[str]:
    normalized: List[str] = []
    seen: set[str] = set()
    saw_blank = False
    for item in selected:
        name = str(item).strip()
        if not name:
            saw_blank = True
            continue
        if _selector_has_path_traversal_or_option_prefix(name):
            raise ValueError("MCP server selectors must not contain traversal segments or option-like prefixes")
        if name in seen:
            continue
        seen.add(name)
        normalized.append(name)
    if saw_blank and not normalized:
        raise ValueError("MCP server selectors must not be blank; omit --server to wrap every discovered server")
    return normalized


def _has_ascii_control(value: str) -> bool:
    return any(ord(char) < 32 or ord(char) == 127 for char in value)


def _has_whitespace_or_control(value: str) -> bool:
    return any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value)


def _selector_has_path_traversal_or_option_prefix(value: str) -> bool:
    current = str(value).strip()
    if current.startswith("-"):
        return True
    for _ in range(5):
        if any(segment in {".", ".."} for segment in re.split(r"[\\/]+", current)):
            return True
        decoded = unquote(current)
        if decoded == current:
            return False
        current = decoded
    return any(segment in {".", ".."} for segment in re.split(r"[\\/]+", current))


def _server_name_has_secret(value: str) -> bool:
    return _decoded_contains_basic_secret(value) or _redacted_text(value) != value


def _without_variable_reference_values(text: str) -> str:
    """Drop JSON/TOML fields whose value is only a client-side variable reference.

    A reference such as ``"Authorization": "Bearer ${env:CRM_TOKEN}"`` names where the
    client reads the credential; the config file (and so its backup) holds no secret.
    Keys that themselves look like secrets are kept so they are still refused.
    """

    def neutral(match: "re.Match[str]") -> str:
        key = match.group("key")
        if _decoded_contains_basic_secret(key):
            return match.group(0)
        return '"agenticdome_variable_reference": "reference"'

    text = re.sub(
        r'(?P<q>["\']?)(?P<key>[A-Za-z0-9_.-]{1,128})(?P=q)\s*[:=]\s*"(?P<value>[^"\\\n]{1,200})"',
        lambda match: neutral(match) if VARIABLE_REFERENCE_VALUE_RE.fullmatch(match.group("value")) else match.group(0),
        text,
    )
    # Booleans and null are never credentials (VS Code declares secret inputs with "password": true).
    return re.sub(
        r'(?P<q>["\']?)(?P<key>[A-Za-z0-9_.-]{1,128})(?P=q)\s*[:=]\s*(?:true|false|null)(?=\s*[,}\]\n]|\s*$)',
        neutral,
        text,
    )


def _config_contains_inline_secret(text: str) -> bool:
    return _contains_inline_secret(_without_variable_reference_values(text))


def _validated_gateway_token_env(name: str) -> str:
    if not GATEWAY_TOKEN_ENV_RE.fullmatch(name or ""):
        raise ValueError("Use an environment variable name (letters, digits and underscores) for the Gateway credential")
    return name


def _is_sensitive_header_name(name: str) -> bool:
    return bool(HEADER_SENSITIVE_RE.fullmatch(str(name)))


def _gateway_credential_headers(server: Dict[str, Any], token_env: str) -> Dict[str, Any]:
    """Headers for a wrapped HTTP server: upstream credentials removed, Gateway credential referenced.

    The upstream MCP server's own credential must not be sent to the Gateway; the Gateway
    holds the upstream credential for the route. The client resolves the reference at runtime.
    """
    original = server.get("headers")
    headers = {
        key: value
        for key, value in (original.items() if isinstance(original, dict) else [])
        if not _is_sensitive_header_name(key)
    }
    headers["Authorization"] = "Bearer ${env:" + token_env + "}"
    return headers


def _contains_inline_secret(text: str) -> bool:
    if _redacted_text(text) != text:
        return True
    current = text
    for _ in range(5):
        decoded = unquote(current)
        if decoded == current:
            return False
        if _redacted_text(decoded) != decoded:
            return True
        current = decoded
    return _redacted_text(current) != current


def _reported_server_name(value: str) -> str:
    if _has_ascii_control(value):
        return "[unsafe control characters]"
    if _server_name_has_secret(value):
        return "[redacted]"
    redacted = _redacted_text(value)
    if redacted != value:
        return redacted
    return value


def _safe_route_segment(name: str) -> str:
    if _server_name_has_secret(name):
        return "mcp-" + hashlib.sha256(name.encode()).hexdigest()[:12]
    segment = re.sub(r"[^A-Za-z0-9]+", "-", name.lower()).strip("-")
    segment = re.sub(r"-{2,}", "-", segment) or "mcp"
    if len(segment) <= 80:
        return segment
    prefix = segment[:71].rstrip("-") or "mcp"
    digest = hashlib.sha256(name.encode()).hexdigest()[:8]
    return f"{prefix}-{digest}"


def _validated_gateway_base(gateway_url: str) -> str:
    base = gateway_url.rstrip("/")
    if not base:
        raise ValueError("A Gateway URL is required")
    if _has_whitespace_or_control(base):
        raise ValueError("Use an HTTP(S) Gateway URL without whitespace or control characters")
    parsed = urlsplit(base)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Use an HTTP(S) Gateway URL without embedded credentials, query strings or fragments")
    decoded_netloc = parsed.netloc
    for _ in range(5):
        decoded_netloc = unquote(decoded_netloc)
        if _has_whitespace_or_control(decoded_netloc):
            raise ValueError("Use an HTTP(S) Gateway URL without whitespace or control characters")
        if "@" in decoded_netloc or "/" in decoded_netloc or "\\" in decoded_netloc or _contains_inline_secret(decoded_netloc):
            raise ValueError("Use an HTTP(S) Gateway URL without embedded credentials, query strings or fragments")
        next_netloc = unquote(decoded_netloc)
        if next_netloc == decoded_netloc:
            break
    if not _gateway_host_has_valid_syntax(parsed.hostname or ""):
        raise ValueError("Use an HTTP(S) Gateway URL with a valid host name or IP address")
    decoded_path = parsed.path
    for _ in range(5):
        decoded_path = unquote(decoded_path)
        if _has_whitespace_or_control(decoded_path):
            raise ValueError("Use an HTTP(S) Gateway URL without whitespace or control characters")
        if _contains_inline_secret(decoded_path):
            raise ValueError("Use an HTTP(S) Gateway URL without secret-like path segments")
        path_segments = [segment for segment in decoded_path.split("/") if segment]
        if "\\" in decoded_path or any(segment in {".", ".."} for segment in path_segments):
            raise ValueError("Use an HTTP(S) Gateway URL without path traversal segments")
        next_path = unquote(decoded_path)
        if next_path == decoded_path:
            break
    return base


def _gateway_host_has_valid_syntax(host: str) -> bool:
    host = host.strip("[]").lower()
    if not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if ":" in host:
        return False
    return all(
        bool(label) and len(label) <= 63 and re.fullmatch(r"(?!-)[a-z0-9-]+(?<!-)", label) is not None
        for label in host.split(".")
    )


def _route_url(gateway_url: str, server_name: str) -> str:
    base = _validated_gateway_base(gateway_url)
    parsed = urlsplit(base)
    safe_name = _safe_route_segment(server_name)
    if re.search(r"/mcp(?:/|$)", parsed.path):
        return base + "/" + safe_name
    return base + "/mcp/" + safe_name


def _route_segment_collisions(servers_map: Dict[str, Any], selected_servers: Sequence[str]) -> List[Dict[str, str]]:
    by_segment: Dict[str, str] = {}
    collisions: List[Dict[str, str]] = []
    for name, server in servers_map.items():
        server_name = str(name)
        if not isinstance(server, dict) or not _selected(server_name, selected_servers):
            continue
        if _has_ascii_control(server_name):
            continue
        if server.get("agenticdome_wrapped") is True or _server_transport(server) not in {"http", "stdio"}:
            continue
        segment = _safe_route_segment(server_name)
        reported_name = _reported_server_name(server_name)
        existing = by_segment.get(segment)
        if existing is not None:
            collisions.append({"server": reported_name, "reason": "route_name_collision", "collides_with": existing, "route_segment": segment})
            continue
        by_segment[segment] = reported_name
    return collisions


def _cross_config_route_segment_collisions(candidates: Sequence[ConfigCandidate], selected_servers: Sequence[str]) -> List[Dict[str, str]]:
    by_segment: Dict[str, Dict[str, str]] = {}
    collisions: List[Dict[str, str]] = []
    for candidate in candidates:
        path = candidate.path
        if path.is_symlink() or not path.exists() or not path.is_file():
            continue
        try:
            data = _load_config(path)
        except (OSError, ValueError, json.JSONDecodeError, tomllib.TOMLDecodeError):
            continue
        servers_map = _servers_container(data)
        if not isinstance(servers_map, dict):
            continue
        for name, server in servers_map.items():
            server_name = str(name)
            if not isinstance(server, dict) or not _selected(server_name, selected_servers):
                continue
            if _has_ascii_control(server_name):
                continue
            if server.get("agenticdome_wrapped") is True or _server_transport(server) not in {"http", "stdio"}:
                continue
            if _server_transport(server) == "http":
                upstream = str(server.get("url", server.get("serverUrl", "")))
            else:
                upstream = json.dumps(server, sort_keys=True, separators=(",", ":"))
            segment = _safe_route_segment(server_name)
            upstream_sha = hashlib.sha256(upstream.encode()).hexdigest()
            current = {"path": str(path), "server": _reported_server_name(server_name), "upstream_sha256": upstream_sha}
            existing = by_segment.get(segment)
            if existing is not None and existing["path"] != str(path) and existing["upstream_sha256"] != upstream_sha:
                collisions.append({
                    "path": str(path),
                    "server": _reported_server_name(server_name),
                    "reason": "cross_config_route_name_collision",
                    "collides_with_path": existing["path"],
                    "collides_with_server": existing["server"],
                    "route_segment": segment,
                })
                continue
            by_segment.setdefault(segment, current)
    return collisions


def _config_has_selected_wrap_target(path: Path, selected_servers: Sequence[str]) -> bool:
    if path.is_symlink() or not path.exists() or not path.is_file():
        return False
    try:
        data = _load_config(path)
    except (OSError, ValueError, json.JSONDecodeError, tomllib.TOMLDecodeError):
        return False
    servers_map = _servers_container(data)
    if not isinstance(servers_map, dict):
        return False
    if _route_segment_collisions(servers_map, selected_servers):
        return False
    for name, server in servers_map.items():
        server_name = str(name)
        if not isinstance(server, dict) or not _selected(server_name, selected_servers):
            continue
        if _has_ascii_control(server_name) or server.get("agenticdome_wrapped") is True:
            continue
        if _server_transport(server) in {"http", "stdio"}:
            return True
    return False


def _preflight_wrap_backups(
    root: Path,
    candidates: Sequence[ConfigCandidate],
    selected_servers: Sequence[str],
    files_by_path: Dict[str, Dict[str, Any]],
) -> None:
    backup_root = _backup_dir(root)
    for candidate in candidates:
        path = candidate.path
        if not _config_has_selected_wrap_target(path, selected_servers):
            continue
        path = _canonical_existing_config_path(path)
        backup_path = backup_root / (hashlib.sha256(str(path).encode()).hexdigest() + ".bak")
        if backup_path.is_symlink():
            raise ValueError("The MCP wrap backup path is a symlink; refusing to write it")
        if files_by_path.get(str(path)) is None and backup_path.exists():
            raise ValueError("The MCP wrap backup path already exists without a manifest entry; refusing to overwrite it")


def _wrapped_stdio_server(
    root: Path,
    manifest: Path,
    config_path: Path,
    gateway_url: str,
    server_name: str,
    gateway_token_env: str = DEFAULT_GATEWAY_TOKEN_ENV,
) -> Dict[str, Any]:
    selector_args = (
        ["--server-sha256", hashlib.sha256(server_name.encode()).hexdigest()]
        if _server_name_has_secret(server_name)
        else ["--server", server_name]
    )
    return {
        "command": sys.executable,
        "args": [
            "-m",
            "agenticdome_sdk.mcp_config_wrap",
            "stdio-gateway-shim",
            "--manifest",
            str(manifest),
            "--config",
            str(config_path),
            "--gateway-url",
            _route_url(gateway_url, server_name),
            *selector_args,
            *(["--gateway-token-env", gateway_token_env] if gateway_token_env != DEFAULT_GATEWAY_TOKEN_ENV else []),
        ],
        "env": {
            "AGENTICDOME_MCP_WRAPPED": "1",
            "AGENTICDOME_PROJECT_ROOT": str(root),
        },
    }


def wrap_configs(
    root: Path,
    *,
    gateway_url: str,
    configs: Sequence[Path] | None = None,
    servers: Sequence[str] | None = None,
    apply: bool = False,
    gateway_token_env: str = DEFAULT_GATEWAY_TOKEN_ENV,
) -> Dict[str, Any]:
    root = root.resolve()
    gateway_url = _validated_gateway_base(gateway_url)
    gateway_token_env = _validated_gateway_token_env(gateway_token_env)
    selected_servers = _normalized_selection(servers or [])
    explicit_configs = _validate_explicit_config_paths(root, configs) if configs else []
    candidates = _unique_candidates([ConfigCandidate(path, "explicit") for path in explicit_configs] if configs else known_config_paths(project_root=root))
    manifest = _load_manifest(root)
    files_by_path = {item["path"]: item for item in _validated_manifest_files(root, manifest) if "path" in item}
    changes: List[Dict[str, Any]] = []
    backup_root = _backup_dir(root)
    applied_any = False
    cross_config_collisions = _cross_config_route_segment_collisions(candidates, selected_servers)
    if cross_config_collisions:
        return {
            "schema": WRAP_SCHEMA,
            "status": "no_changes" if apply else "diff_only",
            "gateway_url": gateway_url,
            "selected_servers": [_reported_server_name(name) for name in selected_servers],
            "changes": [{
                "changed": False,
                "reason": "cross_config_route_name_collision",
                "skipped": cross_config_collisions,
            }],
            "manifest": str(_manifest_path(root)),
        }
    if apply:
        _preflight_wrap_backups(root, candidates, selected_servers, files_by_path)

    for candidate in candidates:
        path = candidate.path
        if path.is_symlink():
            changes.append({"path": str(path), "client": candidate.client, "changed": False, "reason": "unsafe_symlink"})
            continue
        if not path.exists() or not path.is_file():
            continue
        path = _canonical_existing_config_path(path)
        original = path.read_bytes()
        try:
            data = _load_config(path)
        except (OSError, ValueError, json.JSONDecodeError, tomllib.TOMLDecodeError):
            changes.append({"path": str(path), "client": candidate.client, "changed": False, "reason": "unsupported_config"})
            continue
        servers_map = _servers_container(data)
        if not isinstance(servers_map, dict):
            changes.append({"path": str(path), "client": candidate.client, "changed": False, "reason": "no_mcp_servers"})
            continue
        route_collisions = _route_segment_collisions(servers_map, selected_servers)
        if route_collisions:
            changes.append({"path": str(path), "client": candidate.client, "changed": False, "reason": "route_name_collision", "skipped": route_collisions})
            continue
        if apply and _config_contains_inline_secret(original.decode("utf-8", errors="replace")):
            skipped = []
            for name, server in servers_map.items():
                server_name = str(name)
                if not isinstance(server, dict) or not _selected(server_name, selected_servers):
                    continue
                if _has_ascii_control(server_name):
                    skipped.append({"server": "[unsafe control characters]", "reason": "unsafe_server_name"})
                    continue
                if server.get("agenticdome_wrapped") is True:
                    skipped.append({"server": _reported_server_name(server_name), "reason": "already_wrapped"})
                    continue
                if _server_transport(server) in {"http", "stdio"}:
                    skipped.append({"server": _reported_server_name(server_name), "reason": "inline_secret_backup_refused"})
            for name in selected_servers:
                if name not in servers_map:
                    skipped.append({"server": _reported_server_name(name), "reason": "not_found"})
            if skipped:
                changes.append({"path": str(path), "client": candidate.client, "changed": False, "skipped": skipped})
                continue
        wrapped_servers: List[str] = []
        skipped: List[Dict[str, str]] = []
        for name, server in list(servers_map.items()):
            server_name = str(name)
            if not isinstance(server, dict) or not _selected(server_name, selected_servers):
                continue
            if _has_ascii_control(server_name):
                skipped.append({"server": "[unsafe control characters]", "reason": "unsafe_server_name"})
                continue
            if server.get("agenticdome_wrapped") is True:
                skipped.append({"server": _reported_server_name(server_name), "reason": "already_wrapped"})
                continue
            transport = _server_transport(server)
            if transport == "http":
                updated = dict(server)
                updated["agenticdome_wrapped"] = True
                updated["agenticdome_original_transport"] = "http"
                updated["agenticdome_original_url_sha256"] = hashlib.sha256(str(server.get("url", server.get("serverUrl", ""))).encode()).hexdigest()
                if "serverUrl" in updated and "url" not in updated:
                    updated["serverUrl"] = _route_url(gateway_url, server_name)
                else:
                    updated["url"] = _route_url(gateway_url, server_name)
                if path.suffix == ".toml":
                    for key in ("bearer_token_env_var",):
                        updated.pop(key, None)
                    for key in ("http_headers", "env_http_headers"):
                        if isinstance(updated.get(key), dict):
                            updated[key] = {k: v for k, v in updated[key].items() if not _is_sensitive_header_name(k)}
                    updated["bearer_token_env_var"] = gateway_token_env
                else:
                    updated["headers"] = _gateway_credential_headers(server, gateway_token_env)
                servers_map[name] = updated
                wrapped_servers.append(server_name)
            elif transport == "stdio":
                updated = _wrapped_stdio_server(root, _manifest_path(root), path, gateway_url, server_name, gateway_token_env)
                updated["agenticdome_wrapped"] = True
                updated["agenticdome_original_transport"] = "stdio"
                updated["agenticdome_original_command_sha256"] = hashlib.sha256(
                    json.dumps(server, sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest()
                servers_map[name] = updated
                wrapped_servers.append(server_name)
            else:
                skipped.append({"server": _reported_server_name(server_name), "reason": "unsupported_transport"})
        for name in selected_servers:
            if name not in servers_map:
                skipped.append({"server": _reported_server_name(name), "reason": "not_found"})
        if not wrapped_servers:
            changes.append({"path": str(path), "client": candidate.client, "changed": False, "skipped": skipped})
            continue
        rendered = _dump_config(path, data)
        diff = "".join(difflib.unified_diff(
            _redacted_text(original.decode("utf-8", errors="replace")).splitlines(True),
            _redacted_text(rendered.decode("utf-8", errors="replace")).splitlines(True),
            fromfile=str(path),
            tofile=str(path) + " (AgenticDome wrapped)",
        ))
        backup_name = hashlib.sha256(str(path).encode()).hexdigest() + ".bak"
        existing = files_by_path.get(str(path))
        if apply:
            _prepare_local_state(root)
            backup_path = backup_root / backup_name
            if backup_path.is_symlink():
                raise ValueError("The MCP wrap backup path is a symlink; refusing to write it")
            if existing is None:
                if backup_path.exists():
                    raise ValueError("The MCP wrap backup path already exists without a manifest entry; refusing to overwrite it")
                backup_path.write_bytes(original)
                try:
                    backup_path.chmod(0o600)
                except OSError:
                    pass
            path.write_bytes(rendered)
            applied_any = True
        files_by_path[str(path)] = {
            "path": str(path),
            "backup": str(backup_root / backup_name),
            "original_sha256": existing.get("original_sha256") if existing else hashlib.sha256(original).hexdigest(),
            "wrapped_sha256": hashlib.sha256(rendered).hexdigest(),
            "servers": sorted(set([
                *(_reported_server_name(str(name)) for name in (existing.get("servers", []) if existing else [])),
                *(_reported_server_name(name) for name in wrapped_servers),
            ])),
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        changes.append({"path": str(path), "client": candidate.client, "changed": True, "servers": [_reported_server_name(name) for name in wrapped_servers], "skipped": skipped, "diff": diff})
    if apply and applied_any:
        manifest["files"] = list(files_by_path.values())
        _save_manifest(root, manifest)
    status = "wrapped" if apply and applied_any else "no_changes" if apply else "diff_only"
    return {
        "schema": WRAP_SCHEMA,
        "status": status,
        "gateway_url": gateway_url,
        "selected_servers": [_reported_server_name(name) for name in selected_servers],
        "changes": changes,
        "manifest": str(_manifest_path(root)),
    }


def unwrap_configs(root: Path, *, configs: Sequence[Path] | None = None, apply: bool = False) -> Dict[str, Any]:
    root = root.resolve()
    explicit_configs = _validate_explicit_config_paths(root, configs) if configs else []
    manifest = _load_manifest(root)
    wanted = {str(path.resolve()) for path in explicit_configs} if explicit_configs else None
    changes: List[Dict[str, Any]] = []
    retained: List[Dict[str, Any]] = []
    restorations: List[Tuple[Path, Path, bytes]] = []
    blocked = False
    restored_count = 0
    for item in _validated_manifest_files(root, manifest):
        path = Path(item["path"])
        if wanted is not None and str(path.resolve()) not in wanted:
            retained.append(item)
            continue
        backup = Path(item["backup"])
        if not backup.exists():
            changes.append({"path": str(path), "restored": False, "reason": "missing_backup"})
            retained.append(item)
            blocked = True
            continue
        current_sha = hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else ""
        if current_sha != item.get("wrapped_sha256"):
            changes.append({"path": str(path), "restored": False, "reason": "changed_since_wrap"})
            retained.append(item)
            blocked = True
            continue
        restored = backup.read_bytes()
        if hashlib.sha256(restored).hexdigest() != item.get("original_sha256"):
            changes.append({"path": str(path), "restored": False, "reason": "backup_hash_mismatch"})
            retained.append(item)
            blocked = True
            continue
        restorations.append((path, backup, restored))
        changes.append({"path": str(path), "restored": True})
    if apply and blocked:
        retained = list(_validated_manifest_files(root, manifest))
        changes = [
            change if change.get("restored") is False else {**change, "restored": False, "reason": "blocked_by_failed_selected_entry"}
            for change in changes
        ]
    elif apply:
        for path, backup, restored in restorations:
            path.write_bytes(restored)
            backup.unlink(missing_ok=True)
            restored_count += 1
    if apply:
        manifest_path = _manifest_path(root)
        if retained or blocked:
            manifest["files"] = retained
            _save_manifest(root, manifest)
        else:
            manifest_path.unlink(missing_ok=True)
    if not apply:
        status = "would_unwrap"
    elif restored_count == 0:
        status = "no_changes"
    elif retained:
        status = "partial_unwrap"
    else:
        status = "unwrapped"
    return {"schema": WRAP_SCHEMA, "status": status, "changes": changes, "manifest": str(_manifest_path(root))}


def _stdio_exec_spec(manifest_path: Path, config_path: str, server_name: str = "", server_sha256: str = "") -> Tuple[str, List[str], Dict[str, str], str | None]:
    if bool(server_name) == bool(server_sha256):
        raise ValueError("Specify exactly one MCP server selector for the stdio shim")
    if server_sha256 and not re.fullmatch(r"[a-f0-9]{64}", server_sha256):
        raise ValueError("The MCP stdio shim server selector is not a valid SHA-256 digest")
    root = _manifest_root(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != WRAP_SCHEMA or not isinstance(manifest.get("files"), list):
        raise ValueError("The MCP wrap manifest is not an AgenticDome manifest")
    wanted_config = str(Path(config_path).expanduser().resolve())
    entry = next((item for item in _validated_manifest_files(root, manifest) if item.get("path") == wanted_config), None)
    if not entry:
        raise SystemExit("AgenticDome MCP shim could not find the wrapped config manifest entry.")
    current_config = Path(entry["path"])
    if not current_config.exists() or hashlib.sha256(current_config.read_bytes()).hexdigest() != entry.get("wrapped_sha256"):
        raise ValueError("The wrapped MCP config changed after AgenticDome created its manifest; unwrap or re-wrap before launching the shim.")
    backup = Path(entry["backup"])
    if not backup.exists() or hashlib.sha256(backup.read_bytes()).hexdigest() != entry.get("original_sha256"):
        raise ValueError("The AgenticDome MCP wrap backup is missing or does not match its manifest hash.")
    data = _load_config(backup)
    servers = _servers_container(data) or {}
    if server_sha256:
        matches = [(name, server) for name, server in servers.items() if hashlib.sha256(str(name).encode()).hexdigest() == server_sha256]
        if len(matches) != 1:
            raise SystemExit("AgenticDome MCP shim could not find the original stdio server.")
        server_name, original = matches[0]
    else:
        original = servers.get(server_name)
    if not isinstance(original, dict) or not isinstance(original.get("command"), str):
        raise SystemExit("AgenticDome MCP shim could not find the original stdio command.")
    command = original["command"]
    command_args = [str(arg) for arg in original.get("args", []) if isinstance(arg, (str, int, float))]
    env = os.environ.copy()
    original_env = original.get("env")
    if isinstance(original_env, dict):
        for key, value in original_env.items():
            if isinstance(key, str) and isinstance(value, (str, int, float, bool)):
                env[key] = str(value)
    cwd = original.get("cwd") if isinstance(original.get("cwd"), str) and original.get("cwd") else None
    return command, [command, *command_args], env, cwd


def _stdio_gateway_spec(
    manifest_path: Path,
    config_path: str,
    gateway_url: str,
    server_name: str = "",
    server_sha256: str = "",
) -> Tuple[str, str | None, str]:
    command, _argv, _env, cwd = _stdio_exec_spec(manifest_path, config_path, server_name, server_sha256)
    if not command:
        raise ValueError("The MCP stdio Gateway shim could not load the original stdio command.")
    return _validated_gateway_base(gateway_url), cwd, command


def _read_stdio_frame(source: Any, first_line: bytes | None = None) -> bytes:
    headers: Dict[str, str] = {}
    header_bytes = 0
    while True:
        if first_line is not None:
            line, first_line = first_line, None
        else:
            line = source.readline()
        if line == b"":
            return b""
        header_bytes += len(line)
        if header_bytes > MCP_STDIO_MAX_HEADER_BYTES:
            raise ValueError("MCP stdio frame headers exceed the local AgenticDome header limit")
        if line in {b"\r\n", b"\n"}:
            break
        name, sep, value = line.decode("ascii", errors="replace").partition(":")
        if not sep:
            raise ValueError("Invalid MCP stdio frame header")
        header_name = name.strip().lower()
        if header_name == "content-length" and header_name in headers:
            raise ValueError("Duplicate MCP stdio Content-Length header")
        headers[header_name] = value.strip()
    try:
        length = int(headers.get("content-length", "0"))
    except ValueError as exc:
        raise ValueError("Invalid MCP stdio frame length") from exc
    if length <= 0:
        raise ValueError("Invalid MCP stdio frame length")
    if length > MCP_STDIO_MAX_FRAME_BYTES:
        raise ValueError("MCP stdio frame exceeds the local AgenticDome frame limit")
    payload = source.read(length)
    if len(payload) != length:
        raise ValueError("Incomplete MCP stdio frame payload")
    return payload


def _write_stdio_frame(sink: Any, payload: bytes) -> None:
    sink.write(f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload)
    sink.flush()


def _read_stdio_message(source: Any) -> Tuple[bytes, str]:
    """Read one MCP stdio message and report its framing.

    The MCP stdio transport is newline-delimited JSON (Claude Desktop, Cursor, VS Code).
    Older clients use LSP-style Content-Length frames; both are accepted.
    """
    while True:
        line = source.readline(MCP_STDIO_MAX_FRAME_BYTES + 1)
        if line == b"":
            return b"", "ndjson"
        if len(line) > MCP_STDIO_MAX_FRAME_BYTES:
            raise ValueError("MCP stdio message exceeds the local AgenticDome frame limit")
        stripped = line.strip()
        if not stripped:
            continue
        if stripped[:1] in {b"{", b"["}:
            return stripped, "ndjson"
        return _read_stdio_frame(source, first_line=line), "content-length"


def _write_stdio_message(sink: Any, payload: bytes, framing: str) -> None:
    if framing != "ndjson":
        _write_stdio_frame(sink, payload)
        return
    try:
        line = json.dumps(json.loads(payload.decode("utf-8")), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except (UnicodeDecodeError, json.JSONDecodeError):
        line = b" ".join(payload.split())
    sink.write(line + b"\n")
    sink.flush()


def _gateway_token_allowed_over(gateway_url: str) -> bool:
    parsed = urlsplit(gateway_url)
    if parsed.scheme == "https":
        return True
    host = (parsed.hostname or "").lower()
    try:
        address = ipaddress.ip_address(host)
        return address.is_loopback or address.is_private
    except ValueError:
        pass
    return "." not in host or host.endswith((".internal", ".local", ".localhost"))


def _stdio_gateway_token(token_env: str, gateway_url: str) -> str:
    """Read the Gateway credential from NAME, or from the file named by NAME_FILE.

    Desktop apps often start without the shell environment, so the _FILE form lets a
    config point at a private token file without the token itself being written there.
    """
    token_env = _validated_gateway_token_env(token_env)
    token = os.environ.get(token_env, "").strip()
    token_file = os.environ.get(token_env + "_FILE", "").strip()
    if not token and token_file:
        try:
            token = Path(token_file).expanduser().read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ValueError(f"AgenticDome could not read the Gateway credential file named by {token_env}_FILE") from exc
    if not token:
        return ""
    if _has_whitespace_or_control(token) or len(token) > 16384:
        raise ValueError(f"The Gateway credential in {token_env} is not a single bearer token")
    if not _gateway_token_allowed_over(gateway_url):
        raise ValueError("AgenticDome sends the Gateway credential only over HTTPS or to a private/loopback Gateway address")
    return token


def _stdio_gateway_error(payload: bytes, status: int, body: bytes) -> bytes:
    """A JSON-RPC error for the client when the Gateway refuses a request, or b"" for notifications."""
    try:
        request = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return b""
    if not isinstance(request, dict) or "id" not in request:
        return b""
    try:
        reply = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        reply = None
    if isinstance(reply, dict) and isinstance(reply.get("error"), dict):
        error = reply["error"]
    else:
        detail = reply.get("detail") or reply.get("message") if isinstance(reply, dict) else ""
        message = f"AgenticDome Gateway refused the request (HTTP {status})"
        if isinstance(detail, str) and detail:
            message += ": " + _redacted_text(detail)[:300]
        error = {"code": -32001, "message": message}
    return json.dumps({"jsonrpc": "2.0", "id": request.get("id"), "error": error}, separators=(",", ":")).encode("utf-8")


def _stdio_gateway_headers(payload: bytes, state: Dict[str, str], token: str = "") -> Dict[str, str]:
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    protocol_version = state.get("mcp-protocol-version", "")
    session_id = state.get("mcp-session-id", "")
    try:
        request = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        request = {}
    if isinstance(request, dict):
        params = request.get("params")
        if isinstance(params, dict):
            requested = params.get("protocolVersion")
            if request.get("method") == "initialize" and isinstance(requested, str) and requested:
                protocol_version = requested
            meta = params.get("_meta")
            if isinstance(meta, dict):
                current = meta.get("modelcontextprotocol.io/protocolVersion")
                if isinstance(current, str) and current:
                    protocol_version = current
    if protocol_version:
        state["mcp-protocol-version"] = protocol_version
        headers["mcp-protocol-version"] = protocol_version
    if session_id:
        headers["mcp-session-id"] = session_id
    return headers


def _stdio_gateway_record_response_headers(headers: Any, state: Dict[str, str]) -> None:
    session_id = headers.get("mcp-session-id")
    if session_id:
        state["mcp-session-id"] = session_id
    protocol_version = headers.get("mcp-protocol-version")
    if protocol_version:
        state["mcp-protocol-version"] = protocol_version


def _direct_gateway_session() -> requests.Session:
    session = requests.Session()
    session.trust_env = False
    return session


def stdio_gateway_shim(argv: Sequence[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Bridge a local MCP stdio client through an AgenticDome Gateway route.")
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--gateway-url", required=True)
    selector = parser.add_mutually_exclusive_group(required=True)
    selector.add_argument("--server")
    selector.add_argument("--server-sha256")
    parser.add_argument("--gateway-token-env", default=DEFAULT_GATEWAY_TOKEN_ENV)
    args = parser.parse_args(argv)
    try:
        gateway_url, cwd, _command = _stdio_gateway_spec(
            Path(args.manifest),
            args.config,
            args.gateway_url,
            args.server or "",
            args.server_sha256 or "",
        )
        token = _stdio_gateway_token(args.gateway_token_env, gateway_url)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    if cwd:
        os.chdir(cwd)
    return _stdio_gateway_loop(sys.stdin.buffer, sys.stdout.buffer, _direct_gateway_session(), gateway_url, token)


def _stdio_gateway_loop(source: Any, sink: Any, session: Any, gateway_url: str, token: str = "") -> int:
    state: Dict[str, str] = {}
    while True:
        payload, framing = _read_stdio_message(source)
        if not payload:
            return 0
        response = session.post(gateway_url, data=payload, headers=_stdio_gateway_headers(payload, state, token), timeout=(5, 60), allow_redirects=False)
        if 300 <= response.status_code < 400:
            raise SystemExit("AgenticDome MCP Gateway refused an upstream redirect")
        if response.status_code >= 400:
            error = _stdio_gateway_error(payload, response.status_code, response.content or b"")
            if error:
                _write_stdio_message(sink, error, framing)
            continue
        _stdio_gateway_record_response_headers(response.headers, state)
        if response.content:
            _write_stdio_message(sink, response.content, framing)


def stdio_shim(argv: Sequence[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run an MCP stdio server through an AgenticDome local wrapper manifest.")
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--config", required=True)
    selector = parser.add_mutually_exclusive_group(required=True)
    selector.add_argument("--server")
    selector.add_argument("--server-sha256")
    args = parser.parse_args(argv)
    try:
        command, command_args, env, cwd = _stdio_exec_spec(Path(args.manifest), args.config, args.server or "", args.server_sha256 or "")
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    if cwd:
        os.chdir(cwd)
    os.execvpe(command, command_args, env)
    return 127


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(argv or sys.argv[1:])
    if argv and argv[0] == "stdio-gateway-shim":
        return stdio_gateway_shim(argv[1:])
    if argv and argv[0] == "stdio-shim":
        return stdio_shim(argv[1:])
    raise SystemExit("Use the agenticdome mcp wrap or unwrap command.")


if __name__ == "__main__":
    raise SystemExit(main())

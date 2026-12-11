"""Local coding-assistant tools for AgenticDome onboarding.

The module intentionally keeps the transport small and local. Editors and
coding agents can call the same functions directly, or invoke the CLI JSON
dispatcher. Mutating operations reuse the guided integration apply path, which
creates a local review branch and never pushes, commits or merges.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.resources
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, TextIO

from . import onboarding_cli


TOOL_NAMES = (
    "inspect_workload",
    "get_integration_plan",
    "apply_plan_to_review_branch",
    "run_verification",
    "prove_canary",
    "run_ci_dry_run",
    "export_integration_report",
    "write_ci_templates",
)

MCP_SERVER_INFO = {
    "name": "agenticdome-coding-assistant",
    "version": "0.1.0",
}

MCP_PROTOCOL_VERSION = "2024-11-05"
MCP_INSTRUCTION_URI_PREFIX = "agenticdome://assistant-instructions/"

TOOL_INPUT_SCHEMAS: Dict[str, Dict[str, Any]] = {
    "inspect_workload": {"type": "object", "additionalProperties": False, "properties": {}},
    "get_integration_plan": {"type": "object", "additionalProperties": False, "properties": {}},
    "apply_plan_to_review_branch": {
        "type": "object",
        "additionalProperties": False,
        "properties": {"approval_code": {"type": "string"}},
    },
    "run_verification": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "live": {"type": "boolean"},
            "run_tests": {"type": "boolean"},
            "output": {"type": "string"},
        },
    },
    "prove_canary": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "output": {"type": "string"},
            "framework_path": {"type": "string"},
        },
    },
    "run_ci_dry_run": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "output": {"type": "string"},
            "run_tests": {"type": "boolean"},
            "report": {"type": "string"},
            "include_canary_proof": {"type": "boolean"},
            "canary_output": {"type": "string"},
        },
    },
    "export_integration_report": {
        "type": "object",
        "additionalProperties": False,
        "properties": {"output": {"type": "string"}},
    },
    "write_ci_templates": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "github": {"type": "string"},
            "gitlab": {"type": "string"},
            "instructions_dir": {"type": "string"},
        },
    },
}

INTERCEPTION_CATEGORIES = (
    "Prompt ingress",
    "Tool/function execution",
    "MCP forwarding",
    "Delegation sender",
    "Delegation receiver",
    "Retrieval/memory",
    "Output/stream egress",
    "Other platform hook",
)

ASSISTANT_INSTRUCTIONS = {
    "codex": """# AgenticDome coding-assistant instructions

Use the local AgenticDome MCP server or `agenticdome coding-assistant` command
for this workload. Run `inspect_workload`, then `get_integration_plan`, before
editing. Apply source changes only through `apply_plan_to_review_branch`; it
must create a local `agenticdome/*` review branch. Then run
`run_verification`, `prove_canary`, `write_ci_templates`,
`run_ci_dry_run`, and `export_integration_report` so reviewers get the
importable evidence bundle and keyless OIDC CI preview. Never add
AgenticDome API keys to CI; use OIDC federation. Do not push, merge, deploy,
read `.env` files or print credentials.
""",
    "claude-code": """# AgenticDome coding-assistant instructions

Protect this workload with AgenticDome by using the local MCP server or
`agenticdome coding-assistant` tool contract: `inspect_workload`,
`get_integration_plan`, `apply_plan_to_review_branch`, `run_verification`,
`prove_canary`, `write_ci_templates`, `run_ci_dry_run`, and
`export_integration_report`. Keep all edits on a local `agenticdome/*` review
branch, and use the CI templates' OIDC federation path instead of AgenticDome
API keys. Never push, merge, deploy, read `.env` files or include credentials
in prompts, logs or reports.
""",
    "cursor": """# AgenticDome coding-assistant instructions

Call the AgenticDome local MCP server or `agenticdome coding-assistant` from
the repository root. Use `inspect_workload`, `get_integration_plan`,
`apply_plan_to_review_branch`, `run_verification`, `prove_canary`,
`write_ci_templates`, `run_ci_dry_run`, and `export_integration_report` in that
order. Treat all generated changes as a review proposal on a local
`agenticdome/*` branch. CI setup must use OIDC federation, not AgenticDome API
keys. Do not commit, push, merge, deploy, read `.env` files or print
credentials.
""",
    "copilot": """# AgenticDome coding-assistant instructions

Use AgenticDome's local MCP server or `agenticdome coding-assistant` commands:
`inspect_workload`, `get_integration_plan`, `apply_plan_to_review_branch`,
`run_verification`, `prove_canary`, `write_ci_templates`, `run_ci_dry_run`, and
`export_integration_report`. Apply source edits only through
`apply_plan_to_review_branch` on a local `agenticdome/*` review branch. CI setup
must use OIDC federation, not AgenticDome API keys. Do not upload source,
secrets or credentials; do not edit production configuration, do not read
`.env` files, and do not push, merge or deploy branches.
""",
}


def _load_packaged_template(name: str) -> str:
    return (
        importlib.resources.files("agenticdome_sdk")
        .joinpath("ci_templates")
        .joinpath(name)
        .read_text(encoding="utf-8")
    )


GITHUB_ACTION_TEMPLATE = _load_packaged_template("github-agenticdome-integration.yml")
GITLAB_CI_TEMPLATE = _load_packaged_template("gitlab-agenticdome-integration.yml")
CI_WORKLOAD_PATH_PLACEHOLDER = "__AGENTICDOME_WORKLOAD_PATH__"


CI_OIDC_ENV_KEYS = {
    "github_actions": ("ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
    "gitlab_ci": ("AGENTICDOME_OIDC",),
}
CI_TEMPLATE_GENERATED_MARKER = "AgenticDome generated CI template: agenticdome.ci-template.v1"

SAFE_CANARY_FRAMEWORK_PATH = re.compile(r"[A-Za-z0-9_.:-]{1,160}\Z")
SAFE_CI_WORKLOAD_PATH = re.compile(r"(?:\.|[A-Za-z0-9._@+/-]{1,240})\Z")
SAFE_MCP_TOOL_NAME = re.compile(r"[A-Za-z0-9_:-]{1,80}\Z")
SAFE_MCP_PROMPT_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")

LEGACY_SECRET_ENV_KEYS = (
    "AGENTICDOME_API_KEY",
    "AGENTICDOME_RUNTIME_API_KEY",
    "AGENTICDOME_TOKEN",
)

CI_UPLOAD_ARTIFACT_ORDER = (
    "inspection",
    "integration_plan",
    "preview_patch",
    "verification",
    "canary_proof",
    "report_manifest",
    "summary",
    "summary_markdown",
    "ci_manifest",
    "report",
)

GENERATED_ARTIFACT_SECRET_VALUE_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\b(?:sk|rk|ad)_[A-Za-z0-9][A-Za-z0-9_-]{24,}\b"),
    re.compile(r"(?i)\b(?:api[_-]?key|token|secret)\s*[:=]\s*['\"]?[A-Za-z0-9_./+=-]{16,}"),
)

MCP_STDIO_MAX_LINE_BYTES = 1024 * 1024
MCP_STDIO_MAX_BATCH_REQUESTS = 32
MCP_STDIO_DEFAULT_MAX_REQUESTS = 1024
MCP_STDIO_DEFAULT_MAX_ERRORS = 64


def _json_ready(value: Any) -> Any:
    json.dumps(value, sort_keys=True)
    return value


def _json_rpc_request_id(request: Mapping[str, Any]) -> Any:
    request_id = request.get("id")
    if request_id is None or isinstance(request_id, str):
        return request_id
    if isinstance(request_id, bool) or not isinstance(request_id, (int, float)):
        raise RuntimeError("JSON-RPC request id must be a string, number or null.")
    if isinstance(request_id, float) and not math.isfinite(request_id):
        raise RuntimeError("JSON-RPC request id must be a finite number.")
    return request_id


def _reject_json_constant(value: str) -> None:
    raise ValueError("JSON-RPC request must use standard JSON; non-finite number is not allowed: " + value)


def _json_rpc_method(request: Mapping[str, Any]) -> str:
    if request.get("jsonrpc") != "2.0":
        raise RuntimeError("JSON-RPC request must declare jsonrpc 2.0.")
    method = request.get("method")
    if not isinstance(method, str) or not method:
        raise RuntimeError("JSON-RPC request method must be a non-empty string.")
    return method


def _validate_tool_arguments(name: str, arguments: Mapping[str, Any]) -> Dict[str, Any]:
    schema = TOOL_INPUT_SCHEMAS.get(name)
    if schema is None:
        raise RuntimeError("Unknown AgenticDome coding-assistant tool.")
    allowed = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    unexpected = sorted(set(arguments) - set(allowed))
    if unexpected:
        raise RuntimeError(
            "Unsupported argument for " + name + ": " + unexpected[0]
            if len(unexpected) == 1
            else "Unsupported arguments for " + name + ": " + ", ".join(unexpected)
        )
    validated: Dict[str, Any] = {}
    type_checks = {
        "string": str,
        "boolean": bool,
    }
    for key, value in arguments.items():
        expected = allowed.get(key)
        expected_type = expected.get("type") if isinstance(expected, dict) else None
        python_type = type_checks.get(str(expected_type))
        if python_type is not None and not isinstance(value, python_type):
            raise RuntimeError(f"Argument {key} for {name} must be {expected_type}.")
        validated[key] = value
    return validated


def _normalise_tool_arguments(name: str, arguments: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    if arguments is None:
        return {}
    if not isinstance(arguments, Mapping):
        raise RuntimeError("Arguments for " + name + " must be a JSON object.")
    return _validate_tool_arguments(name, arguments)


def _mcp_stdio_max_requests(env: Optional[Mapping[str, str]] = None) -> int:
    environment = env if env is not None else os.environ
    raw = environment.get("AGENTICDOME_MCP_MAX_REQUESTS")
    if raw is None or raw.strip() == "":
        return MCP_STDIO_DEFAULT_MAX_REQUESTS
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError("AGENTICDOME_MCP_MAX_REQUESTS must be a positive integer.") from exc
    if value < 1:
        raise RuntimeError("AGENTICDOME_MCP_MAX_REQUESTS must be a positive integer.")
    return value


def _mcp_stdio_max_errors(env: Optional[Mapping[str, str]] = None) -> int:
    environment = env if env is not None else os.environ
    raw = environment.get("AGENTICDOME_MCP_MAX_ERRORS")
    if raw is None or raw.strip() == "":
        return MCP_STDIO_DEFAULT_MAX_ERRORS
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError("AGENTICDOME_MCP_MAX_ERRORS must be a positive integer.") from exc
    if value < 1:
        raise RuntimeError("AGENTICDOME_MCP_MAX_ERRORS must be a positive integer.")
    return value


def _mcp_stdio_request_count(payload: Any) -> int:
    if isinstance(payload, list):
        return len(payload)
    return 1


def _mcp_stdio_error_response(message: str, payload: Any = None) -> Dict[str, Any]:
    request_id = None
    if isinstance(payload, Mapping):
        try:
            request_id = _json_rpc_request_id(payload)
        except Exception:
            request_id = None
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": -32000, "message": message},
    }


def _mcp_stdio_response_error_count(response: Any) -> int:
    if isinstance(response, list):
        return sum(_mcp_stdio_response_error_count(item) for item in response)
    if isinstance(response, Mapping) and isinstance(response.get("error"), Mapping):
        return 1
    result = response.get("result") if isinstance(response, Mapping) else None
    if isinstance(result, Mapping) and result.get("isError") is True:
        return 1
    return 0


def parse_cli_arguments(name: str, raw: Optional[str], *, output: Optional[str] = None) -> Dict[str, Any]:
    if raw:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError("Arguments for " + name + " must be a valid JSON object.") from exc
    else:
        parsed = {}
    if output:
        if not isinstance(parsed, Mapping):
            raise RuntimeError("Arguments for " + name + " must be a JSON object.")
        parsed = {**parsed, "output": output}
    return _normalise_tool_arguments(name, parsed)


def _ci_federation_status(env: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    environment = env if env is not None else os.environ
    provider = "local"
    if "GITHUB_ACTIONS" in environment:
        provider = "github_actions"
    elif "GITLAB_CI" in environment:
        provider = "gitlab_ci"
    elif "CI" in environment:
        provider = "unknown_ci"

    expected = CI_OIDC_ENV_KEYS.get(provider, ())
    oidc_available = bool(expected) and all(bool(environment.get(key)) for key in expected)
    legacy_secret_present = any(key in environment for key in LEGACY_SECRET_ENV_KEYS)
    if provider == "local":
        status = "not_applicable"
    elif oidc_available and not legacy_secret_present:
        status = "ready"
    else:
        status = "needs_attention"
    return {
        "provider": provider,
        "oidc_available": oidc_available,
        "legacy_secret_env_present": legacy_secret_present,
        "status": status,
        "stage2_contract": "provisional",
        "secret_values_read": False,
    }


def _safe_relative_output(
    root: Path,
    output: str,
    *,
    allowed_roots: tuple[str, ...] = (),
    allowed_files: tuple[str, ...] = (),
) -> Path:
    root_resolved = root.resolve()
    requested = Path(output)
    target = requested if requested.is_absolute() else root_resolved / requested
    target_lexical = Path(os.path.abspath(str(target)))
    if not target_lexical.is_relative_to(root_resolved):
        raise RuntimeError("Output path must be a regular file inside this workload.")
    relative = target_lexical.relative_to(root_resolved)
    if not relative.parts:
        raise RuntimeError("Output path must name a file inside this workload.")
    first = relative.parts[0]
    if allowed_roots or allowed_files:
        if first not in allowed_roots and str(relative) not in allowed_files:
            raise RuntimeError("Output path must be an AgenticDome artifact path, not workload source.")
    current = root_resolved
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise RuntimeError("Output path must not use symlinked files or directories.")
    return target_lexical


def _safe_agenticdome_artifact_output(root: Path, output: str) -> Path:
    return _safe_relative_output(
        root,
        output,
        allowed_roots=(".agenticdome",),
        allowed_files=("AgenticDome_Integration.md", "agenticdome-inspection.json"),
    )


def _safe_agenticdome_artifact_relative(root: Path, output: str) -> str:
    target = _safe_agenticdome_artifact_output(root, output)
    if target.exists() and not target.is_file():
        raise RuntimeError("Output path must be a regular file inside this workload.")
    return str(target.relative_to(root.resolve()))


def _safe_integration_report_output(root: Path, output: str) -> Path:
    target = _safe_relative_output(root, output)
    if target.name != "AgenticDome_Integration.md" or target.relative_to(root.resolve()).parts != ("AgenticDome_Integration.md",):
        raise RuntimeError("Integration report output must be AgenticDome_Integration.md at the workload root.")
    if target.exists() and not target.is_file():
        raise RuntimeError("Integration report output must be a regular file inside this workload.")
    return target


def _assert_integration_report_overwrite_safe(root: Path, target: Path) -> None:
    if not target.exists():
        return
    if target.is_symlink() or not target.is_file():
        raise RuntimeError("Integration report output must be a regular file inside this workload.")
    manifest_target = _safe_agenticdome_artifact_output(root, ".agenticdome/report-manifest.json")
    if manifest_target.is_symlink() or not manifest_target.is_file():
        raise RuntimeError(
            "Integration report output already exists and is not backed by an AgenticDome report manifest; "
            "review or move the existing file first."
        )
    try:
        manifest = json.loads(manifest_target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(
            "Integration report manifest is unreadable; review or move the existing report first."
        ) from exc
    expected_digest = hashlib.sha256(target.read_bytes()).hexdigest()
    if (
        not isinstance(manifest, Mapping)
        or manifest.get("schema") != "agenticdome.integration-report-manifest.v1"
        or manifest.get("report") != "AgenticDome_Integration.md"
        or manifest.get("report_sha256") != expected_digest
        or manifest.get("report_bytes") != target.stat().st_size
    ):
        raise RuntimeError(
            "Integration report output already exists but its AgenticDome manifest does not match; "
            "review or move the existing file first."
        )


def _assert_distinct_artifact_paths(paths: Mapping[str, Path]) -> None:
    seen: Dict[Path, str] = {}
    for name, path in paths.items():
        prior = seen.get(path)
        if prior is not None:
            raise RuntimeError(f"CI dry-run artifact paths must be distinct: {prior} and {name} both target {path}")
        seen[path] = name


def _snapshot_artifact_paths(paths: Mapping[str, Path]) -> Dict[Path, tuple[str, Optional[bytes], Optional[int]]]:
    snapshots: Dict[Path, tuple[str, Optional[bytes], Optional[int]]] = {}
    for path in paths.values():
        if path in snapshots:
            continue
        if path.is_file() and not path.is_symlink():
            stat = path.stat()
            snapshots[path] = ("file", path.read_bytes(), stat.st_mode & 0o777)
        elif path.exists() or path.is_symlink():
            snapshots[path] = ("other", None, None)
        else:
            snapshots[path] = ("missing", None, None)
    return snapshots


def _restore_artifact_paths(snapshots: Mapping[Path, tuple[str, Optional[bytes], Optional[int]]]) -> None:
    for path, (state, content, mode) in snapshots.items():
        if state == "missing":
            if path.is_symlink() or (path.exists() and not path.is_dir()):
                path.unlink()
            elif path.is_dir():
                try:
                    path.rmdir()
                except OSError:
                    pass
            continue
        if state == "other":
            continue
        if path.is_symlink() or (path.exists() and not path.is_dir()):
            path.unlink()
        elif path.is_dir():
            try:
                path.rmdir()
            except OSError:
                pass
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content or b"")
        os.chmod(path, mode if mode is not None else 0o600)


def _snapshot_missing_artifact_dirs(root: Path, paths: Mapping[str, Path]) -> list[Path]:
    root_resolved = root.resolve()
    missing: set[Path] = set()
    for path in paths.values():
        current = path.parent
        while current != root_resolved and current.is_relative_to(root_resolved):
            if current.exists():
                break
            missing.add(current)
            current = current.parent
    return sorted(missing, key=lambda item: len(item.parts), reverse=True)


def _remove_empty_artifact_dirs(paths: list[Path]) -> None:
    for path in paths:
        try:
            path.rmdir()
        except FileNotFoundError:
            continue
        except OSError:
            continue


def _assert_distinct_ci_template_paths(paths: Mapping[str, Path], git_root: Path) -> None:
    seen: Dict[Path, str] = {}
    for provider, path in paths.items():
        prior = seen.get(path)
        if prior is not None:
            relative = path.relative_to(git_root.resolve())
            raise RuntimeError(f"CI template paths must be distinct: {prior} and {provider} both target {relative}")
        seen[path] = provider


def _assert_generated_file_overwrite_safe(path: Path, *, marker: str, label: str) -> None:
    if not path.exists():
        return
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"{label} target must be a regular file.")
    try:
        existing = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise RuntimeError(f"{label} target already exists and is not an AgenticDome-generated text file.") from exc
    if marker not in existing:
        raise RuntimeError(
            f"{label} target already exists and is not AgenticDome-generated; "
            "choose a different path or review the existing file first."
        )


def _assert_ci_summary_overwrite_safe(path: Path, *, kind: str) -> None:
    if not path.exists():
        return
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"CI dry-run {kind} summary target must be a regular file.")
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise RuntimeError(
            f"CI dry-run {kind} summary target already exists and is not an AgenticDome-generated text file."
        ) from exc
    if kind == "markdown":
        if "AgenticDome integration preview completed." not in text:
            raise RuntimeError(
                "CI dry-run markdown summary target already exists and is not AgenticDome-generated; "
                "choose a different path or review the existing file first."
            )
        return
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            "CI dry-run JSON summary target already exists and is not AgenticDome-generated; "
            "choose a different path or review the existing file first."
        ) from exc
    artifacts = payload.get("artifacts") if isinstance(payload, Mapping) else None
    if (
        not isinstance(payload, Mapping)
        or payload.get("source_upload") is not False
        or payload.get("automatic_push") is not False
        or payload.get("automatic_merge") is not False
        or payload.get("automatic_commit") is not False
        or payload.get("automatic_deploy") is not False
        or payload.get("deployment") is not False
        or not isinstance(artifacts, Mapping)
        or "summary" not in artifacts
        or "summary_markdown" not in artifacts
    ):
        raise RuntimeError(
            "CI dry-run JSON summary target already exists and is not AgenticDome-generated; "
            "choose a different path or review the existing file first."
        )


def _assert_ci_dry_run_manifest_overwrite_safe(path: Path) -> None:
    if not path.exists():
        return
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("CI dry-run manifest target must be a regular file.")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(
            "CI dry-run manifest target already exists and is not an AgenticDome-generated manifest."
        ) from exc
    if not isinstance(payload, Mapping) or payload.get("schema") != "agenticdome.ci-dry-run-manifest.v1":
        raise RuntimeError(
            "CI dry-run manifest target already exists and is not an AgenticDome-generated manifest."
        )


def _assert_ci_upload_artifacts_overwrite_safe(path: Path) -> None:
    if not path.exists():
        return
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("CI dry-run upload artifact list target must be a regular file.")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise RuntimeError(
            "CI dry-run upload artifact list target already exists and is not AgenticDome-generated text."
        ) from exc
    if not lines or any(not line or line.startswith("/") or ".." in Path(line).parts for line in lines):
        raise RuntimeError(
            "CI dry-run upload artifact list target already exists and is not AgenticDome-generated; "
            "choose a different path or review the existing file first."
        )
    if ".agenticdome/ci-dry-run-manifest.json" not in lines or "AgenticDome_Integration.md" not in lines:
        raise RuntimeError(
            "CI dry-run upload artifact list target already exists and is not AgenticDome-generated; "
            "choose a different path or review the existing file first."
        )


def _assert_artifact_result_path(root: Path, name: str, result_path: Any, expected: Path) -> str:
    if not isinstance(result_path, str) or not result_path:
        raise RuntimeError(f"CI dry-run {name} artifact did not report its output path.")
    actual = _safe_agenticdome_artifact_output(root, result_path)
    if actual != expected:
        raise RuntimeError(
            f"CI dry-run {name} artifact path changed after preflight validation: "
            f"expected {expected.relative_to(root.resolve())}, got {actual.relative_to(root.resolve())}"
        )
    return str(actual.relative_to(root.resolve()))


def _safe_repo_ci_output(git_root: Path, output: str, *, provider: str) -> Path:
    requested = Path(output)
    target = requested if requested.is_absolute() else git_root.resolve() / requested
    target_lexical = Path(os.path.abspath(str(target)))
    git_root_resolved = git_root.resolve()
    if not target_lexical.is_relative_to(git_root_resolved):
        raise RuntimeError("CI template path must stay inside the local Git working tree.")
    relative = target_lexical.relative_to(git_root_resolved)
    if provider == "github":
        valid = (
            len(relative.parts) == 3
            and relative.parts[0] == ".github"
            and relative.parts[1] == "workflows"
            and relative.suffix in {".yml", ".yaml"}
        )
        if not valid:
            raise RuntimeError("GitHub CI template path must be under .github/workflows as a direct .yml or .yaml file.")
    elif provider == "gitlab":
        valid = (
            len(relative.parts) >= 2
            and relative.parts[0] == ".gitlab"
            and relative.suffix in {".yml", ".yaml"}
        )
        if not valid:
            raise RuntimeError("GitLab CI template path must be under .gitlab and end in .yml or .yaml.")
    else:
        raise RuntimeError("Unknown CI template provider.")
    current = git_root_resolved
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise RuntimeError("CI template path must not use symlinked files or directories.")
    if target_lexical.exists() and not target_lexical.is_file():
        raise RuntimeError("CI template path must name a regular file.")
    return target_lexical


def _ci_workload_path(root: Path, git_root: Path) -> str:
    try:
        relative = root.resolve().relative_to(git_root.resolve())
    except ValueError as exc:
        raise RuntimeError("Workload root must be inside the local Git working tree.") from exc
    label = relative.as_posix() or "."
    _assert_safe_ci_workload_path_label(label)
    return label


def _assert_safe_ci_workload_path_label(label: str) -> None:
    if (
        not isinstance(label, str)
        or label.startswith("/")
        or label.startswith("../")
        or "/../" in label
        or label.endswith("/..")
        or label in {"", ".."}
    ):
        raise RuntimeError("Workload path for CI must stay inside the local Git working tree.")
    if not SAFE_CI_WORKLOAD_PATH.fullmatch(label):
        raise RuntimeError("Workload path for CI must use only safe repository-relative path characters.")


def _render_ci_template(template: str, workload_path: str) -> str:
    if CI_WORKLOAD_PATH_PLACEHOLDER not in template:
        raise RuntimeError("Packaged CI template is missing the workload path placeholder.")
    return template.replace(CI_WORKLOAD_PATH_PLACEHOLDER, workload_path)


def _assert_ci_template_identity_contract(provider: str, content: str) -> None:
    shared_required = [
        CI_TEMPLATE_GENERATED_MARKER,
        "coding-assistant run_ci_dry_run",
        "Remove it and use OIDC federation",
        "do not add AgenticDome API keys",
    ]
    missing = [item for item in shared_required if item not in content]
    missing.extend(name for name in LEGACY_SECRET_ENV_KEYS if name not in content)
    if provider == "github":
        missing.extend(
            item
            for item in (
                "id-token: write",
                "ACTIONS_ID_TOKEN_REQUEST_URL",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            )
            if item not in content
        )
    elif provider == "gitlab":
        missing.extend(
            item
            for item in (
                "id_tokens:",
                "AGENTICDOME_OIDC:",
                "aud: agenticdome-workload",
            )
            if item not in content
        )
    else:
        raise RuntimeError("Unknown CI template provider: " + provider)
    if missing:
        raise RuntimeError(
            "AgenticDome "
            + provider
            + " CI template does not preserve the OIDC/keyless identity contract: "
            + ", ".join(sorted(set(missing)))
        )


def _with_coding_assistant_plan_contract(plan: Mapping[str, Any], *, source: str) -> Dict[str, Any]:
    if not isinstance(plan, Mapping) or plan.get("schema") != "agenticdome.integration-plan.v1":
        raise RuntimeError(source + " is not an AgenticDome integration plan.")
    existing = plan.get("coding_assistant")
    if isinstance(existing, Mapping) and (
        existing.get("source_upload") is not False
        or existing.get("edits_require_apply_plan_to_review_branch") is not True
    ):
        raise RuntimeError(source + " does not preserve the coding-assistant review-branch contract.")
    plan_copy = dict(plan)
    plan_copy["coding_assistant"] = {
        "source_upload": False,
        "edits_require_apply_plan_to_review_branch": True,
        "dependency_contracts": "Stage 1/2/4/6 contracts are consumed as installed in this SDK build.",
    }
    return plan_copy


def _load_cached_plan(root: Path) -> Optional[Dict[str, Any]]:
    plan_path = _safe_agenticdome_artifact_output(root, ".agenticdome/integration-plan.json")
    if not plan_path.is_file():
        return None
    try:
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("Cached .agenticdome/integration-plan.json is not readable JSON.") from exc
    return _with_coding_assistant_plan_contract(
        plan,
        source="Cached .agenticdome/integration-plan.json",
    )


def _git(root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        ["git", *args],
        cwd=root,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if check and completed.returncode != 0:
        raise RuntimeError((completed.stderr or completed.stdout or "git command failed").strip())
    return completed


def _git_status_entries(git_root: Path) -> Dict[str, str]:
    completed = _git(git_root, "status", "--porcelain=v1", "-z", "--untracked-files=all")
    entries: Dict[str, str] = {}
    parts = completed.stdout.split("\0")
    index = 0
    while index < len(parts):
        item = parts[index]
        index += 1
        if not item:
            continue
        status = item[:2]
        path = item[3:]
        if not path:
            continue
        entries[path] = status
        if status and status[0] in {"R", "C"} and index < len(parts):
            original = parts[index]
            index += 1
            if original:
                entries[original] = status
    return entries


def _ci_dry_run_artifact_prefix(root: Path, git_root: Path) -> str:
    relative = root.resolve().relative_to(git_root.resolve()).as_posix()
    return "" if relative == "." else relative.rstrip("/") + "/"


def _is_ci_dry_run_artifact_path(path: str, prefix: str) -> bool:
    if prefix and not path.startswith(prefix):
        return False
    local = path[len(prefix):] if prefix else path
    return (
        local == "AgenticDome_Integration.md"
        or local == "agenticdome-inspection.json"
        or local.startswith(".agenticdome/")
    )


def _is_allowed_review_artifact_path(path: str, artifact_prefix: str) -> bool:
    if _is_ci_dry_run_artifact_path(path, artifact_prefix):
        return True
    return bool(artifact_prefix) and _is_ci_dry_run_artifact_path(path, "")


def _assert_ci_dry_run_source_status_unchanged(
    git_root: Path,
    before_status: Mapping[str, str],
    *,
    artifact_prefix: str,
    context: str,
) -> None:
    after_status = _git_status_entries(git_root)
    changed = sorted(
        path
        for path in set(before_status) | set(after_status)
        if before_status.get(path) != after_status.get(path)
        and not _is_ci_dry_run_artifact_path(path, artifact_prefix)
    )
    if changed:
        raise RuntimeError(
            "CI dry run changed non-artifact working tree path during "
            + context
            + ": "
            + changed[0]
        )


def _assert_ci_dry_run_index_unstaged(git_root: Path, *, context: str) -> None:
    staged = sorted(
        path
        for path, status in _git_status_entries(git_root).items()
        if status
        and status != "??"
        and status[0] != " "
    )
    if staged:
        raise RuntimeError(
            "CI dry run staged a Git index path during "
            + context
            + "; dry-run artifacts must remain unstaged: "
            + staged[0]
        )


def _restore_staged_paths(git_root: Path, paths: Mapping[str, Path]) -> None:
    git_root_resolved = git_root.resolve()
    relative_paths = sorted({
        str(path.resolve().relative_to(git_root_resolved))
        for path in paths.values()
        if path.resolve().is_relative_to(git_root_resolved)
    })
    if relative_paths:
        _git(git_root, "reset", "-q", "HEAD", "--", *relative_paths, check=False)


def _git_root(root: Path) -> Path:
    completed = _git(root, "rev-parse", "--show-toplevel", check=False)
    if completed.returncode != 0:
        raise RuntimeError("A local Git working tree is required for review-branch changes.")
    git_root = Path(completed.stdout.strip()).resolve()
    if not root.resolve().is_relative_to(git_root):
        raise RuntimeError("Workload root is outside the Git working tree.")
    return git_root


def _current_branch(git_root: Path) -> str:
    completed = _git(git_root, "branch", "--show-current", check=False)
    branch = completed.stdout.strip()
    if completed.returncode != 0 or not branch:
        raise RuntimeError("Refusing to edit from a detached HEAD. Check out a local review base branch first.")
    return branch


def _assert_safe_review_branch_name(git_root: Path, branch: str) -> None:
    if branch != branch.strip() or not branch.startswith("agenticdome/"):
        raise RuntimeError("Review branch must be a generated local agenticdome/* branch.")
    if _git(git_root, "check-ref-format", "--branch", branch, check=False).returncode != 0:
        raise RuntimeError("Review branch name is not a valid local Git branch name.")
    if _git(git_root, "for-each-ref", "--format=%(refname)", "refs/remotes/*/" + branch, check=False).stdout.strip():
        raise RuntimeError("Review branch name collides with a remote branch; choose a new local review branch.")


def _assert_review_branch(git_root: Path, before_branch: str, result: Mapping[str, Any]) -> str:
    after_branch = _current_branch(git_root)
    result_branch = str(result.get("branch") or "")
    _assert_safe_review_branch_name(git_root, result_branch)
    if after_branch != result_branch or after_branch == before_branch:
        raise RuntimeError("Guided integration did not leave the worktree on its local review branch.")
    if _git(git_root, "show-ref", "--verify", "--quiet", "refs/heads/" + result_branch, check=False).returncode != 0:
        raise RuntimeError("Guided integration did not create a local review branch.")
    upstream = _git(
        git_root,
        "rev-parse",
        "--abbrev-ref",
        "--symbolic-full-name",
        result_branch + "@{upstream}",
        check=False,
    )
    configured_remote = _git(git_root, "config", "--get", "branch." + result_branch + ".remote", check=False)
    configured_merge = _git(git_root, "config", "--get", "branch." + result_branch + ".merge", check=False)
    if (upstream.returncode == 0 and upstream.stdout.strip()) or (
        configured_remote.returncode == 0 and configured_remote.stdout.strip()
        and configured_merge.returncode == 0 and configured_merge.stdout.strip()
    ):
        raise RuntimeError("Review branch must be local only and must not track a remote branch.")
    return after_branch


def _assert_branch_has_no_upstream(git_root: Path, branch: str) -> None:
    upstream = _git(
        git_root,
        "rev-parse",
        "--abbrev-ref",
        "--symbolic-full-name",
        branch + "@{upstream}",
        check=False,
    )
    configured_remote = _git(git_root, "config", "--get", "branch." + branch + ".remote", check=False)
    configured_merge = _git(git_root, "config", "--get", "branch." + branch + ".merge", check=False)
    if (upstream.returncode == 0 and upstream.stdout.strip()) or (
        configured_remote.returncode == 0 and configured_remote.stdout.strip()
        and configured_merge.returncode == 0 and configured_merge.stdout.strip()
    ):
        raise RuntimeError("Review branch must be local only and must not track a remote branch.")


def _review_branch_contract(
    *,
    operation: str,
    branch: str,
    head: str,
    local_review_branch: bool,
    started_from_branch: Optional[str] = None,
    started_from_head: Optional[str] = None,
    branch_created: Optional[bool] = None,
    source_edits_allowed: bool = False,
) -> Dict[str, Any]:
    return {
        "schema": "agenticdome.review-branch-contract.v1",
        "operation": operation,
        "branch": branch,
        "head": head,
        "started_from_branch": started_from_branch or branch,
        "started_from_head": started_from_head or head,
        "local_review_branch": bool(local_review_branch),
        "review_branch_required_for_source_edits": True,
        "source_edits_allowed": bool(source_edits_allowed),
        "source_upload": False,
        "branch_created": branch_created,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "remote_tracking": False,
    }


def _assert_git_position_unchanged(git_root: Path, branch: str, head: str, context: str) -> None:
    current_branch = _current_branch(git_root)
    current_head = _git(git_root, "rev-parse", "HEAD").stdout.strip()
    if current_branch != branch or current_head != head:
        raise RuntimeError(
            f"CI dry run changed the current branch or HEAD during {context}; refusing to report success."
        )


def _restore_git_position_after_failed_dry_run(git_root: Path, branch: str, head: str) -> None:
    current_head = _git(git_root, "rev-parse", "HEAD", check=False).stdout.strip()
    if current_head != head:
        return
    current_branch = _git(git_root, "branch", "--show-current", check=False).stdout.strip()
    if current_branch == branch:
        return
    if _git(git_root, "show-ref", "--verify", "--quiet", "refs/heads/" + branch, check=False).returncode != 0:
        return
    _git(git_root, "switch", "--quiet", branch, check=False)


def _git_tracked_mode(git_root: Path, path: str) -> Optional[int]:
    completed = _git(git_root, "ls-files", "-s", "--", path, check=False)
    line = completed.stdout.splitlines()[0] if completed.stdout.splitlines() else ""
    if completed.returncode != 0 or not line:
        return None
    try:
        return int(line.split()[0], 8)
    except (IndexError, ValueError):
        return None


def _restore_tracked_path_from_head(git_root: Path, path: str, mode: int) -> None:
    completed = subprocess.run(
        ["git", "show", "HEAD:" + path],
        cwd=git_root,
        capture_output=True,
        check=True,
    )
    target = git_root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(completed.stdout)
    os.chmod(target, 0o755 if mode & 0o111 else 0o644)


def _restore_failed_non_artifact_changes(
    git_root: Path,
    before_status: Mapping[str, str],
    *,
    artifact_prefix: str,
) -> None:
    after_status = _git_status_entries(git_root)
    changed = sorted(
        path
        for path in set(before_status) | set(after_status)
        if before_status.get(path) != after_status.get(path)
        and not _is_allowed_review_artifact_path(path, artifact_prefix)
    )
    for path in changed:
        mode = _git_tracked_mode(git_root, path)
        target = git_root / path
        if mode is not None:
            _restore_tracked_path_from_head(git_root, path, mode)
        elif target.is_file() or target.is_symlink():
            target.unlink()


def _ensure_local_review_branch(git_root: Path, purpose: str) -> tuple[str, str, str, bool]:
    before_branch = _current_branch(git_root)
    before_head = _git(git_root, "rev-parse", "HEAD").stdout.strip()
    if before_branch.startswith("agenticdome/"):
        _assert_safe_review_branch_name(git_root, before_branch)
        _assert_branch_has_no_upstream(git_root, before_branch)
        return before_branch, before_branch, before_head, False
    for index in range(1, 100):
        suffix = "" if index == 1 else f"-{index}"
        candidate = f"agenticdome/{purpose}{suffix}"
        _assert_safe_review_branch_name(git_root, candidate)
        exists = _git(git_root, "show-ref", "--verify", "--quiet", "refs/heads/" + candidate, check=False)
        if exists.returncode == 0:
            continue
        _git(git_root, "switch", "-c", candidate)
        _assert_branch_has_no_upstream(git_root, candidate)
        return candidate, before_branch, before_head, True
    raise RuntimeError("Could not create a unique local AgenticDome review branch.")


def _assert_no_base_branch_carryover_for_review_branch(
    git_root: Path,
    before_branch: str,
    before_status: Mapping[str, str],
    *,
    artifact_prefix: str,
    allowed_dirty_paths: tuple[str, ...] = (),
    operation: str = "review branch generation",
) -> None:
    if before_branch.startswith("agenticdome/"):
        return
    allowed = set(allowed_dirty_paths)
    dirty = sorted(
        path
        for path, status in before_status.items()
        if path not in allowed
        and not _is_allowed_review_artifact_path(path, artifact_prefix)
    )
    if dirty:
        raise RuntimeError(
            operation + " requires a clean working tree with no tracked or untracked customer changes before creating a local review branch; "
            "commit or stash existing non-AgenticDome changes first: "
            + dirty[0]
        )


def _assert_no_source_carryover_for_ci_dry_run(
    before_status: Mapping[str, str],
    *,
    artifact_prefix: str,
    allowed_dirty_paths: tuple[str, ...] = (),
) -> None:
    allowed = set(allowed_dirty_paths)
    dirty = sorted(
        path
        for path in before_status
        if path not in allowed
        and not _is_allowed_review_artifact_path(path, artifact_prefix)
    )
    if dirty:
        raise RuntimeError(
            "CI dry run requires a clean working tree with no tracked or untracked customer changes; "
            "commit or stash existing non-AgenticDome changes before generating dry-run evidence: "
            + dirty[0]
        )


def tool_manifest() -> Dict[str, Any]:
    return {
        "schema": "agenticdome.coding-assistant-tools.v1",
        "source_upload": False,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "mcp_server": {
            "name": MCP_SERVER_INFO["name"],
            "version": MCP_SERVER_INFO["version"],
            "protocol_version": MCP_PROTOCOL_VERSION,
            "transport": "stdio",
        },
        "assistant_instructions": {
            name: {
                "prompt": name,
                "resource": MCP_INSTRUCTION_URI_PREFIX + name,
                "mime_type": "text/markdown",
            }
            for name in sorted(ASSISTANT_INSTRUCTIONS)
        },
        "ci_templates": {
            "github": {
                "path": ".github/workflows/agenticdome-integration.yml",
                "oidc_required": True,
                "opens_review_pull_request": "manual_only",
            },
            "gitlab": {
                "path": ".gitlab/agenticdome-integration.yml",
                "oidc_required": True,
                "opens_review_merge_request": "manual_only",
            },
            "source_upload": False,
            "automatic_push": False,
            "automatic_merge": False,
            "automatic_commit": False,
            "automatic_deploy": False,
            "deployment": False,
        },
        "tools": {
            "inspect_workload": {"mutates": False, "description": "Inspect the local workload without uploading source."},
            "get_integration_plan": {"mutates": False, "description": "Return the catalogue-bound local integration plan."},
            "apply_plan_to_review_branch": {
                "mutates": True,
                "description": "Apply the reviewed guided integration only to a generated local review branch.",
            },
            "run_verification": {"mutates": True, "description": "Run local verification and write evidence files."},
            "prove_canary": {"mutates": True, "description": "Run the inert first-block canary proof."},
            "run_ci_dry_run": {"mutates": True, "description": "Run the CI preview sequence without source edits or branch changes."},
            "export_integration_report": {"mutates": True, "description": "Write AgenticDome_Integration.md for portal import."},
            "write_ci_templates": {"mutates": True, "description": "Write dry-run CI templates that never push or merge."},
        },
    }


def mcp_tool_descriptors() -> list[Dict[str, Any]]:
    manifest = tool_manifest()["tools"]
    return [
        {
            "name": name,
            "description": str(manifest[name]["description"]),
            "inputSchema": TOOL_INPUT_SCHEMAS[name],
            "annotations": {
                "readOnlyHint": not bool(manifest[name]["mutates"]),
                "destructiveHint": False,
                "idempotentHint": not bool(manifest[name]["mutates"]),
                "openWorldHint": False,
            },
        }
        for name in TOOL_NAMES
    ]


def _mcp_text_payload(payload: Mapping[str, Any], *, tool_name: Optional[str] = None) -> Dict[str, Any]:
    tool_contract = tool_manifest()["tools"].get(tool_name or "", {})
    return {
        "content": [{
            "type": "text",
            "text": json.dumps(payload, indent=2, sort_keys=True),
        }],
        "structuredContent": payload,
        "_meta": {
            "agenticdome": {
                "schema": "agenticdome.mcp-tool-result.v1",
                "tool": tool_name,
                "read_only": not bool(tool_contract.get("mutates")),
                "source_upload": False,
                "automatic_push": False,
                "automatic_merge": False,
                "automatic_commit": False,
                "automatic_deploy": False,
                "deployment": False,
            },
        },
        "isError": False,
    }


def _mcp_tool_error_payload(message: str, *, tool_name: str) -> Dict[str, Any]:
    tool_contract = tool_manifest()["tools"].get(tool_name, {})
    return {
        "content": [{
            "type": "text",
            "text": message,
        }],
        "structuredContent": {
            "status": "error",
            "message": message,
            "source_upload": False,
            "automatic_push": False,
            "automatic_merge": False,
            "automatic_commit": False,
            "automatic_deploy": False,
            "deployment": False,
        },
        "_meta": {
            "agenticdome": {
                "schema": "agenticdome.mcp-tool-result.v1",
                "tool": tool_name,
                "read_only": not bool(tool_contract.get("mutates")),
                "source_upload": False,
                "automatic_push": False,
                "automatic_merge": False,
                "automatic_commit": False,
                "automatic_deploy": False,
                "deployment": False,
            },
        },
        "isError": True,
    }


def _mcp_tool_call_params(request: Mapping[str, Any]) -> tuple[str, Dict[str, Any]]:
    params = request.get("params")
    if not isinstance(params, Mapping):
        raise RuntimeError("MCP tools/call params must be a JSON object.")
    name = params.get("name")
    if not isinstance(name, str) or not name:
        raise RuntimeError("MCP tools/call params.name must be a non-empty string.")
    if not SAFE_MCP_TOOL_NAME.fullmatch(name):
        raise RuntimeError("MCP tools/call params.name must be a short safe string.")
    arguments = params.get("arguments", {})
    if not isinstance(arguments, Mapping):
        raise RuntimeError("Arguments for " + name + " must be a JSON object.")
    return name, dict(arguments)


def _mcp_initialize_result(request: Mapping[str, Any]) -> Dict[str, Any]:
    params = request.get("params", {})
    if not isinstance(params, Mapping):
        raise RuntimeError("MCP initialize params must be a JSON object.")
    protocol_version = params.get("protocolVersion", MCP_PROTOCOL_VERSION)
    if not isinstance(protocol_version, str) or len(protocol_version) > 32:
        raise RuntimeError("MCP initialize protocolVersion must be a short string.")
    capabilities = params.get("capabilities", {})
    if not isinstance(capabilities, Mapping):
        raise RuntimeError("MCP initialize capabilities must be a JSON object.")
    client_info = params.get("clientInfo", {})
    if client_info is not None and not isinstance(client_info, Mapping):
        raise RuntimeError("MCP initialize clientInfo must be a JSON object.")
    return {
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "serverInfo": MCP_SERVER_INFO,
        "capabilities": {
            "tools": {"listChanged": False},
            "resources": {"subscribe": False, "listChanged": False},
            "prompts": {"listChanged": False},
        },
    }


def mcp_resource_descriptors() -> list[Dict[str, Any]]:
    return [
        {
            "uri": MCP_INSTRUCTION_URI_PREFIX + name,
            "name": f"AgenticDome {name} instructions",
            "description": "Static local coding-assistant safety instructions. Contains no source code or credentials.",
            "mimeType": "text/markdown",
        }
        for name in sorted(ASSISTANT_INSTRUCTIONS)
    ]


def mcp_prompt_descriptors() -> list[Dict[str, Any]]:
    return [
        {
            "name": name,
            "description": "Static local AgenticDome safety instructions for " + name + ".",
            "arguments": [],
        }
        for name in sorted(ASSISTANT_INSTRUCTIONS)
    ]


def _mcp_prompt_name(request: Mapping[str, Any]) -> str:
    params = request.get("params")
    if not isinstance(params, Mapping):
        raise RuntimeError("MCP prompts/get params must be a JSON object.")
    name = params.get("name")
    if not isinstance(name, str) or not name:
        raise RuntimeError("MCP prompts/get params.name must be a non-empty string.")
    if not SAFE_MCP_PROMPT_NAME.fullmatch(name):
        raise RuntimeError("MCP prompts/get params.name must be a short safe string.")
    arguments = params.get("arguments", {})
    if not isinstance(arguments, Mapping):
        raise RuntimeError("MCP prompts/get params.arguments must be a JSON object.")
    if arguments:
        raise RuntimeError("AgenticDome coding-assistant prompts do not accept arguments.")
    return name


def _mcp_get_prompt(name: str) -> Dict[str, Any]:
    content = ASSISTANT_INSTRUCTIONS.get(name)
    if content is None:
        raise RuntimeError("Unknown AgenticDome coding-assistant prompt.")
    return {
        "description": "AgenticDome " + name + " local integration instructions.",
        "messages": [{
            "role": "user",
            "content": {
                "type": "text",
                "text": content,
            },
        }],
    }


def _mcp_resource_uri(request: Mapping[str, Any]) -> str:
    params = request.get("params")
    if not isinstance(params, Mapping):
        raise RuntimeError("MCP resources/read params must be a JSON object.")
    uri = params.get("uri")
    if not isinstance(uri, str) or not uri:
        raise RuntimeError("MCP resources/read params.uri must be a non-empty string.")
    if len(uri) > 256:
        raise RuntimeError("MCP resources/read params.uri must be a short string.")
    return uri


def _mcp_read_resource(uri: str) -> Dict[str, Any]:
    if not uri.startswith(MCP_INSTRUCTION_URI_PREFIX):
        raise RuntimeError("Unknown AgenticDome coding-assistant resource.")
    name = uri.removeprefix(MCP_INSTRUCTION_URI_PREFIX)
    content = ASSISTANT_INSTRUCTIONS.get(name)
    if content is None:
        raise RuntimeError("Unknown AgenticDome coding-assistant resource.")
    return {
        "contents": [{
            "uri": uri,
            "mimeType": "text/markdown",
            "text": content,
        }],
    }


def mcp_response(request: Mapping[str, Any], root: Path) -> Optional[Dict[str, Any]]:
    """Handle one local MCP JSON-RPC request.

    The server intentionally implements only the small MCP surface needed by
    coding assistants: initialize, tools, static resources and static prompts.
    All tool calls go through ``call_tool`` so branch, path and no-push
    guarantees stay in one place.
    """
    is_notification = "id" not in request
    try:
        request_id = None if is_notification else _json_rpc_request_id(request)
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": str(exc)},
        }
    if is_notification:
        return None
    try:
        method = _json_rpc_method(request)
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32600, "message": str(exc)},
        }
    try:
        if method == "initialize":
            result = _mcp_initialize_result(request)
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": mcp_tool_descriptors()}
        elif method == "prompts/list":
            result = {"prompts": mcp_prompt_descriptors()}
        elif method == "prompts/get":
            result = _mcp_get_prompt(_mcp_prompt_name(request))
        elif method == "resources/list":
            result = {"resources": mcp_resource_descriptors()}
        elif method == "resources/read":
            result = _mcp_read_resource(_mcp_resource_uri(request))
        elif method == "tools/call":
            name, arguments = _mcp_tool_call_params(request)
            if name not in TOOLS:
                raise RuntimeError("Unknown AgenticDome coding-assistant tool.")
            try:
                result = _mcp_text_payload(call_tool(name, root, arguments), tool_name=name)
            except Exception as exc:
                result = _mcp_tool_error_payload(str(exc), tool_name=name)
        else:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32601, "message": "Method not found"},
            }
        return {"jsonrpc": "2.0", "id": request_id, "result": result}
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32000, "message": str(exc)},
        }


def _mcp_stdio_payload(
    payload: Any,
    root: Path,
    *,
    error_budget: Optional[int] = None,
) -> Optional[Dict[str, Any] | list[Dict[str, Any]]]:
    if isinstance(payload, list):
        if not payload:
            raise ValueError("JSON-RPC batch request must not be empty")
        if len(payload) > MCP_STDIO_MAX_BATCH_REQUESTS:
            raise ValueError(
                f"JSON-RPC batch request must contain at most {MCP_STDIO_MAX_BATCH_REQUESTS} entries"
            )
        responses: list[Dict[str, Any]] = []
        batch_errors = 0
        for request in payload:
            if error_budget is not None and batch_errors >= error_budget:
                break
            if not isinstance(request, dict):
                response = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "JSON-RPC batch entries must be objects"},
                }
                responses.append(response)
                batch_errors += _mcp_stdio_response_error_count(response)
                continue
            response = mcp_response(request, root)
            if response is not None:
                responses.append(response)
                batch_errors += _mcp_stdio_response_error_count(response)
        return responses or None
    if not isinstance(payload, dict):
        raise ValueError("JSON-RPC request must be an object")
    return mcp_response(payload, root)


def serve_mcp_stdio(root: Path, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> int:
    max_requests = _mcp_stdio_max_requests()
    max_errors = _mcp_stdio_max_errors()
    handled_requests = 0
    handled_errors = 0
    for line in stdin:
        if not line.strip():
            continue
        try:
            if len(line.encode("utf-8")) > MCP_STDIO_MAX_LINE_BYTES:
                raise ValueError(
                    f"JSON-RPC request line must be at most {MCP_STDIO_MAX_LINE_BYTES} bytes"
                )
            payload = json.loads(line, parse_constant=_reject_json_constant)
            request_count = _mcp_stdio_request_count(payload)
            if handled_requests + request_count > max_requests:
                response = _mcp_stdio_error_response(
                    f"JSON-RPC request budget exceeded; restart the local MCP server after {max_requests} requests.",
                    payload,
                )
                stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
                stdout.flush()
                break
            handled_requests += request_count
            response = _mcp_stdio_payload(payload, root.resolve(), error_budget=max_errors - handled_errors)
        except Exception as exc:
            response = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": str(exc)},
            }
        handled_errors += _mcp_stdio_response_error_count(response)
        if response is not None:
            stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
            stdout.flush()
        if handled_errors >= max_errors:
            break
    return 0


def inspect_workload(root: Path) -> Dict[str, Any]:
    report = onboarding_cli._exportable_inspection(onboarding_cli.inspect_repository(root))
    report["coding_assistant"] = {
        "source_upload": False,
        "review_branch_required_for_edits": True,
    }
    return _json_ready(report)


def get_integration_plan(root: Path) -> Dict[str, Any]:
    plan = _load_cached_plan(root) or _with_coding_assistant_plan_contract(
        onboarding_cli.integration_plan(root),
        source="Generated integration plan",
    )
    return _json_ready(plan)


def apply_plan_to_review_branch(root: Path, approval_code: Optional[str] = None) -> Dict[str, Any]:
    from . import guided_integration

    root = root.resolve()
    git_root = _git_root(root)
    before_branch = _current_branch(git_root)
    before_head = _git(git_root, "rev-parse", "HEAD").stdout.strip()
    before_status = _git_status_entries(git_root)
    artifact_prefix = _ci_dry_run_artifact_prefix(root, git_root)
    manifest_path, patch_path, _ = guided_integration._paths(root)
    if not manifest_path.exists():
        _assert_no_base_branch_carryover_for_review_branch(
            git_root,
            before_branch,
            before_status,
            artifact_prefix=artifact_prefix,
            operation="Guided integration preview",
        )
        try:
            preview = guided_integration.preview(root)
            _assert_git_position_unchanged(git_root, before_branch, before_head, "guided integration preview")
            _assert_ci_dry_run_source_status_unchanged(
                git_root,
                before_status,
                artifact_prefix=artifact_prefix,
                context="guided integration preview",
            )
        except Exception:
            _restore_failed_non_artifact_changes(git_root, before_status, artifact_prefix=artifact_prefix)
            _restore_git_position_after_failed_dry_run(git_root, before_branch, before_head)
            raise
        if approval_code is None:
            return _json_ready({
                "status": "approval_required",
                "approval_code": preview.get("approval_code"),
                "patch": str(patch_path.relative_to(root)),
                "source_edits": preview.get("source_edits", 0),
                "automatic_push": False,
                "automatic_merge": False,
                "automatic_commit": False,
                "local_review_branch": False,
                "remote_tracking": False,
                "next_action": "Review the generated patch, then call apply_plan_to_review_branch with this approval_code.",
            })
    _assert_no_base_branch_carryover_for_review_branch(
        git_root,
        before_branch,
        before_status,
        artifact_prefix=artifact_prefix,
        operation="Guided integration apply",
    )
    try:
        result = guided_integration.apply(root, approval_code=approval_code)
    except Exception:
        if _git(git_root, "rev-parse", "HEAD", check=False).stdout.strip() == before_head:
            _restore_failed_non_artifact_changes(
                git_root,
                before_status,
                artifact_prefix=artifact_prefix,
            )
        _restore_git_position_after_failed_dry_run(git_root, before_branch, before_head)
        raise
    try:
        branch = _assert_review_branch(git_root, before_branch, result)
        after_head = _git(git_root, "rev-parse", "HEAD").stdout.strip()
        if after_head != before_head:
            raise RuntimeError("Guided integration must not commit changes; review branch HEAD changed.")
    except Exception:
        if _git(git_root, "rev-parse", "HEAD", check=False).stdout.strip() == before_head:
            _restore_failed_non_artifact_changes(
                git_root,
                before_status,
                artifact_prefix=artifact_prefix,
            )
        _restore_git_position_after_failed_dry_run(git_root, before_branch, before_head)
        raise
    return _json_ready({
        "status": "review_branch_ready",
        "branch": branch,
        "started_from_branch": before_branch,
        "started_from_head": before_head,
        "review_branch_contract": _review_branch_contract(
            operation="guided_integration_apply",
            branch=branch,
            head=after_head,
            local_review_branch=True,
            started_from_branch=before_branch,
            started_from_head=before_head,
            source_edits_allowed=True,
        ),
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "local_review_branch": True,
        "remote_tracking": False,
        "next_action": result.get("next_action"),
        "manifest_state": result.get("state"),
    })


def run_verification(root: Path, *, live: bool = False, run_tests: bool = False,
                     output: str = ".agenticdome/verification.json") -> Dict[str, Any]:
    from . import guided_integration

    exit_code, result = onboarding_cli.verify_project(root, live=live, run_tests=run_tests)
    target = _safe_agenticdome_artifact_output(root, output)
    onboarding_cli._write_json(target, result)
    guided_integration.record_verification(root, result)
    return _json_ready({
        "status": "passed" if exit_code == 0 else "needs_attention",
        "exit_code": exit_code,
        "output": str(target.relative_to(root.resolve())),
        "ready": result.get("ready") is True,
        "source_upload": False,
    })


def prove_canary(root: Path, *, output: str = ".agenticdome/canary-proof.json",
                 framework_path: str = "generic_python.guarded_tool_executor") -> Dict[str, Any]:
    from ._hook_status import status as hook_status
    from .canary import run_first_block_canary, verify_canary_proof

    framework_path = str(framework_path or "").strip()
    if not SAFE_CANARY_FRAMEWORK_PATH.fullmatch(framework_path):
        raise RuntimeError("framework_path must contain 1-160 safe identifier characters.")
    target = _safe_agenticdome_artifact_output(root, output)
    hook_report = hook_status(root)
    proof = run_first_block_canary(
        root,
        hook_report=hook_report if isinstance(hook_report, dict) else None,
        framework_path=framework_path,
        output=target,
    )
    verified = verify_canary_proof(proof)
    return _json_ready({
        "status": proof.get("status"),
        "output": str(target.relative_to(root.resolve())),
        "canary_tool": proof.get("canary_tool"),
        "decision_ids": proof.get("decision_ids", []),
        "reasons": proof.get("reasons", []),
        "signature_verified": verified,
        "source_upload": False,
    })


def run_ci_dry_run(root: Path, *, output: str = ".agenticdome/ci-dry-run-summary.json",
                   run_tests: bool = False, report: str = "AgenticDome_Integration.md",
                   include_canary_proof: bool = True,
                   canary_output: str = ".agenticdome/canary-proof.json") -> Dict[str, Any]:
    from . import guided_integration

    root = root.resolve()
    git_root = _git_root(root)
    before_branch = _current_branch(git_root)
    before_head = _git(git_root, "rev-parse", "HEAD").stdout.strip()
    before_status = _git_status_entries(git_root)
    artifact_prefix = _ci_dry_run_artifact_prefix(root, git_root)
    ci_template_manifest = _ci_template_manifest_binding(root, git_root)
    _assert_no_source_carryover_for_ci_dry_run(
        before_status,
        artifact_prefix=artifact_prefix,
        allowed_dirty_paths=_ci_template_dirty_paths(ci_template_manifest, artifact_prefix=artifact_prefix),
    )
    inspection_target = _safe_agenticdome_artifact_output(root, "agenticdome-inspection.json")
    plan_target = _safe_agenticdome_artifact_output(root, ".agenticdome/integration-plan.json")
    preview_patch_target = _safe_agenticdome_artifact_output(root, ".agenticdome/scaffold/guided-integration.patch")
    verification_target = _safe_agenticdome_artifact_output(root, ".agenticdome/verification.json")
    target = _safe_agenticdome_artifact_output(root, output)
    summary_markdown_target = _safe_agenticdome_artifact_output(root, str(target.with_suffix(".md").relative_to(root)))
    report_target = _safe_integration_report_output(root, report)
    _assert_integration_report_overwrite_safe(root, report_target)
    manifest_target = _safe_agenticdome_artifact_output(root, ".agenticdome/report-manifest.json")
    ci_manifest_target = _safe_agenticdome_artifact_output(root, ".agenticdome/ci-dry-run-manifest.json")
    upload_paths_target = _safe_agenticdome_artifact_output(root, ".agenticdome/ci-upload-artifacts.txt")
    artifact_paths = {
        "inspection": inspection_target,
        "integration_plan": plan_target,
        "preview_patch": preview_patch_target,
        "verification": verification_target,
        "canary_proof": _safe_agenticdome_artifact_output(root, canary_output),
        "report": report_target,
        "report_manifest": manifest_target,
        "summary": target,
        "summary_markdown": summary_markdown_target,
        "ci_manifest": ci_manifest_target,
    }
    all_artifact_paths = {**artifact_paths, "upload_list": upload_paths_target}
    _assert_distinct_artifact_paths(all_artifact_paths)
    _assert_ci_summary_overwrite_safe(target, kind="JSON")
    _assert_ci_summary_overwrite_safe(summary_markdown_target, kind="markdown")
    _assert_ci_dry_run_manifest_overwrite_safe(ci_manifest_target)
    _assert_ci_upload_artifacts_overwrite_safe(upload_paths_target)
    missing_artifact_dirs = _snapshot_missing_artifact_dirs(root, all_artifact_paths)
    artifact_snapshots = _snapshot_artifact_paths(all_artifact_paths)
    try:
        preview = guided_integration.preview(root)
        _assert_git_position_unchanged(git_root, before_branch, before_head, "guided preview")
        _assert_ci_dry_run_source_status_unchanged(
            git_root,
            before_status,
            artifact_prefix=artifact_prefix,
            context="guided preview",
        )
        _assert_ci_dry_run_index_unstaged(git_root, context="guided preview")
        preview_patch = _assert_artifact_result_path(
            root,
            "preview patch",
            preview.get("patch", ".agenticdome/scaffold/guided-integration.patch"),
            artifact_paths["preview_patch"],
        )
        inspection = inspect_workload(root)
        _assert_git_position_unchanged(git_root, before_branch, before_head, "inspection")
        _assert_ci_dry_run_source_status_unchanged(
            git_root,
            before_status,
            artifact_prefix=artifact_prefix,
            context="inspection",
        )
        _assert_ci_dry_run_index_unstaged(git_root, context="inspection")
        onboarding_cli._write_json(inspection_target, inspection)
        plan = get_integration_plan(root)
        _assert_git_position_unchanged(git_root, before_branch, before_head, "planning")
        _assert_ci_dry_run_source_status_unchanged(
            git_root,
            before_status,
            artifact_prefix=artifact_prefix,
            context="planning",
        )
        _assert_ci_dry_run_index_unstaged(git_root, context="planning")
        onboarding_cli._write_json(plan_target, plan)
        verification = run_verification(root, run_tests=run_tests)
        _assert_git_position_unchanged(git_root, before_branch, before_head, "verification")
        _assert_ci_dry_run_source_status_unchanged(
            git_root,
            before_status,
            artifact_prefix=artifact_prefix,
            context="verification",
        )
        _assert_ci_dry_run_index_unstaged(git_root, context="verification")
        verification_relative = _assert_artifact_result_path(
            root,
            "verification",
            verification.get("output"),
            verification_target,
        )
        ci_federation = _ci_federation_status()
        canary_output_relative = _safe_agenticdome_artifact_relative(root, canary_output)
        canary_result: Dict[str, Any]
        if include_canary_proof:
            try:
                canary_result = prove_canary(root, output=canary_output_relative)
            except Exception as exc:
                canary_result = {
                    "status": "needs_attention",
                    "output": canary_output_relative,
                    "signature_verified": False,
                    "source_upload": False,
                    "reason": exc.__class__.__name__,
                }
        else:
            canary_result = {
                "status": "skipped",
                "output": None,
                "signature_verified": False,
                "source_upload": False,
                "reason": "disabled_by_caller",
            }
        _assert_git_position_unchanged(git_root, before_branch, before_head, "canary proof")
        _assert_ci_dry_run_source_status_unchanged(
            git_root,
            before_status,
            artifact_prefix=artifact_prefix,
            context="canary proof",
        )
        _assert_ci_dry_run_index_unstaged(git_root, context="canary proof")
        canary_relative = (
            _assert_artifact_result_path(
                root,
                "canary proof",
                canary_result.get("output"),
                artifact_paths["canary_proof"],
            )
            if canary_result.get("output") is not None
            else None
        )
        canary_artifact = _canary_proof_artifact_binding(
            root,
            artifact_paths["canary_proof"],
            canary_result=canary_result,
            relative_path=canary_relative,
        )
        report_result = export_integration_report(root, output=report, plan=plan, verification=verification)
        _assert_git_position_unchanged(git_root, before_branch, before_head, "report export")
        _assert_ci_dry_run_source_status_unchanged(
            git_root,
            before_status,
            artifact_prefix=artifact_prefix,
            context="report export",
        )
        _assert_ci_dry_run_index_unstaged(git_root, context="report export")
        report_relative = _assert_artifact_result_path(root, "report", report_result.get("output"), report_target)
        manifest_relative = _assert_artifact_result_path(root, "report manifest", report_result.get("manifest"), manifest_target)
        report_import = _bind_report_import_artifacts(
            root,
            inspection_target=inspection_target,
            verification_target=verification_target,
            report_sha256=str(report_result.get("report_sha256") or ""),
        )
        _assert_artifact_result_path(
            root,
            "report import inspection",
            report_import.get("inspection"),
            inspection_target,
        )
        _assert_artifact_result_path(
            root,
            "report import verification",
            report_import.get("verification"),
            verification_target,
        )
        _assert_generated_artifacts_have_no_secrets(
            root,
            {
                "inspection": inspection_target,
                "integration plan": plan_target,
                "preview patch": artifact_paths["preview_patch"],
                "verification": verification_target,
                "canary proof": artifact_paths["canary_proof"],
                "report": report_target,
                "report manifest": manifest_target,
            },
        )
        _assert_ci_dry_run_index_unstaged(git_root, context="artifact screening")
        report_artifact = _ci_report_artifact_binding(
            root,
            report_target=report_target,
            manifest_target=manifest_target,
        )
        portal_import = _ci_portal_import_evidence(
            report_import=report_import,
            report_artifact=report_artifact,
        )
        preview_patch_artifact = _preview_patch_artifact_binding(
            root,
            patch_target=artifact_paths["preview_patch"],
            relative_path=preview_patch,
        )
        local_review_branch = _local_review_branch_status(git_root, before_branch)
        review_branch_contract = _review_branch_contract(
            operation="ci_dry_run",
            branch=before_branch,
            head=before_head,
            local_review_branch=local_review_branch,
            source_edits_allowed=False,
        )
        source_control = _ci_dry_run_source_control_binding(
            git_root,
            started_from_branch=before_branch,
            started_from_head=before_head,
            local_review_branch=local_review_branch,
        )
        summary = _json_ready({
            "status": (
                "passed"
                if verification.get("exit_code") == 0
                and (not include_canary_proof or canary_result.get("signature_verified") is True)
                and ci_federation.get("status") in {"not_applicable", "ready"}
                else "needs_attention"
            ),
            "source_upload": False,
            "source_edits_applied": 0,
            "preview_source_edits": int(preview.get("source_edits", 0) or 0),
            "automatic_push": False,
            "automatic_merge": False,
            "automatic_commit": False,
            "automatic_deploy": False,
            "local_review_branch": local_review_branch,
            "deployment": False,
            "started_from_branch": before_branch,
            "started_from_head": before_head,
            "review_branch_contract": review_branch_contract,
            "source_control": source_control,
            "artifacts": {
                "inspection": str(inspection_target.relative_to(root)),
                "integration_plan": str(plan_target.relative_to(root)),
                "preview_patch": preview_patch,
                "verification": verification_relative,
                "canary_proof": canary_relative,
                "report": report_relative,
                "report_manifest": manifest_relative,
                "summary": str(target.relative_to(root)),
                "summary_markdown": str(summary_markdown_target.relative_to(root)),
                "ci_manifest": str(ci_manifest_target.relative_to(root)),
                "upload_list": str(upload_paths_target.relative_to(root)),
            },
            "canary_proof": {
                "status": canary_result.get("status"),
                "signature_verified": canary_result.get("signature_verified") is True,
                "decision_ids": canary_result.get("decision_ids", []),
                "reason": canary_result.get("reason"),
                "reasons": canary_result.get("reasons", []),
                "artifact": canary_artifact,
            },
            "ci_federation": ci_federation,
            "ci_template_manifest": ci_template_manifest,
            "plan_digest": ((plan.get("hook_catalog") or {}).get("digest") if isinstance(plan.get("hook_catalog"), dict) else None),
            "report_import": report_import,
            "report_artifact": report_artifact,
            "portal_import": portal_import,
            "preview_patch_artifact": preview_patch_artifact,
            "approval_required": bool(preview.get("approval_code")),
            "approval_code_disclosed": False,
            "next_action": "Review the dry-run artifacts. Apply any source edits only with apply_plan_to_review_branch on a local agenticdome/* branch.",
        })
        onboarding_cli._write_json(target, summary)
        summary_markdown_target.parent.mkdir(parents=True, exist_ok=True)
        summary_markdown_target.write_text(_ci_summary_markdown(summary), encoding="utf-8")
        os.chmod(summary_markdown_target, 0o600)
        summary_markdown_artifact = _summary_markdown_artifact_binding(
            root,
            path=summary_markdown_target,
        )
        ci_manifest = _write_ci_dry_run_manifest(
            root,
            ci_manifest_target,
            artifact_paths=artifact_paths,
            review_branch_contract=review_branch_contract,
            ci_federation=ci_federation,
            ci_template_manifest=ci_template_manifest,
            report_import=report_import,
            report_artifact=report_artifact,
            portal_import=portal_import,
            preview_patch_artifact=preview_patch_artifact,
            canary_proof_artifact=canary_artifact,
            summary_markdown_artifact=summary_markdown_artifact,
            source_control=source_control,
        )
        summary["ci_dry_run_manifest_sha256"] = ci_manifest["manifest_sha256"]
        onboarding_cli._write_json(target, summary)
        upload_list = _write_ci_upload_artifact_list(
            root,
            upload_paths_target,
            summary=summary,
            manifest=_load_artifact_json(ci_manifest_target, "manifest"),
        )
        summary["upload_artifact_list"] = upload_list
        onboarding_cli._write_json(target, summary)
        _assert_generated_artifacts_have_no_secrets(
            root,
            {
                "inspection": inspection_target,
                "integration plan": plan_target,
                "preview patch": artifact_paths["preview_patch"],
                "verification": verification_target,
                "canary proof": artifact_paths["canary_proof"],
                "report": report_target,
                "report manifest": manifest_target,
                "summary": target,
                "summary markdown": summary_markdown_target,
                "CI dry-run manifest": ci_manifest_target,
                "CI upload artifact list": upload_paths_target,
            },
        )
        _assert_ci_dry_run_index_unstaged(git_root, context="summary writing")
        os.chmod(target, 0o600)
        return summary
    except Exception:
        _restore_staged_paths(git_root, all_artifact_paths)
        _restore_artifact_paths(artifact_snapshots)
        _remove_empty_artifact_dirs(missing_artifact_dirs)
        if _git(git_root, "rev-parse", "HEAD", check=False).stdout.strip() == before_head:
            _restore_failed_non_artifact_changes(
                git_root,
                before_status,
                artifact_prefix=artifact_prefix,
            )
        _restore_git_position_after_failed_dry_run(git_root, before_branch, before_head)
        raise


def _counts_for_report(plan: Mapping[str, Any], verification: Optional[Mapping[str, Any]]) -> Dict[str, Dict[str, int]]:
    counts: Dict[str, Dict[str, int]] = {}
    coverage_counts = ((plan.get("coverage") or {}).get("counts") or {}) if isinstance(plan.get("coverage"), dict) else {}
    gaps = set((plan.get("coverage") or {}).get("gaps") or []) if isinstance(plan.get("coverage"), dict) else set()
    ready = verification is not None and verification.get("ready") is True
    mapping = {
        "prompt_ingress": "Prompt ingress",
        "tool_execution": "Tool/function execution",
        "output_egress": "Output/stream egress",
    }
    for key, label in mapping.items():
        found = int((coverage_counts.get(key) or {}).get("total") or 0) if isinstance(coverage_counts.get(key), dict) else 0
        if found == 0 and key not in gaps:
            found = 1
        protected = 0 if key in gaps else found
        counts[label] = {
            "found": found,
            "existing": 0,
            "new": protected,
            "unprotected": max(0, found - protected),
            "live": protected if ready else 0,
        }
    return counts


def _workload_scope_label(root: Path) -> str:
    completed = _git(root, "rev-parse", "--show-toplevel", check=False)
    if completed.returncode == 0 and completed.stdout.strip():
        try:
            return root.resolve().relative_to(Path(completed.stdout.strip()).resolve()).as_posix() or root.name
        except ValueError:
            return root.name
    return root.name


def _framework_rows(plan: Mapping[str, Any]) -> list[str]:
    rows = []
    framework_plans = plan.get("framework_hook_plans")
    if isinstance(framework_plans, list):
        for item in framework_plans:
            if not isinstance(item, Mapping):
                continue
            framework = str(item.get("framework") or "unknown")
            adapter = item.get("adapter") if isinstance(item.get("adapter"), Mapping) else {}
            methods = adapter.get("attachment_methods") if isinstance(adapter, Mapping) else None
            hook = ", ".join(str(method) for method in methods) if isinstance(methods, list) else str(item.get("status") or "not selected")
            rows.append(f"| {framework} | integration plan | {hook} | Review branch / local verification |")
    if not rows:
        rows.append("| Custom Python or supported framework | integration plan | NOT ASSESSED | NOT ASSESSED |")
    return rows


def _change_rows(plan: Mapping[str, Any]) -> list[str]:
    rows = []
    for index, item in enumerate(plan.get("candidate_boundaries") or [], 1):
        if not isinstance(item, Mapping):
            continue
        path = str(item.get("path") or "Not found")
        boundary = str(item.get("boundary") or "candidate")
        line = item.get("line")
        location = f"{path}:{line}" if isinstance(line, int) else path
        rows.append(f"| {location} | Candidate {boundary} boundary for review | P{index} | Pending local verification |")
    if not rows:
        rows.append("| No source edit | No generated edit was applied by this export step | N/A | NOT ASSESSED |")
    return rows


def _write_report_manifest(root: Path, target: Path, plan: Mapping[str, Any], activation_status: str) -> Dict[str, Any]:
    report_bytes = target.read_bytes()
    digest = hashlib.sha256(report_bytes).hexdigest()
    hook_catalog = plan.get("hook_catalog") if isinstance(plan.get("hook_catalog"), Mapping) else {}
    review_contract = _report_review_branch_contract(root)
    source_control = _report_source_control_binding(root, review_contract)
    manifest = _json_ready({
        "schema": "agenticdome.integration-report-manifest.v1",
        "report": str(target.relative_to(root)),
        "report_sha256": digest,
        "report_bytes": len(report_bytes),
        "source_upload": False,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "activation_status": activation_status,
        "hook_catalog_digest": hook_catalog.get("digest") if isinstance(hook_catalog, Mapping) else None,
        "review_branch_contract": review_contract,
        "source_control": source_control,
    })
    manifest_target = _safe_agenticdome_artifact_output(root, ".agenticdome/report-manifest.json")
    onboarding_cli._write_json(manifest_target, manifest)
    os.chmod(manifest_target, 0o600)
    return {
        "manifest": str(manifest_target.relative_to(root)),
        "report_sha256": digest,
        "report_bytes": len(report_bytes),
        "review_branch_contract": review_contract,
        "source_control": source_control,
    }


def _report_review_branch_contract(root: Path) -> Dict[str, Any]:
    git = _git(root, "rev-parse", "--show-toplevel", check=False)
    if git.returncode != 0 or not git.stdout.strip():
        return _review_branch_contract(
            operation="integration_report_export",
            branch="not_a_git_worktree",
            head="not_a_git_worktree",
            local_review_branch=False,
            source_edits_allowed=False,
        )
    git_root = Path(git.stdout.strip()).resolve()
    branch_result = _git(git_root, "branch", "--show-current", check=False)
    head_result = _git(git_root, "rev-parse", "HEAD", check=False)
    branch = branch_result.stdout.strip() if branch_result.returncode == 0 else ""
    head = head_result.stdout.strip() if head_result.returncode == 0 else ""
    if not branch:
        branch = "detached_head"
    if not head:
        head = "unknown_head"
    local_review_branch = False
    if branch.startswith("agenticdome/"):
        try:
            _assert_safe_review_branch_name(git_root, branch)
            _assert_branch_has_no_upstream(git_root, branch)
            local_review_branch = True
        except RuntimeError:
            local_review_branch = False
    return _review_branch_contract(
        operation="integration_report_export",
        branch=branch,
        head=head,
        local_review_branch=local_review_branch,
        source_edits_allowed=False,
    )


def _report_source_control_binding(root: Path, review_contract: Mapping[str, Any]) -> Dict[str, Any]:
    git = _git(root, "rev-parse", "--show-toplevel", check=False)
    if git.returncode != 0 or not git.stdout.strip():
        branch = str(review_contract.get("branch") or "not_a_git_worktree")
        head = str(review_contract.get("head") or "not_a_git_worktree")
    else:
        git_root = Path(git.stdout.strip()).resolve()
        branch_result = _git(git_root, "branch", "--show-current", check=False)
        head_result = _git(git_root, "rev-parse", "HEAD", check=False)
        branch = branch_result.stdout.strip() if branch_result.returncode == 0 else ""
        head = head_result.stdout.strip() if head_result.returncode == 0 else ""
        if not branch:
            branch = "detached_head"
        if not head:
            head = "unknown_head"
    contract_branch = str(review_contract.get("branch") or "")
    contract_head = str(review_contract.get("head") or "")
    return _json_ready({
        "schema": "agenticdome.integration-report-source-control.v1",
        "started_from_branch": contract_branch,
        "started_from_head": contract_head,
        "ended_on_branch": branch,
        "ended_on_head": head,
        "branch_unchanged": branch == contract_branch,
        "head_unchanged": head == contract_head,
        "local_review_branch": review_contract.get("local_review_branch") is True,
        "source_edits_allowed": False,
        "source_upload": False,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "remote_tracking": False,
    })


def _local_review_branch_status(git_root: Path, branch: str) -> bool:
    if not branch.startswith("agenticdome/"):
        return False
    _assert_safe_review_branch_name(git_root, branch)
    _assert_branch_has_no_upstream(git_root, branch)
    return True


def _ci_dry_run_source_control_binding(
    git_root: Path,
    *,
    started_from_branch: str,
    started_from_head: str,
    local_review_branch: bool,
) -> Dict[str, Any]:
    ended_on_branch = _current_branch(git_root)
    ended_on_head = _git(git_root, "rev-parse", "HEAD").stdout.strip()
    branch_unchanged = ended_on_branch == started_from_branch
    head_unchanged = ended_on_head == started_from_head
    if not branch_unchanged or not head_unchanged:
        raise RuntimeError("CI dry run changed the current branch or HEAD before writing source-control evidence.")
    return _json_ready({
        "schema": "agenticdome.ci-dry-run-source-control.v1",
        "started_from_branch": started_from_branch,
        "started_from_head": started_from_head,
        "ended_on_branch": ended_on_branch,
        "ended_on_head": ended_on_head,
        "branch_unchanged": True,
        "head_unchanged": True,
        "local_review_branch": bool(local_review_branch),
        "source_edits_allowed": False,
        "source_upload": False,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "remote_tracking": False,
    })


def _load_artifact_json(path: Path, name: str) -> Dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"CI dry-run {name} artifact must be a regular JSON file.")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"CI dry-run {name} artifact must be readable JSON.") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"CI dry-run {name} artifact must be a JSON object.")
    return value


def _artifact_sha256(value: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _assert_ci_template_manifest_overwrite_safe(path: Path) -> None:
    if not path.exists():
        return
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("CI template manifest target must be a regular file.")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(
            "CI template manifest target already exists and is not an AgenticDome-generated manifest."
        ) from exc
    if not isinstance(payload, Mapping) or payload.get("schema") != "agenticdome.ci-template-manifest.v1":
        raise RuntimeError(
            "CI template manifest target already exists and is not an AgenticDome-generated manifest."
        )


def _verified_ci_template_review_contract(git_root: Path, manifest: Mapping[str, Any]) -> Dict[str, Any]:
    contract = manifest.get("review_branch_contract")
    if not isinstance(contract, Mapping):
        raise RuntimeError("CI template manifest is missing the review branch contract.")
    expected_false = {
        "source_upload",
        "automatic_push",
        "automatic_merge",
        "automatic_commit",
        "automatic_deploy",
        "deployment",
        "remote_tracking",
    }
    branch = contract.get("branch")
    head = contract.get("head")
    started_from_branch = contract.get("started_from_branch")
    started_from_head = contract.get("started_from_head")
    review_only = (
        contract.get("schema") == "agenticdome.review-branch-contract.v1"
        and contract.get("operation") == "ci_template_generation"
        and isinstance(branch, str)
        and isinstance(head, str)
        and bool(head)
        and isinstance(started_from_branch, str)
        and bool(started_from_branch)
        and isinstance(started_from_head, str)
        and bool(started_from_head)
        and contract.get("local_review_branch") is True
        and contract.get("review_branch_required_for_source_edits") is True
        and contract.get("source_edits_allowed") is True
        and isinstance(contract.get("branch_created"), bool)
        and all(contract.get(key) is False for key in expected_false)
    )
    if not review_only:
        raise RuntimeError("CI template manifest review branch contract is not review-only.")
    try:
        _assert_safe_review_branch_name(git_root, branch)
        _assert_branch_has_no_upstream(git_root, branch)
        if _current_branch(git_root) != branch:
            raise RuntimeError("CI dry run must execute on the manifest's local AgenticDome review branch.")
        current_head = _git(git_root, "rev-parse", "HEAD").stdout.strip()
        if _git(git_root, "merge-base", "--is-ancestor", head, current_head, check=False).returncode != 0:
            raise RuntimeError(
                "CI dry run must execute on a descendant of the manifest's recorded local review branch HEAD."
            )
    except RuntimeError as exc:
        raise RuntimeError("CI template manifest review branch contract is not review-only.") from exc
    return dict(contract)


def _ci_template_manifest_binding(root: Path, git_root: Path) -> Dict[str, Any]:
    manifest_target = _safe_agenticdome_artifact_output(root, ".agenticdome/ci-template-manifest.json")
    if not manifest_target.exists():
        return _json_ready({
            "schema": "agenticdome.ci-template-manifest-binding.v1",
            "status": "not_present",
            "manifest": str(manifest_target.relative_to(root)),
            "templates_verified": False,
            "source_upload": False,
            "automatic_push": False,
            "automatic_merge": False,
            "automatic_commit": False,
            "automatic_deploy": False,
            "deployment": False,
        })
    if manifest_target.is_symlink() or not manifest_target.is_file():
        raise RuntimeError("CI template manifest must be a regular local AgenticDome artifact.")
    try:
        manifest = json.loads(manifest_target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("CI template manifest is not readable JSON.") from exc
    templates = manifest.get("templates") if isinstance(manifest, Mapping) else None
    assistant_instructions = manifest.get("assistant_instructions") if isinstance(manifest, Mapping) else None
    if (
        not isinstance(manifest, Mapping)
        or manifest.get("schema") != "agenticdome.ci-template-manifest.v1"
        or manifest.get("source_upload") is not False
        or manifest.get("automatic_push") is not False
        or manifest.get("automatic_merge") is not False
        or manifest.get("automatic_commit") is not False
        or manifest.get("automatic_deploy") is not False
        or manifest.get("deployment") is not False
        or manifest.get("oidc_expected") is not True
        or not isinstance(templates, Mapping)
        or not isinstance(assistant_instructions, Mapping)
    ):
        raise RuntimeError("CI template manifest is not an AgenticDome generated review-only manifest.")
    workload_path = manifest.get("workload_path")
    try:
        _assert_safe_ci_workload_path_label(workload_path)
    except RuntimeError as exc:
        raise RuntimeError("CI template manifest has an invalid workload path.") from exc
    verified_templates: Dict[str, Dict[str, Any]] = {}
    review_branch_contract = _verified_ci_template_review_contract(git_root, manifest)
    for provider in ("github", "gitlab"):
        item = templates.get(provider)
        if not isinstance(item, Mapping):
            raise RuntimeError("CI template manifest is missing the " + provider + " template entry.")
        relative = item.get("path")
        expected_sha = item.get("sha256")
        expected_bytes = item.get("bytes")
        if not isinstance(relative, str) or not relative:
            raise RuntimeError("CI template manifest has an invalid " + provider + " template path.")
        if not isinstance(expected_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
            raise RuntimeError("CI template manifest has an invalid " + provider + " template digest.")
        if not isinstance(expected_bytes, int) or expected_bytes < 1:
            raise RuntimeError("CI template manifest has an invalid " + provider + " template size.")
        target = _safe_repo_ci_output(git_root, relative, provider=provider)
        if not target.is_file() or target.is_symlink():
            raise RuntimeError("CI template manifest references a missing or unsafe " + provider + " template.")
        content = target.read_bytes()
        actual_sha = hashlib.sha256(content).hexdigest()
        if actual_sha != expected_sha or len(content) != expected_bytes:
            raise RuntimeError("CI template manifest digest does not match the local " + provider + " template.")
        expected_template = GITHUB_ACTION_TEMPLATE if provider == "github" else GITLAB_CI_TEMPLATE
        expected_content = _render_ci_template(expected_template, workload_path).encode("utf-8")
        if content != expected_content:
            raise RuntimeError(
                "CI template manifest " + provider + " template does not match the packaged AgenticDome template."
            )
        _assert_ci_template_identity_contract(provider, content.decode("utf-8"))
        verified_templates[provider] = {
            "path": str(target.relative_to(git_root)),
            "sha256": actual_sha,
            "bytes": len(content),
            "verified": True,
        }
    expected_assistants = set(ASSISTANT_INSTRUCTIONS)
    if set(assistant_instructions) != expected_assistants:
        raise RuntimeError("CI template manifest assistant instruction entries do not match the generated assistants.")
    verified_instructions: Dict[str, Dict[str, Any]] = {}
    for assistant in sorted(expected_assistants):
        item = assistant_instructions.get(assistant)
        if not isinstance(item, Mapping):
            raise RuntimeError("CI template manifest is missing the " + assistant + " assistant instruction entry.")
        relative = item.get("path")
        expected_sha = item.get("sha256")
        expected_bytes = item.get("bytes")
        if not isinstance(relative, str) or not relative:
            raise RuntimeError("CI template manifest has an invalid " + assistant + " assistant instruction path.")
        if not isinstance(expected_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
            raise RuntimeError("CI template manifest has an invalid " + assistant + " assistant instruction digest.")
        if not isinstance(expected_bytes, int) or expected_bytes < 1:
            raise RuntimeError("CI template manifest has an invalid " + assistant + " assistant instruction size.")
        target = _safe_relative_output(root, relative, allowed_roots=(".agenticdome",))
        if not target.is_file() or target.is_symlink():
            raise RuntimeError(
                "CI template manifest references a missing or unsafe "
                + assistant
                + " assistant instruction."
            )
        content = target.read_bytes()
        actual_sha = hashlib.sha256(content).hexdigest()
        if actual_sha != expected_sha or len(content) != expected_bytes:
            raise RuntimeError(
                "CI template manifest digest does not match the local "
                + assistant
                + " assistant instruction."
            )
        if content != ASSISTANT_INSTRUCTIONS[assistant].encode("utf-8"):
            raise RuntimeError(
                "CI template manifest "
                + assistant
                + " assistant instruction does not match the packaged AgenticDome instruction."
            )
        verified_instructions[assistant] = {
            "path": str(target.relative_to(root)),
            "sha256": actual_sha,
            "bytes": len(content),
            "verified": True,
        }
    return _json_ready({
        "schema": "agenticdome.ci-template-manifest-binding.v1",
        "status": "verified",
        "manifest": str(manifest_target.relative_to(root)),
        "manifest_sha256": hashlib.sha256(manifest_target.read_bytes()).hexdigest(),
        "templates_verified": True,
        "assistant_instructions_verified": True,
        "review_branch_contract_verified": True,
        "current_branch_matches_review_branch": True,
        "review_branch_contract": review_branch_contract,
        "workload_path": workload_path,
        "oidc_expected": manifest.get("oidc_expected") is True,
        "source_upload": False,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "templates": verified_templates,
        "assistant_instructions": verified_instructions,
    })


def _ci_template_dirty_paths(binding: Mapping[str, Any], *, artifact_prefix: str) -> tuple[str, ...]:
    if binding.get("status") != "verified":
        return ()
    paths: set[str] = set()
    templates = binding.get("templates")
    if isinstance(templates, Mapping):
        for item in templates.values():
            if isinstance(item, Mapping) and isinstance(item.get("path"), str):
                paths.add(item["path"])
    assistants = binding.get("assistant_instructions")
    if isinstance(assistants, Mapping):
        for item in assistants.values():
            if isinstance(item, Mapping) and isinstance(item.get("path"), str):
                path = item["path"]
                paths.add(artifact_prefix + path if artifact_prefix else path)
    manifest = binding.get("manifest")
    if isinstance(manifest, str):
        paths.add(artifact_prefix + manifest if artifact_prefix else manifest)
    return tuple(sorted(paths))


def _write_ci_template_manifest(
    root: Path,
    *,
    template_targets: Mapping[str, Path],
    instruction_targets: Mapping[str, Path],
    workload_path: str,
    review_branch_contract: Mapping[str, Any],
    oidc_expected: bool,
) -> Dict[str, Any]:
    manifest_target = _safe_agenticdome_artifact_output(root, ".agenticdome/ci-template-manifest.json")
    templates = {
        provider: {
            "path": str(path.relative_to(_git_root(root))),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "bytes": path.stat().st_size,
        }
        for provider, path in sorted(template_targets.items())
    }
    instructions = {
        name: {
            "path": str(path.relative_to(root)),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "bytes": path.stat().st_size,
        }
        for name, path in sorted(instruction_targets.items())
    }
    manifest = _json_ready({
        "schema": "agenticdome.ci-template-manifest.v1",
        "source_upload": False,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "oidc_expected": bool(oidc_expected),
        "workload_path": workload_path,
        "templates": templates,
        "assistant_instructions": instructions,
        "review_branch_contract": dict(review_branch_contract),
    })
    onboarding_cli._write_json(manifest_target, manifest)
    os.chmod(manifest_target, 0o600)
    return {
        "manifest": str(manifest_target.relative_to(root)),
        "manifest_sha256": hashlib.sha256(manifest_target.read_bytes()).hexdigest(),
    }


def _write_ci_dry_run_manifest(
    root: Path,
    target: Path,
    *,
    artifact_paths: Mapping[str, Path],
    review_branch_contract: Mapping[str, Any],
    ci_federation: Mapping[str, Any],
    ci_template_manifest: Mapping[str, Any],
    report_import: Mapping[str, Any],
    report_artifact: Mapping[str, Any],
    portal_import: Mapping[str, Any],
    preview_patch_artifact: Mapping[str, Any],
    canary_proof_artifact: Mapping[str, Any],
    summary_markdown_artifact: Mapping[str, Any],
    source_control: Mapping[str, Any],
) -> Dict[str, Any]:
    artifacts: Dict[str, Dict[str, Any]] = {}
    for name, path in sorted(artifact_paths.items()):
        if path == target or name in {"summary", "summary_markdown"}:
            continue
        relative = str(path.relative_to(root))
        if path.is_file() and not path.is_symlink():
            content = path.read_bytes()
            artifacts[name] = {
                "path": relative,
                "sha256": hashlib.sha256(content).hexdigest(),
                "bytes": len(content),
                "exists": True,
            }
        else:
            artifacts[name] = {
                "path": relative,
                "sha256": None,
                "bytes": 0,
                "exists": False,
            }
    manifest = _json_ready({
        "schema": "agenticdome.ci-dry-run-manifest.v1",
        "source_upload": False,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "artifacts": artifacts,
        "review_branch_contract": dict(review_branch_contract),
        "source_control": dict(source_control),
        "ci_federation": dict(ci_federation),
        "ci_template_manifest": dict(ci_template_manifest),
        "report_import": dict(report_import),
        "report_artifact": dict(report_artifact),
        "portal_import": dict(portal_import),
        "preview_patch_artifact": dict(preview_patch_artifact),
        "canary_proof_artifact": dict(canary_proof_artifact),
        "summary_markdown_artifact": dict(summary_markdown_artifact),
    })
    onboarding_cli._write_json(target, manifest)
    os.chmod(target, 0o600)
    return {
        "manifest": str(target.relative_to(root)),
        "manifest_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
    }


def _write_ci_upload_artifact_list(
    root: Path,
    target: Path,
    *,
    summary: Mapping[str, Any],
    manifest: Mapping[str, Any],
) -> Dict[str, Any]:
    summary_artifacts = summary.get("artifacts") if isinstance(summary.get("artifacts"), Mapping) else {}
    manifest_artifacts = manifest.get("artifacts") if isinstance(manifest.get("artifacts"), Mapping) else {}
    if manifest.get("schema") != "agenticdome.ci-dry-run-manifest.v1":
        raise RuntimeError("CI dry-run upload artifact list requires a validated dry-run manifest.")
    paths: list[str] = []
    for name in CI_UPLOAD_ARTIFACT_ORDER:
        relative = summary_artifacts.get(name)
        if not isinstance(relative, str) or not relative:
            if name == "canary_proof":
                continue
            raise RuntimeError("CI dry-run summary missing upload artifact path: " + name)
        if name not in {"summary", "summary_markdown", "ci_manifest"}:
            entry = manifest_artifacts.get(name) if isinstance(manifest_artifacts.get(name), Mapping) else {}
            if entry.get("path") != relative or entry.get("exists") is not True:
                if name == "canary_proof":
                    continue
                raise RuntimeError("CI dry-run upload artifact is not present in the validated manifest: " + name)
        artifact_path = root / relative
        if not artifact_path.is_file() or artifact_path.is_symlink():
            raise RuntimeError("CI dry-run upload artifact file is missing or unsafe: " + relative)
        paths.append(relative)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(paths) + "\n", encoding="utf-8")
    os.chmod(target, 0o600)
    content = target.read_bytes()
    return _json_ready({
        "schema": "agenticdome.ci-upload-artifact-list.v1",
        "path": str(target.relative_to(root)),
        "source_upload": False,
        "artifact_count": len(paths),
        "artifacts": paths,
        "sha256": hashlib.sha256(content).hexdigest(),
        "bytes": len(content),
    })


def _summary_markdown_artifact_binding(root: Path, *, path: Path) -> Dict[str, Any]:
    relative_path = str(path.relative_to(root))
    if not relative_path.startswith(".agenticdome/") or not relative_path.endswith(".md"):
        raise RuntimeError("CI dry-run summary markdown artifact path mismatch.")
    if not path.is_file() or path.is_symlink():
        raise RuntimeError("CI dry-run summary markdown artifact is missing or unsafe.")
    content = path.read_bytes()
    return _json_ready({
        "schema": "agenticdome.ci-dry-run-summary-markdown.v1",
        "path": relative_path,
        "review_comment_binding": True,
        "source_upload": False,
        "sha256": hashlib.sha256(content).hexdigest(),
        "bytes": len(content),
    })


def _canary_proof_artifact_binding(
    root: Path,
    path: Path,
    *,
    canary_result: Mapping[str, Any],
    relative_path: Optional[str],
) -> Dict[str, Any]:
    signature_verified = canary_result.get("signature_verified") is True
    decision_ids = list(canary_result.get("decision_ids") or [])
    if not relative_path:
        return _json_ready({
            "schema": "agenticdome.canary-proof-artifact.v1",
            "path": None,
            "exists": False,
            "sha256": None,
            "bytes": 0,
            "signature_verified": signature_verified,
            "decision_ids": decision_ids,
        })
    if not path.is_file() or path.is_symlink():
        if signature_verified:
            raise RuntimeError("CI dry-run canary proof reported a verified signature but did not write its artifact.")
        return _json_ready({
            "schema": "agenticdome.canary-proof-artifact.v1",
            "path": relative_path,
            "exists": False,
            "sha256": None,
            "bytes": 0,
            "signature_verified": False,
            "decision_ids": decision_ids,
        })
    content = path.read_bytes()
    return _json_ready({
        "schema": "agenticdome.canary-proof-artifact.v1",
        "path": str(path.relative_to(root)),
        "exists": True,
        "sha256": hashlib.sha256(content).hexdigest(),
        "bytes": len(content),
        "signature_verified": signature_verified,
        "decision_ids": decision_ids,
    })


def _preview_patch_artifact_binding(
    root: Path,
    *,
    patch_target: Path,
    relative_path: str,
) -> Dict[str, Any]:
    if relative_path != ".agenticdome/scaffold/guided-integration.patch":
        raise RuntimeError("CI dry-run preview patch artifact path mismatch.")
    if patch_target != _safe_agenticdome_artifact_output(root, relative_path):
        raise RuntimeError("CI dry-run preview patch artifact path changed after preflight validation.")
    if not patch_target.is_file() or patch_target.is_symlink():
        raise RuntimeError("CI dry-run preview patch artifact is missing or unsafe.")
    content = patch_target.read_bytes()
    return _json_ready({
        "schema": "agenticdome.ci-dry-run-preview-patch-artifact.v1",
        "path": relative_path,
        "source_edit_preview": True,
        "source_upload": False,
        "sha256": hashlib.sha256(content).hexdigest(),
        "bytes": len(content),
    })


def _bind_report_import_artifacts(
    root: Path,
    *,
    inspection_target: Path,
    verification_target: Path,
    report_sha256: str,
) -> Dict[str, Any]:
    if not re.fullmatch(r"[0-9a-f]{64}", str(report_sha256)):
        raise RuntimeError("CI dry-run report digest is missing or invalid.")
    inspection = _load_artifact_json(inspection_target, "inspection")
    verification = _load_artifact_json(verification_target, "verification")
    if inspection.get("source_upload") is True or verification.get("source_upload") is True:
        raise RuntimeError("CI dry-run artifacts must not require source upload.")
    unsafe_verification_flags = [
        key
        for key in (
            "automatic_push",
            "automatic_merge",
            "automatic_commit",
            "automatic_deploy",
            "deployment",
        )
        if verification.get(key) is True
    ]
    if unsafe_verification_flags:
        raise RuntimeError(
            "CI dry-run verification artifact is not review-only: "
            + ", ".join(sorted(unsafe_verification_flags))
        )

    inspection["source_upload"] = False
    inspection["ai_integration_report_sha256"] = report_sha256
    inspection.pop("report_sha256", None)
    inspection["report_sha256"] = _artifact_sha256(inspection)

    verification["source_upload"] = False
    verification["ai_integration_report_sha256"] = report_sha256
    verification["inspection_report_sha256"] = inspection["report_sha256"]
    verification.pop("report_sha256", None)
    verification["report_sha256"] = _artifact_sha256(verification)

    onboarding_cli._write_json(inspection_target, inspection)
    onboarding_cli._write_json(verification_target, verification)
    return _json_ready({
        "schema": "agenticdome.ci-dry-run-import-binding.v1",
        "portal_import_binding": True,
        "source_upload": False,
        "ai_integration_report_sha256": report_sha256,
        "inspection_report_sha256": inspection["report_sha256"],
        "verification_report_sha256": verification["report_sha256"],
        "inspection": str(inspection_target.relative_to(root)),
        "verification": str(verification_target.relative_to(root)),
    })


def _ci_report_artifact_binding(
    root: Path,
    *,
    report_target: Path,
    manifest_target: Path,
) -> Dict[str, Any]:
    manifest = _load_artifact_json(manifest_target, "report manifest")
    report_relative = str(report_target.relative_to(root))
    manifest_relative = str(manifest_target.relative_to(root))
    if manifest.get("schema") != "agenticdome.integration-report-manifest.v1":
        raise RuntimeError("CI dry-run report manifest has an unsupported schema.")
    if manifest.get("report") != "AgenticDome_Integration.md" or report_relative != "AgenticDome_Integration.md":
        raise RuntimeError("CI dry-run report artifact must be AgenticDome_Integration.md.")
    if not report_target.is_file() or report_target.is_symlink():
        raise RuntimeError("CI dry-run report artifact is missing or unsafe.")
    if not manifest_target.is_file() or manifest_target.is_symlink():
        raise RuntimeError("CI dry-run report manifest artifact is missing or unsafe.")
    report_content = report_target.read_bytes()
    manifest_content = manifest_target.read_bytes()
    report_sha256 = hashlib.sha256(report_content).hexdigest()
    unsafe_flags = [
        key
        for key in (
            "source_upload",
            "automatic_push",
            "automatic_merge",
            "automatic_commit",
            "automatic_deploy",
            "deployment",
        )
        if manifest.get(key) is not False
    ]
    if unsafe_flags:
        raise RuntimeError(
            "CI dry-run report manifest is not review-only: " + ", ".join(sorted(unsafe_flags))
        )
    if manifest.get("activation_status") != "pending_operator_checks":
        raise RuntimeError("CI dry-run report manifest has an unsupported activation status.")
    if manifest.get("report_sha256") != report_sha256:
        raise RuntimeError("CI dry-run report artifact digest does not match its import manifest.")
    if manifest.get("report_bytes") != len(report_content):
        raise RuntimeError("CI dry-run report artifact size does not match its import manifest.")
    return _json_ready({
        "schema": "agenticdome.ci-dry-run-report-artifact.v1",
        "report": report_relative,
        "report_manifest": manifest_relative,
        "expected_report_name": "AgenticDome_Integration.md",
        "portal_import_binding": True,
        "source_upload": False,
        "report_sha256": report_sha256,
        "report_bytes": len(report_content),
        "report_manifest_sha256": hashlib.sha256(manifest_content).hexdigest(),
    })


def _ci_portal_import_evidence(
    *,
    report_import: Mapping[str, Any],
    report_artifact: Mapping[str, Any],
) -> Dict[str, Any]:
    report_sha256 = str(report_artifact.get("report_sha256") or "")
    if report_sha256 != report_import.get("ai_integration_report_sha256"):
        raise RuntimeError("CI dry-run portal import evidence report digest mismatch.")
    return _json_ready({
        "schema": "agenticdome.ci-dry-run-portal-import.v1",
        "portal_import_binding": True,
        "review_only": True,
        "source_upload": False,
        "activation_status": "pending_operator_checks",
        "report": report_artifact.get("report"),
        "report_sha256": report_sha256,
        "report_manifest": report_artifact.get("report_manifest"),
        "report_manifest_sha256": report_artifact.get("report_manifest_sha256"),
        "inspection": report_import.get("inspection"),
        "inspection_report_sha256": report_import.get("inspection_report_sha256"),
        "verification": report_import.get("verification"),
        "verification_report_sha256": report_import.get("verification_report_sha256"),
    })


def _assert_generated_artifacts_have_no_secrets(root: Path, artifact_paths: Mapping[str, Path]) -> None:
    for name, path in artifact_paths.items():
        if not path.is_file() or path.is_symlink():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise RuntimeError(f"CI dry-run {name} artifact must be readable text for secret screening.") from exc
        if name != "preview patch":
            for env_name in LEGACY_SECRET_ENV_KEYS:
                if env_name in text:
                    relative = path.relative_to(root)
                    raise RuntimeError(
                        f"CI dry-run {name} artifact contains legacy secret environment name {env_name} "
                        f"at {relative}; remove it before publishing CI artifacts."
                    )
        for pattern in GENERATED_ARTIFACT_SECRET_VALUE_PATTERNS:
            if pattern.search(text):
                relative = path.relative_to(root)
                raise RuntimeError(
                    f"CI dry-run {name} artifact appears to contain a credential value at {relative}; "
                    "remove it before publishing CI artifacts."
                )


def _ci_summary_markdown(summary: Mapping[str, Any]) -> str:
    artifacts = summary.get("artifacts") if isinstance(summary.get("artifacts"), Mapping) else {}
    canary = summary.get("canary_proof") if isinstance(summary.get("canary_proof"), Mapping) else {}
    ci = summary.get("ci_federation") if isinstance(summary.get("ci_federation"), Mapping) else {}
    source_control = summary.get("source_control") if isinstance(summary.get("source_control"), Mapping) else {}
    portal_import = summary.get("portal_import") if isinstance(summary.get("portal_import"), Mapping) else {}
    lines = [
        "AgenticDome integration preview completed.",
        "",
        f"- Status: {summary.get('status', 'unknown')}",
        f"- Source upload: {'yes' if summary.get('source_upload') else 'no'}",
        f"- Push, merge or deploy: {'no' if not summary.get('automatic_push') and not summary.get('automatic_merge') and not summary.get('automatic_deploy') and not summary.get('deployment') else 'needs review'}",
        f"- Source edits applied: {summary.get('source_edits_applied', 'unknown')}",
        f"- Preview source edits: {summary.get('preview_source_edits', 'unknown')}",
        f"- Branch evidence: `{(summary.get('review_branch_contract') or {}).get('branch', summary.get('started_from_branch', 'unknown'))}` at `{(summary.get('review_branch_contract') or {}).get('head', summary.get('started_from_head', 'unknown'))}`",
        f"- Source-control check: branch unchanged {'yes' if source_control.get('branch_unchanged') is True else 'no'}, HEAD unchanged {'yes' if source_control.get('head_unchanged') is True else 'no'}",
        f"- OIDC federation: {ci.get('status', 'unknown')} ({ci.get('provider', 'unknown')})",
        f"- Canary proof: {canary.get('status', 'unknown')}",
        f"- Integration plan: `{artifacts.get('integration_plan', '.agenticdome/integration-plan.json')}`",
        f"- Report: `{artifacts.get('report', 'AgenticDome_Integration.md')}`",
        f"- Portal import: `{portal_import.get('report', artifacts.get('report', 'AgenticDome_Integration.md'))}` SHA-256 `{portal_import.get('report_sha256', 'unknown')}` with manifest `{portal_import.get('report_manifest', artifacts.get('report_manifest', '.agenticdome/report-manifest.json'))}`",
        f"- Summary: `{artifacts.get('summary', '.agenticdome/ci-dry-run-summary.json')}`",
        f"- Evidence manifest: `{artifacts.get('ci_manifest', '.agenticdome/ci-dry-run-manifest.json')}`",
    ]
    lines.extend([
        "",
        "Generated changes must stay on a local `agenticdome/*` review branch until a human reviews them.",
    ])
    return "\n".join(lines) + "\n"


def export_integration_report(root: Path, *, output: str = "AgenticDome_Integration.md",
                              plan: Optional[Mapping[str, Any]] = None,
                              verification: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    root = root.resolve()
    target = _safe_integration_report_output(root, output)
    _assert_integration_report_overwrite_safe(root, target)
    plan = plan or _load_cached_plan(root) or onboarding_cli.integration_plan(root)
    verification_path = _safe_agenticdome_artifact_output(root, ".agenticdome/verification.json")
    if verification is None and verification_path.is_file():
        verification = json.loads(verification_path.read_text(encoding="utf-8"))
    counts = _counts_for_report(plan, verification)
    lines = [
        "# AgenticDome Integration",
        "",
        f"Workload scope: `{_workload_scope_label(root)}`",
        "",
        "Evidence status: LOCAL REPORT ONLY - operator review and runtime proof remain required before activation.",
        "",
        "This report is generated from local AgenticDome assistant tools. It contains counts and evidence references, not source code or secrets.",
        "",
        "## Frameworks and selected hooks",
        "| Framework (and installed version) | Evidence file | Selected AgenticDome hook | Attachment file:line / test |",
        "| --- | --- | --- | --- |",
        *_framework_rows(plan),
        "",
        "## Changes made",
        "| File | What changed | Point IDs | Verification |",
        "| --- | --- | --- | --- |",
        *_change_rows(plan),
        "",
        "## Interception summary",
        "| Category | Confirmed points found | Already attached before this change | Newly attached | Still unprotected | Live action paths proven |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    totals = {"found": 0, "existing": 0, "new": 0, "unprotected": 0, "live": 0}
    for index, category in enumerate(INTERCEPTION_CATEGORIES, 1):
        row = counts.get(category, {"found": 0, "existing": 0, "new": 0, "unprotected": 0, "live": 0})
        for key in totals:
            totals[key] += int(row[key])
        lines.append(
            f"| **{index}. {category}** | {row['found']} | {row['existing']} | {row['new']} | "
            f"{row['unprotected']} | {row['live']} |"
        )
    lines.extend([
        f"| Grand total | {totals['found']} | {totals['existing']} | {totals['new']} | {totals['unprotected']} | {totals['live']} |",
        "",
        "## Local review branch evidence",
        "| Evidence | Value |",
        "| --- | --- |",
    ])
    review_contract = _report_review_branch_contract(root)
    lines.extend([
        f"| Contract schema | `{review_contract['schema']}` |",
        f"| Current branch | `{review_contract['branch']}` |",
        f"| Current HEAD | `{review_contract['head']}` |",
        f"| Local review branch | {'yes' if review_contract['local_review_branch'] else 'no'} |",
        "| Automatic push, merge, commit or deploy | no |",
        "| Source edits from this export step | none |",
        "",
    ])
    lines.extend([
        "## Runtime configuration handoff",
        "| Required value | Code read site (file:line) | Exact operator-owned configuration file or external system | Status/action |",
        "| --- | --- | --- | --- |",
        "| AGENTICDOME_API_BASE | AgenticDome SDK runtime configuration | Not found - operator must identify | REQUIRED BEFORE LIVE |",
        "| AGENTICDOME_TENANT_ID | AgenticDome SDK runtime configuration | Not found - operator must identify | REQUIRED BEFORE LIVE |",
        "| Workload identity / CI OIDC | AgenticDome SDK federation exchange | Stage 2 trust rule and deployment binding | PREFERRED KEYLESS PATH |",
        "| Legacy SDK API credential | AgenticDome SDK runtime configuration | Secret manager fallback only | NOT REQUIRED WHEN KEYLESS IDENTITY IS VERIFIED |",
        "",
        "## Source assessment scope",
        "| Runtime source paths | ASSESSED | AgenticDome coding-assistant tools |",
        "| Production activation | PENDING | Operator |",
        "",
        "## MUST Do Steps to Activate Firewall",
        "| Step | Exact file or system | Operator action | Verification/status |",
        "| 1. Review local diff | local review branch | Review generated changes before merge | NOT ASSESSED |",
        "| 2. Runtime settings | deployment environment | Bind the assigned runtime identity and mode | NOT ASSESSED |",
        "| 3. Safe staging proof | staging workload | Prove ALLOWED and BLOCKED on the real path | NOT ASSESSED |",
        "",
    ])
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(lines), encoding="utf-8")
    os.chmod(target, 0o600)
    activation_status = "pending_operator_checks"
    manifest = _write_report_manifest(root, target, plan, activation_status)
    return _json_ready({
        "status": "report_written",
        "output": str(target.relative_to(root)),
        "manifest": manifest["manifest"],
        "report_sha256": manifest["report_sha256"],
        "report_bytes": manifest["report_bytes"],
        "source_upload": False,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "activation_status": activation_status,
        "review_branch_contract": manifest["review_branch_contract"],
        "source_control": manifest["source_control"],
    })


def write_ci_templates(root: Path, *, github: str = ".github/workflows/agenticdome-integration.yml",
                       gitlab: str = ".gitlab/agenticdome-integration.yml",
                       instructions_dir: str = ".agenticdome/assistant-instructions") -> Dict[str, Any]:
    root = root.resolve()
    git_root = _git_root(root)
    before_branch = _current_branch(git_root)
    before_head = _git(git_root, "rev-parse", "HEAD").stdout.strip()
    before_status = _git_status_entries(git_root)
    artifact_prefix = _ci_dry_run_artifact_prefix(root, git_root)
    workload_path = _ci_workload_path(root, git_root)
    github_target = _safe_repo_ci_output(git_root, github, provider="github")
    gitlab_target = _safe_repo_ci_output(git_root, gitlab, provider="gitlab")
    _assert_distinct_ci_template_paths({"github": github_target, "gitlab": gitlab_target}, git_root)
    template_targets = [
        (github_target, _render_ci_template(GITHUB_ACTION_TEMPLATE, workload_path)),
        (gitlab_target, _render_ci_template(GITLAB_CI_TEMPLATE, workload_path)),
    ]
    for provider, content in (("github", template_targets[0][1]), ("gitlab", template_targets[1][1])):
        _assert_ci_template_identity_contract(provider, content)
    instruction_root = _safe_relative_output(root, instructions_dir + "/README.md", allowed_roots=(".agenticdome",)).parent
    instruction_targets = [
        (
            _safe_relative_output(root, str(instruction_root / f"{name}.md"), allowed_roots=(".agenticdome",)),
            content,
        )
        for name, content in ASSISTANT_INSTRUCTIONS.items()
    ]
    manifest_target = _safe_agenticdome_artifact_output(root, ".agenticdome/ci-template-manifest.json")
    for target, _ in template_targets:
        provider = "github" if target == github_target else "gitlab"
        _assert_ci_template_overwrite_safe(target, provider=provider)
    for target, _ in instruction_targets:
        _assert_generated_file_overwrite_safe(
            target,
            marker="AgenticDome coding-assistant instructions",
            label="Assistant instruction",
        )
    _assert_ci_template_manifest_overwrite_safe(manifest_target)
    _assert_no_base_branch_carryover_for_review_branch(
        git_root,
        before_branch,
        before_status,
        artifact_prefix=artifact_prefix,
        allowed_dirty_paths=tuple(str(target.relative_to(git_root)) for target, _ in template_targets),
    )
    generated_paths = {
        "github": github_target,
        "gitlab": gitlab_target,
        "manifest": manifest_target,
        **{path.stem: path for path, _ in instruction_targets},
    }
    missing_dirs = _snapshot_missing_artifact_dirs(git_root, generated_paths)
    snapshots = _snapshot_artifact_paths(generated_paths)
    try:
        branch, started_from_branch, started_from_head, branch_created = _ensure_local_review_branch(
            git_root,
            "ci-integration",
        )
        written = []
        for target, content in template_targets:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            written.append(str(target.relative_to(git_root)))
        instruction_root.mkdir(parents=True, exist_ok=True)
        for path, content in instruction_targets:
            path.write_text(content, encoding="utf-8")
            written.append(str(path.relative_to(root)))
        final_head = _git(git_root, "rev-parse", "HEAD").stdout.strip()
        if final_head != started_from_head:
            raise RuntimeError("CI template generation must not commit changes; review branch HEAD changed.")
        review_branch_contract = _review_branch_contract(
            operation="ci_template_generation",
            branch=branch,
            head=final_head,
            local_review_branch=True,
            started_from_branch=started_from_branch,
            started_from_head=started_from_head,
            branch_created=branch_created,
            source_edits_allowed=True,
        )
        manifest = _write_ci_template_manifest(
            root,
            template_targets={"github": github_target, "gitlab": gitlab_target},
            instruction_targets={path.stem: path for path, _ in instruction_targets},
            workload_path=workload_path,
            review_branch_contract=review_branch_contract,
            oidc_expected=True,
        )
        written.append(manifest["manifest"])
        return _json_ready({
            "status": "templates_written",
            "files": written,
            "manifest": manifest["manifest"],
            "manifest_sha256": manifest["manifest_sha256"],
            "automatic_push": False,
            "automatic_merge": False,
            "automatic_commit": False,
            "automatic_deploy": False,
            "local_review_branch": True,
            "branch": branch,
            "branch_created": branch_created,
            "started_from_branch": started_from_branch,
            "started_from_head": started_from_head,
            "review_branch_contract": review_branch_contract,
            "remote_tracking": False,
            "oidc_expected": True,
            "workload_path": workload_path,
        })
    except Exception:
        _restore_artifact_paths(snapshots)
        _remove_empty_artifact_dirs(missing_dirs)
        _restore_git_position_after_failed_dry_run(git_root, before_branch, before_head)
        raise


def _assert_ci_template_overwrite_safe(path: Path, *, provider: str) -> None:
    if not path.exists():
        return
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("CI template target must be a regular file.")
    try:
        existing = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise RuntimeError("CI template target already exists and is not an AgenticDome-generated text file.") from exc
    if CI_TEMPLATE_GENERATED_MARKER in existing:
        return
    legacy_tokens = [
        "coding-assistant run_ci_dry_run",
        "agenticdome-integration-preview",
        "do not add AgenticDome API keys",
    ]
    if provider == "github":
        legacy_tokens.extend([
            "AgenticDome integration preview",
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            "actions/upload-artifact@v4",
        ])
    elif provider == "gitlab":
        legacy_tokens.extend([
            "agenticdome_integration_preview:",
            "id_tokens:",
            "AGENTICDOME_OIDC",
            "AGENTICDOME_OPEN_REVIEW_MR",
        ])
    else:
        raise RuntimeError("Unknown CI template provider.")
    if all(token in existing for token in legacy_tokens):
        return
    raise RuntimeError(
        "CI template target already exists and is not AgenticDome-generated; "
        "choose a different path or review the existing file first."
    )


TOOLS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "inspect_workload": inspect_workload,
    "get_integration_plan": get_integration_plan,
    "apply_plan_to_review_branch": apply_plan_to_review_branch,
    "run_verification": run_verification,
    "prove_canary": prove_canary,
    "run_ci_dry_run": run_ci_dry_run,
    "export_integration_report": export_integration_report,
    "write_ci_templates": write_ci_templates,
}


def call_tool(name: str, root: Path, arguments: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    if name not in TOOLS:
        raise RuntimeError("Unknown AgenticDome coding-assistant tool.")
    kwargs = _normalise_tool_arguments(name, arguments)
    return TOOLS[name](root.resolve(), **kwargs)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="agenticdome coding-assistant")
    parser.add_argument("tool", nargs="?", choices=("manifest", "mcp-server", *TOOL_NAMES), default="manifest")
    parser.add_argument("--path", default=".")
    parser.add_argument("--arguments", help="JSON object with tool arguments.")
    parser.add_argument("--output", help="Shortcut for tools that write one output path.")
    args = parser.parse_args(argv)
    root = Path(args.path).resolve()
    if args.tool == "manifest":
        print(json.dumps(tool_manifest(), indent=2, sort_keys=True))
        return 0
    if args.tool == "mcp-server":
        return serve_mcp_stdio(root)
    try:
        arguments = parse_cli_arguments(args.tool, args.arguments, output=args.output)
        result = call_tool(args.tool, root, arguments)
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

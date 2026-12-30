import importlib.metadata
import json
import os
import subprocess
import sys
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from agenticdome_sdk.attestation import canonical_json, ensure_attestation_key


def test_startup_report_signs_only_registered_workload_metadata(tmp_path, monkeypatch):
    from base64 import b64decode
    from urllib.parse import urlsplit
    from urllib.request import Request

    requests = []

    class FakeOpener:
        def open(self, request: Request, timeout=None):
            target = urlsplit(request.full_url)
            requests.append((target.path, dict(request.header_items()), json.loads(request.data.decode("utf-8"))))

            class Response:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            return Response()

    monkeypatch.setattr("urllib.request.build_opener", lambda *_args, **_kwargs: FakeOpener())
    project_state = tmp_path / ".agenticdome"
    _, public_key = ensure_attestation_key(project_state)
    workload = str(uuid4())
    state = project_state / "connect-session.json"
    state.write_text(json.dumps({
        "schema": "agenticdome.connect-state.v1", "tenant_id": "fixture-tenant", "workload_uuid": workload,
        "portal": "http://127.0.0.1:1", "access_token": "inert-token-never-sent",
    }), encoding="utf-8")
    state.chmod(0o600)
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENTICDOME_")}
    monkeypatch.chdir(tmp_path)
    for key in tuple(os.environ):
        if key.startswith("AGENTICDOME_"):
            monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    from agenticdome_sdk import _startup_report, auto, protect

    assert _startup_report._connection() is not None
    assert _startup_report.enabled() is True
    submitted_reports = []
    monkeypatch.setattr(
        _startup_report.StartupReporter,
        "submit",
        lambda _self, report: submitted_reports.append(report),
    )
    auto._finder = None
    try:
        protect()
        assert submitted_reports
        report_count = len(submitted_reports)
        monkeypatch.setenv("AGENTICDOME_MODE", "local_sim")
        assert _startup_report.enabled() is False
        protect()
        assert len(submitted_reports) == report_count
        monkeypatch.delenv("AGENTICDOME_MODE")
        monkeypatch.setenv("AGENTICDOME_EVIDENCE_ENABLED", "false")
        assert _startup_report.enabled() is False
        protect()
        assert len(submitted_reports) == report_count
    finally:
        auto._finder = None

    from agenticdome_sdk import specialists
    monkeypatch.setenv("AGENTICDOME_SPECIALIST_DISCOVERY", "1")
    monkeypatch.setattr(specialists, "_rows", [])
    monkeypatch.setattr(specialists, "_notify", None)
    assert specialists.register_handlers({"weekly_report": object()}, "python", parent="router") == 1
    _startup_report.StartupReporter()._send({
        "schema": "agenticdome.python-hooks.v1",
        "launch_id": "fixture-launch",
        "started_at": 100.0,
        "observed_at": 101.0,
        "hooked": [],
        "skipped": [],
        "not_found": [],
        "not_available": [],
        "disabled": [],
    })

    [(path, headers, claims)] = requests
    assert claims["specialists"] == [{"id":"weekly_report", "framework":"python", "source":"startup", "parent":"router"}]
    assert path == "/api/agentguard/runtime/startup-hook-report"
    assert "Authorization" not in headers
    assert claims["schema"] == "agenticdome.startup-hook-report.v1"
    assert claims["workload_uuid"] == workload
    assert claims["tenant_id"] == "fixture-tenant"
    assert claims["sdk"] == "python"
    try:
        version = importlib.metadata.version("agenticdome-python-sdk")
    except importlib.metadata.PackageNotFoundError:
        version = None
    assert claims.get("sdk_version") == version
    assert claims["started_at_ms"] <= claims["observed_at_ms"]
    assert "inert-token-never-sent" not in json.dumps(claims)
    assert "pid" not in claims
    signature = b64decode(claims.pop("signature"), validate=True)
    key = serialization.load_pem_public_key(public_key.encode("ascii"))
    key.verify(signature, canonical_json(claims), padding.PKCS1v15(), hashes.SHA256())
    assert "canary_proof" not in claims


def test_startup_report_sends_bounded_canary_proof_summary(tmp_path, monkeypatch):
    from base64 import b64decode
    from urllib.request import Request

    requests = []

    project_state = tmp_path / ".agenticdome"
    private_key, public_key = ensure_attestation_key(project_state)
    workload = str(uuid4())
    from agenticdome_sdk import _startup_report

    class FakeOpener:
        def open(self, request: Request, timeout=None):
            requests.append((request.full_url, json.loads(request.data.decode("utf-8")), timeout))

            class Response:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            return Response()

    monkeypatch.setattr(
        _startup_report,
        "_connection",
        lambda: ("http://127.0.0.1:1", "fixture-tenant", workload, private_key),
    )
    monkeypatch.setattr("urllib.request.build_opener", lambda *_args, **_kwargs: FakeOpener())

    _startup_report.StartupReporter()._send({
        "schema": "agenticdome.python-hooks.v1",
        "launch_id": "a" * 32,
        "started_at": 100.0,
        "observed_at": 101.0,
        "hooked": [],
        "skipped": [],
        "not_found": [],
        "disabled": [],
        "not_available": [],
        "canary_proof": {
            "schema": "agenticdome.canary-proof.v1",
            "status": "passed",
            "proof_sha256": "b" * 64,
            "framework_path": "agenticdome_sdk.auto.protect",
            "observed_at": "2026-12-06T00:00:00+00:00",
            "total_latency_ms": 12.345,
            "decision_ids": ["dec-blocked", "dec-allowed"],
            "attempts": [{"handler_result": {"case": "allowed"}}],
            "signature": "do-not-forward",
            "action_path_events": [{"tool_args": {"amount": "1000.00"}}],
            "action_path": {
                "decision_count": 2,
                "handler_attempt_count": 1,
                "live_decisions": 2,
                "ordered_handler_evidence": True,
                "sdk_decision_path": True,
                "sdk_action_boundary_verified": True,
                "policy_context_verified": True,
                "request_shape_verified": True,
                "runtime_canary_rule_verified": True,
                "hook_modules": ["agenticdome_sdk.generic_python"],
            },
        },
    })

    [(url, claims, timeout)] = requests
    assert url == "http://127.0.0.1:1/api/agentguard/runtime/startup-hook-report"
    assert timeout == 2
    proof = claims["canary_proof"]
    assert proof == {
        "schema": "agenticdome.canary-proof.v1",
        "status": "passed",
        "proof_sha256": "b" * 64,
        "framework_path": "agenticdome_sdk.auto.protect",
        "observed_at": "2026-12-06T00:00:00+00:00",
        "total_latency_ms": 12.345,
        "action_path": {
            "decision_count": 2,
            "handler_attempt_count": 1,
            "live_decisions": 2,
            "ordered_handler_evidence": True,
            "sdk_decision_path": True,
            "sdk_action_boundary_verified": True,
            "policy_context_verified": True,
            "request_shape_verified": True,
            "runtime_canary_rule_verified": True,
        },
    }
    payload = json.dumps(claims)
    assert "inert-token-never-sent" not in payload
    assert "dec-blocked" not in payload
    assert "do-not-forward" not in payload
    assert "1000.00" not in payload
    signature = b64decode(claims.pop("signature"), validate=True)
    key = serialization.load_pem_public_key(public_key.encode("ascii"))
    key.verify(signature, canonical_json(claims), padding.PKCS1v15(), hashes.SHA256())


def test_startup_report_preserves_bedrock_unsupported_package_metadata(tmp_path):
    env = {key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")}
    from agenticdome_sdk import __file__ as sdk_file
    from agenticdome_sdk._startup_report import _metadata
    from pathlib import Path

    env.update(
        PYTHONPATH=str(Path(sdk_file).parent.parent),
        XDG_CACHE_HOME=str(tmp_path / "cache"),
        AGENTICDOME_SURFACES="tool_call,tool_result,handoff",
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_EVIDENCE_ENABLED="false",
    )
    command = [
        sys.executable,
        "-c",
        "import json, botocore.client; from agenticdome_sdk import protect; print(json.dumps(protect()))",
    ]
    completed = subprocess.run(command, env=env, cwd=tmp_path, capture_output=True, check=True, timeout=10)
    report = json.loads(completed.stdout.splitlines()[-1])
    unavailable = {
        row["surface"]: _metadata(row) for row in report["not_available"]
        if row["framework"] == "bedrock"
    }
    assert set(unavailable) == {"tool_call", "tool_result", "handoff"}
    assert all(row["package"] == "boto3" for row in unavailable.values())
    assert all(row["version"] == importlib.metadata.version("boto3") for row in unavailable.values())
    assert "action-group wrapper" in unavailable["tool_call"]["reason"]
    assert "native tool-result lifecycle event" in unavailable["tool_result"]["reason"]
    assert "handoff or delegation events" in unavailable["handoff"]["reason"]
    assert all("pid" not in row for row in unavailable.values())


def test_startup_report_preserves_mcp_unsupported_package_metadata(tmp_path):
    env = {key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")}
    from agenticdome_sdk import __file__ as sdk_file
    from agenticdome_sdk._startup_report import _metadata
    from pathlib import Path

    env.update(
        PYTHONPATH=str(Path(sdk_file).parent.parent),
        XDG_CACHE_HOME=str(tmp_path / "cache"),
        AGENTICDOME_SURFACES="input,model_call,handoff,retrieval,output",
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_EVIDENCE_ENABLED="false",
    )
    command = [
        sys.executable,
        "-c",
        """
import json
import sys
import types

if "jsonschema" not in sys.modules:
    jsonschema = types.ModuleType("jsonschema")
    class ValidationError(Exception):
        pass
    class SchemaError(Exception):
        pass
    def validate(*args, **kwargs):
        return None
    jsonschema.ValidationError = ValidationError
    jsonschema.SchemaError = SchemaError
    jsonschema.validate = validate
    sys.modules["jsonschema"] = jsonschema

import mcp.client.session
from agenticdome_sdk import protect
print(json.dumps(protect()))
""",
    ]
    completed = subprocess.run(command, env=env, cwd=tmp_path, capture_output=True, check=True, timeout=10)
    report = json.loads(completed.stdout.splitlines()[-1])
    unavailable = {
        row["surface"]: _metadata(row) for row in report["not_available"]
        if row["framework"] == "mcp" and "raw MCP client boundary" in row["entry_point"]
    }
    assert set(unavailable) == {"input", "model_call", "handoff", "retrieval", "output"}
    assert all(row["package"] == "mcp" for row in unavailable.values())
    assert all(row["version"] == importlib.metadata.version("mcp") for row in unavailable.values())
    assert "upstream prompt" in unavailable["input"]["reason"]
    assert "does not call an LLM" in unavailable["model_call"]["reason"]
    assert "no native agent delegation" in unavailable["handoff"]["reason"]
    assert "no separate native retrieval lifecycle" in unavailable["retrieval"]["reason"]
    assert "final response" in unavailable["output"]["reason"]
    assert all("pid" not in row for row in unavailable.values())


def test_startup_report_preserves_fastmcp_unsupported_package_metadata(tmp_path):
    env = {key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")}
    from agenticdome_sdk import __file__ as sdk_file
    from agenticdome_sdk._startup_report import _metadata
    from pathlib import Path

    env.update(
        PYTHONPATH=str(Path(sdk_file).parent.parent),
        XDG_CACHE_HOME=str(tmp_path / "cache"),
        AGENTICDOME_SURFACES="input,model_call,handoff,retrieval,output",
        AGENTICDOME_MODE="local_sim",
        AGENTICDOME_EVIDENCE_ENABLED="false",
    )
    command = [
        sys.executable,
        "-c",
        """
import json
import sys
import types

if "jsonschema" not in sys.modules:
    jsonschema = types.ModuleType("jsonschema")
    class ValidationError(Exception):
        pass
    class SchemaError(Exception):
        pass
    def validate(*args, **kwargs):
        return None
    jsonschema.ValidationError = ValidationError
    jsonschema.SchemaError = SchemaError
    jsonschema.validate = validate
    sys.modules["jsonschema"] = jsonschema

from mcp.server.fastmcp.tools.base import Tool

for native_hook in (
    "before_agent_run",
    "before_model",
    "after_run",
    "input_guardrails",
    "output_guardrails",
    "handoff",
    "retriever",
):
    assert not hasattr(Tool, native_hook), native_hook

from agenticdome_sdk import protect
print(json.dumps(protect()))
""",
    ]
    completed = subprocess.run(command, env=env, cwd=tmp_path, capture_output=True, check=True, timeout=10)
    report = json.loads(completed.stdout.splitlines()[-1])
    unavailable = {
        row["surface"]: _metadata(row) for row in report["not_available"]
        if row["framework"] == "mcp" and "FastMCP server tool handler boundary" in row["entry_point"]
    }
    assert set(unavailable) == {"input", "model_call", "handoff", "retrieval", "output"}
    assert all(row["package"] == "mcp" for row in unavailable.values())
    assert all(row["version"] == importlib.metadata.version("mcp") for row in unavailable.values())
    assert "upstream prompt" in unavailable["input"]["reason"]
    assert "does not call an LLM" in unavailable["model_call"]["reason"]
    assert "no native agent delegation" in unavailable["handoff"]["reason"]
    assert "no separate native retrieval lifecycle" in unavailable["retrieval"]["reason"]
    assert "final response" in unavailable["output"]["reason"]
    assert all("pid" not in row for row in unavailable.values())


def test_large_catalog_still_reports_version_and_attached_tools():
    from agenticdome_sdk._startup_report import _bound_claims, _wire_metadata

    entry = {"framework": "custom-python", "entry_point": "app.lookup", "reason": "explicit_decorator"}
    claims = {"sdk_version": "1.2.55", "hooked": [_wire_metadata(entry)],
              "not_available": [_wire_metadata({**entry, "reason": "This surface is unavailable."})],
              "not_found": [{"framework": "fixture", "entry_point": "x" * 240} for _ in range(144)],
              "disabled": [{"framework": "fixture", "entry_point": "y" * 240} for _ in range(60)]}
    _bound_claims(claims)
    assert len(canonical_json(claims)) < 15000
    assert claims["hooked"] == [entry]
    assert claims["sdk_version"] == "1.2.55"
    assert claims["not_available"][0]["reason"] == "surface_unavailable"
    for state, total in (("not_found", 144), ("disabled", 60)):
        assert len(claims[state]) <= 32
        assert len(claims[state]) + claims["omitted_hooks"][state] == total


def test_local_connect_binds_decisions_only_for_matching_private_registration(tmp_path, monkeypatch):
    from agenticdome_sdk import _startup_report as reports
    monkeypatch.chdir(tmp_path)
    for name in list(os.environ):
        if name.startswith("AGENTICDOME_"):
            monkeypatch.delenv(name)
    directory = tmp_path / ".agenticdome"
    ensure_attestation_key(directory)
    uuid = str(uuid4())
    state = directory / "connect-session.json"
    state.write_text(json.dumps({
        "schema": "agenticdome.connect-state.v1", "tenant_id": "2", "workload_uuid": uuid,
        "portal": "https://portal.example",
    }))
    state.chmod(0o600)
    key = "AGENTICDOME_WORKLOAD_UUID"
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "3")
    reports.bind_connected_workload()
    assert key not in os.environ
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "2")
    monkeypatch.setenv("AGENTICDOME_CONTROL_PLANE_URL", "https://another.example")
    reports.bind_connected_workload()
    assert key not in os.environ
    monkeypatch.delenv("AGENTICDOME_CONTROL_PLANE_URL")
    other = str(uuid4())
    monkeypatch.setenv(key, other)
    reports.bind_connected_workload()
    assert os.environ[key] == other
    monkeypatch.delenv(key)
    reports.bind_connected_workload()
    assert os.environ[key] == uuid


def test_forked_worker_reports_its_own_canary(monkeypatch):
    from types import SimpleNamespace
    from agenticdome_sdk import auto
    recorded = []
    finder = SimpleNamespace(_canary_proof={"status": "passed"}, reported_pid=-1,
                             publish=lambda: recorded.append("worker"),
                             report=lambda: {"pid": os.getpid()}, record_canary=recorded.append)
    monkeypatch.setattr(auto, "_finder", finder)
    monkeypatch.setattr(auto, "_run_startup_canary", lambda report: {"status": "incomplete"})
    monkeypatch.setattr(auto, "_lock", auto._lock)
    auto._after_fork()
    assert finder._canary_proof is None
    assert recorded == []
    auto.report_worker_startup()
    assert recorded == ["worker", {"status": "incomplete"}]


def test_gunicorn_role_survives_exec_but_not_fork(monkeypatch, tmp_path):
    import os
    from agenticdome_sdk import _launch, auto
    captured = {}
    monkeypatch.setattr(os, "chdir", lambda *_: None)
    monkeypatch.setattr(os, "execvpe", lambda exe, args, env: captured.update(env))
    _launch.launch_python(tmp_path, ["python", "-m", "gunicorn", "main:app"])
    marker = "AGENTICDOME_GUNICORN_MASTER_PID"
    monkeypatch.setenv(marker, captured[marker])
    finder = auto._HookFinder()
    assert finder.report()["process_role"] == "supervisor"
    assert auto._run_startup_canary(finder.report()) is None
    monkeypatch.setenv(marker, str(os.getpid() + 1))
    assert "process_role" not in finder.report()


def test_mounted_proof_key_is_read_only(tmp_path):
    from agenticdome_sdk.attestation import ensure_attestation_key, mounted_attestation_key
    private, public = ensure_attestation_key(tmp_path)
    path = tmp_path / "attestation-private.pem"
    (tmp_path / "attestation-public.pem").unlink()
    assert mounted_attestation_key(path) == (private, public)
    assert list(tmp_path.iterdir()) == [path]


def test_canary_pipe_consumed_once(monkeypatch):
    from agenticdome_sdk import canary
    import os
    reader, writer = os.pipe()
    with os.fdopen(writer, "wb") as stream:
        stream.write(b"test-only")
    monkeypatch.setenv("AGENTICDOME_CANARY_KEY_FD", str(reader))
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kw: kw)
    assert canary._startup_client()["api_key"] == "test-only"
    assert "AGENTICDOME_CANARY_KEY_FD" not in os.environ
    assert "api_key" not in canary._startup_client()

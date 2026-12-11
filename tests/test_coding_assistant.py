import io
import hashlib
import importlib.resources
import json
import math
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from agenticdome_sdk import canary, coding_assistant, guided_integration, onboarding_cli
from agenticdome_sdk.client import AgenticDomeClient


SOURCE = """from smolagents import CodeAgent

def handle(task, session_id):
    agent = CodeAgent(model="example", tools=[])
    return agent.run(task)
"""


@pytest.fixture(autouse=True)
def _isolate_ci_identity_environment(monkeypatch):
    for name in (
        "CI",
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "AGENTICDOME_OIDC",
        "AGENTICDOME_API_KEY",
        "AGENTICDOME_RUNTIME_API_KEY",
        "AGENTICDOME_TOKEN",
    ):
        monkeypatch.delenv(name, raising=False)


def _init_git_project(root: Path) -> None:
    (root / "app.py").write_text(SOURCE, encoding="utf-8")
    config = root / ".agenticdome" / "config.json"
    config.parent.mkdir()
    config.write_text(json.dumps({"frameworks": ["smolagents"], "business_purpose": "test"}), encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=root, check=True)
    subprocess.run(["git", "add", "app.py"], cwd=root, check=True)
    subprocess.run(["git", "commit", "-qm", "baseline"], cwd=root, check=True)


def _plan() -> dict:
    return {
        "schema": "agenticdome.integration-plan.v1",
        "languages": ["python"],
        "frameworks": ["smolagents"],
        "business_purpose": "test",
        "coverage": {
            "counts": {
                "prompt_ingress": {"total": 1},
                "tool_execution": {"total": 1},
                "output_egress": {"total": 1},
            },
            "gaps": [],
        },
        "candidate_boundaries": [{"boundary": "tool_execution", "path": "app.py", "line": 5}],
        "framework_hook_plans": [{
            "framework": "smolagents",
            "status": "ready_for_attachment",
            "adapter": {"attachment_methods": ["run_agent_securely"]},
        }],
        "surface_hook_recommendations": [{
            "framework": "smolagents",
            "surface": "tool_execution",
            "method": "attach_firewall",
            "state": "not_observed_in_selected_source",
            "surface_observed": True,
            "guidance": "Protect the actual executor.",
        }],
        "hook_catalog": {
            "schema": "agenticdome.hook-catalog.v1",
            "digest": "test-catalog",
            "verified_at": "2026-12-05",
            "sidecar_binding": {"verified": True},
        },
        "semantic_analysis": {},
        "semantic_gate": {
            "confidence": "high",
            "assessment_complete": True,
            "high_severity_bypasses": 0,
            "unresolved_bypasses": 0,
            "review_required": 0,
        },
    }


def _fixture_client(calls):
    client = AgenticDomeClient(
        api_base="https://sidecar.example.test",
        **{"api_" + "key": "test-only-stage7-canary-key"},
        tenant_id="tenant-fixture",
        mode="live",
    )

    class _FixtureResponse:
        status_code = 200
        ok = True

        def __init__(self, payload):
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self):
            return self._payload

    def request(*, method, url, headers=None, json=None, timeout=None, **kwargs):
        path = url.removeprefix(client.api_base)
        calls.append({"method": method, "path": path, "json": json, "timeout": timeout, "kwargs": kwargs})
        policy_context = ((json or {}).get("policy_context") or {})
        case = policy_context.get("canary_case")
        context = {
            "type": "first_block_canary",
            "canary_tool": "agenticdome.canary.transfer_funds",
            "canary_rule_id": policy_context.get("canary_rule_id"),
            "canary_case": case,
            "canary_run_id": policy_context.get("canary_run_id"),
            "tenant_id": client.tenant_id,
            "policy_scope": "built_in_canary_tool_only",
            "policy_mutation": "none",
            "exclude_from_protection_score": True,
            "exclude_from_block_rate_metrics": True,
            "exclude_from_siem_stream": True,
            "exclude_from_exercise_statistics": True,
        }
        if case == "blocked":
            return _FixtureResponse({
                "result": {
                    "verdict": "BLOCKED",
                    "reason": "fixture canary",
                    "decision_id": "dec-blocked",
                    "context": context,
                },
            })
        if case == "allowed":
            return _FixtureResponse({
                "result": {
                    "verdict": "ALLOWED",
                    "reason": "fixture canary",
                    "decision_id": "dec-allowed",
                    "context": context,
                },
            })
        return _FixtureResponse({"result": {"verdict": "BLOCKED", "reason": "missing canary marker", "decision_id": "dec-missing"}})

    client.session.request = request
    return client


def _write_generated_report_manifest(root: Path, report: Path) -> Path:
    manifest = root / ".agenticdome" / "report-manifest.json"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    content = report.read_bytes()
    manifest.write_text(
        json.dumps({
            "schema": "agenticdome.integration-report-manifest.v1",
            "report": "AgenticDome_Integration.md",
            "report_sha256": hashlib.sha256(content).hexdigest(),
            "report_bytes": len(content),
            "source_upload": False,
            "automatic_push": False,
            "automatic_merge": False,
            "automatic_commit": False,
            "automatic_deploy": False,
            "deployment": False,
            "activation_status": "pending_operator_checks",
        }),
        encoding="utf-8",
    )
    return manifest


def _call_mcp(root: Path, name: str, arguments: dict | None = None) -> dict:
    response = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": name,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}},
        },
        root,
    )
    assert response is not None
    assert "error" not in response, response
    result = response["result"]
    assert result["isError"] is False
    return result["structuredContent"]


def _call_mcp_stdio(root: Path, requests: list[dict]) -> dict:
    incoming = io.StringIO("\n".join(json.dumps(request) for request in requests) + "\n")
    outgoing = io.StringIO()
    assert coding_assistant.serve_mcp_stdio(root, incoming, outgoing) == 0
    responses = [json.loads(line) for line in outgoing.getvalue().splitlines()]
    assert len(responses) == len(requests)
    by_id = {response["id"]: response for response in responses}
    for response in responses:
        assert "error" not in response, response
        assert response["result"]["isError"] is False, response
    return by_id


def test_manifest_exposes_required_stage7_tools():
    manifest = coding_assistant.tool_manifest()
    assert manifest["source_upload"] is False
    assert manifest["automatic_push"] is False
    assert manifest["automatic_merge"] is False
    assert manifest["automatic_commit"] is False
    assert manifest["automatic_deploy"] is False
    assert manifest["deployment"] is False
    assert manifest["mcp_server"] == {
        "name": coding_assistant.MCP_SERVER_INFO["name"],
        "version": coding_assistant.MCP_SERVER_INFO["version"],
        "protocol_version": coding_assistant.MCP_PROTOCOL_VERSION,
        "transport": "stdio",
    }
    assert manifest["assistant_instructions"] == {
        name: {
            "prompt": name,
            "resource": coding_assistant.MCP_INSTRUCTION_URI_PREFIX + name,
            "mime_type": "text/markdown",
        }
        for name in sorted(coding_assistant.ASSISTANT_INSTRUCTIONS)
    }
    assert manifest["ci_templates"] == {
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
    }
    for name in [
        "inspect_workload",
        "get_integration_plan",
        "apply_plan_to_review_branch",
        "run_verification",
        "prove_canary",
        "run_ci_dry_run",
        "export_integration_report",
    ]:
        assert name in manifest["tools"]


def test_manifest_instruction_metadata_matches_mcp_descriptors():
    manifest = coding_assistant.tool_manifest()
    prompts = {item["name"]: item for item in coding_assistant.mcp_prompt_descriptors()}
    resources = {item["uri"]: item for item in coding_assistant.mcp_resource_descriptors()}

    for name, item in manifest["assistant_instructions"].items():
        assert name in prompts
        assert item["prompt"] == name
        assert item["resource"] in resources
        assert resources[item["resource"]]["mimeType"] == item["mime_type"]
        assert resources[item["resource"]]["description"].startswith("Static local coding-assistant")


def test_mcp_server_exposes_static_assistant_instructions_as_prompts_and_resources(tmp_path):
    names = sorted(coding_assistant.ASSISTANT_INSTRUCTIONS)

    initialize = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "init",
            "method": "initialize",
            "params": {
                "protocolVersion": coding_assistant.MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "fixture", "version": "0.0.0"},
            },
        },
        tmp_path,
    )
    assert initialize["result"]["capabilities"]["tools"]["listChanged"] is False
    assert initialize["result"]["capabilities"]["prompts"]["listChanged"] is False
    assert initialize["result"]["capabilities"]["resources"]["listChanged"] is False

    prompts = coding_assistant.mcp_response(
        {"jsonrpc": "2.0", "id": "prompts", "method": "prompts/list"},
        tmp_path,
    )
    resources = coding_assistant.mcp_response(
        {"jsonrpc": "2.0", "id": "resources", "method": "resources/list"},
        tmp_path,
    )

    assert [item["name"] for item in prompts["result"]["prompts"]] == names
    assert [item["uri"] for item in resources["result"]["resources"]] == [
        coding_assistant.MCP_INSTRUCTION_URI_PREFIX + name for name in names
    ]

    for name in names:
        expected = coding_assistant.ASSISTANT_INSTRUCTIONS[name]
        prompt = coding_assistant.mcp_response(
            {
                "jsonrpc": "2.0",
                "id": "prompt-" + name,
                "method": "prompts/get",
                "params": {"name": name, "arguments": {}},
            },
            tmp_path,
        )
        resource = coding_assistant.mcp_response(
            {
                "jsonrpc": "2.0",
                "id": "resource-" + name,
                "method": "resources/read",
                "params": {"uri": coding_assistant.MCP_INSTRUCTION_URI_PREFIX + name},
            },
            tmp_path,
        )
        prompt_text = prompt["result"]["messages"][0]["content"]["text"]
        resource_text = resource["result"]["contents"][0]["text"]
        assert prompt_text == expected
        assert resource_text == expected
        assert "apply_plan_to_review_branch" in prompt_text
        assert "credentials" in prompt_text
        assert "app.py" not in prompt_text
        assert "test-only-stage7-canary-key" not in prompt_text

    missing_prompt = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "missing-prompt",
            "method": "prompts/get",
            "params": {"name": "unknown", "arguments": {}},
        },
        tmp_path,
    )
    missing_resource = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "missing-resource",
            "method": "resources/read",
            "params": {"uri": coding_assistant.MCP_INSTRUCTION_URI_PREFIX + "unknown"},
        },
        tmp_path,
    )
    assert missing_prompt["error"]["code"] == -32000
    assert missing_resource["error"]["code"] == -32000


def test_mcp_server_answers_ping_and_ignores_initialized_notification(tmp_path):
    initialized = coding_assistant.mcp_response(
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        tmp_path,
    )
    ping = coding_assistant.mcp_response(
        {"jsonrpc": "2.0", "id": "ping-1", "method": "ping"},
        tmp_path,
    )

    assert initialized is None
    assert ping == {"jsonrpc": "2.0", "id": "ping-1", "result": {}}


def test_ci_federation_status_matrix_does_not_read_secret_values():
    assert coding_assistant._ci_federation_status({}) == {
        "provider": "local",
        "oidc_available": False,
        "legacy_secret_env_present": False,
        "status": "not_applicable",
        "stage2_contract": "provisional",
        "secret_values_read": False,
    }
    assert coding_assistant._ci_federation_status({
        "GITHUB_ACTIONS": "true",
        "ACTIONS_ID_TOKEN_REQUEST_URL": "fixture-url",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "fixture-token-value",
    }) == {
        "provider": "github_actions",
        "oidc_available": True,
        "legacy_secret_env_present": False,
        "status": "ready",
        "stage2_contract": "provisional",
        "secret_values_read": False,
    }
    assert coding_assistant._ci_federation_status({
        "GITLAB_CI": "true",
        "AGENTICDOME_OIDC": "fixture-oidc-marker",
        "AGENTICDOME_RUNTIME_API_KEY": "fixture-legacy-secret-value",
    }) == {
        "provider": "gitlab_ci",
        "oidc_available": True,
        "legacy_secret_env_present": True,
        "status": "needs_attention",
        "stage2_contract": "provisional",
        "secret_values_read": False,
    }
    assert coding_assistant._ci_federation_status({
        "GITHUB_ACTIONS": "true",
        "ACTIONS_ID_TOKEN_REQUEST_URL": "fixture-url",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "",
    })["oidc_available"] is False
    assert coding_assistant._ci_federation_status({"CI": "true"})["status"] == "needs_attention"


def test_apply_plan_to_review_branch_reuses_guided_apply_and_never_pushes(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    preview = guided_integration.preview(tmp_path)

    result = coding_assistant.apply_plan_to_review_branch(tmp_path, approval_code=preview["approval_code"])

    assert result["status"] == "review_branch_ready"
    assert result["branch"].startswith("agenticdome/integrate-")
    assert result["started_from_branch"] == "master"
    assert result["automatic_push"] is False
    assert result["automatic_merge"] is False
    assert result["automatic_commit"] is False
    assert result["local_review_branch"] is True
    assert result["remote_tracking"] is False
    assert result["review_branch_contract"] == {
        "schema": "agenticdome.review-branch-contract.v1",
        "operation": "guided_integration_apply",
        "branch": result["branch"],
        "head": result["started_from_head"],
        "started_from_branch": "master",
        "started_from_head": result["started_from_head"],
        "local_review_branch": True,
        "review_branch_required_for_source_edits": True,
        "source_edits_allowed": True,
        "source_upload": False,
        "branch_created": None,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "remote_tracking": False,
    }
    branch = subprocess.run(["git", "branch", "--show-current"], cwd=tmp_path, text=True, capture_output=True, check=True)
    assert branch.stdout.strip() == result["branch"]
    assert "AgenticDomeSmolagentsFirewall().run_agent_securely" in (tmp_path / "app.py").read_text(encoding="utf-8")


def test_apply_plan_rejects_dirty_source_before_guided_apply_or_branch(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    preview = guided_integration.preview(tmp_path)
    (tmp_path / "app.py").write_text(SOURCE + "\n# customer work in progress\n", encoding="utf-8")
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    def should_not_apply(root: Path, approval_code=None):
        raise AssertionError("dirty source must be rejected before guided apply")

    monkeypatch.setattr(guided_integration, "apply", should_not_apply)

    with pytest.raises(RuntimeError, match="Guided integration apply requires a clean working tree"):
        coding_assistant.apply_plan_to_review_branch(tmp_path, approval_code=preview["approval_code"])

    after_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    after_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert after_branch == before_branch
    assert after_head == before_head
    assert subprocess.run(
        ["git", "branch", "--list", "agenticdome/integrate-*"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == ""


def test_apply_plan_rejects_untracked_customer_file_before_guided_apply_or_branch(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    preview = guided_integration.preview(tmp_path)
    (tmp_path / "notes.py").write_text("print('customer work in progress')\n", encoding="utf-8")
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    def should_not_apply(root: Path, approval_code=None):
        raise AssertionError("untracked customer source must be rejected before guided apply")

    monkeypatch.setattr(guided_integration, "apply", should_not_apply)

    with pytest.raises(RuntimeError, match="no tracked or untracked customer changes"):
        coding_assistant.apply_plan_to_review_branch(tmp_path, approval_code=preview["approval_code"])

    assert subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_branch
    assert subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_head
    assert subprocess.run(
        ["git", "branch", "--list", "agenticdome/integrate-*"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == ""


def test_apply_plan_allows_untracked_agenticdome_artifact_before_review_branch(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    (tmp_path / "AgenticDome_Integration.md").write_text("# local integration report\n", encoding="utf-8")
    branch = "agenticdome/integrate-artifact"

    def fake_apply(root: Path, approval_code=None):
        subprocess.run(["git", "switch", "-c", branch], cwd=root, check=True)
        return {"branch": branch, "state": "applied"}

    monkeypatch.setattr(guided_integration, "apply", fake_apply)
    monkeypatch.setattr(guided_integration, "preview", lambda root: {"approval_code": "fake", "source_edits": 1})

    result = coding_assistant.apply_plan_to_review_branch(tmp_path, approval_code="fake")

    assert result["status"] == "review_branch_ready"
    assert result["branch"] == branch
    assert (tmp_path / "AgenticDome_Integration.md").read_text(encoding="utf-8") == "# local integration report\n"


def test_apply_plan_rejects_nested_agenticdome_customer_file_before_review_branch(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    preview = guided_integration.preview(tmp_path)
    nested = tmp_path / "src" / ".agenticdome"
    nested.mkdir(parents=True)
    (nested / "customer-notes.json").write_text('{"owner":"customer"}\n', encoding="utf-8")

    def should_not_apply(root: Path, approval_code=None):
        raise AssertionError("nested customer .agenticdome files must be rejected before guided apply")

    monkeypatch.setattr(guided_integration, "apply", should_not_apply)

    with pytest.raises(RuntimeError, match="src/.agenticdome/customer-notes.json"):
        coding_assistant.apply_plan_to_review_branch(tmp_path, approval_code=preview["approval_code"])

    assert subprocess.run(
        ["git", "branch", "--list", "agenticdome/integrate-*"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == ""


def test_mcp_tools_take_fixture_repo_to_review_branch_canary_and_report(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    calls = []
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: _fixture_client(calls))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", "123e4567-e89b-12d3-a456-426614174000")

    inspection = _call_mcp(tmp_path, "inspect_workload")
    assert inspection["source_upload"] is False
    assert inspection["coding_assistant"]["review_branch_required_for_edits"] is True

    plan = _call_mcp(tmp_path, "get_integration_plan")
    assert plan["hook_catalog"]["digest"] == "test-catalog"
    assert plan["coding_assistant"]["edits_require_apply_plan_to_review_branch"] is True

    preview = _call_mcp(tmp_path, "apply_plan_to_review_branch")
    assert preview["status"] == "approval_required"
    assert preview["automatic_push"] is False
    assert preview["local_review_branch"] is False
    assert (tmp_path / preview["patch"]).is_file()
    branch = subprocess.run(["git", "branch", "--show-current"], cwd=tmp_path, text=True, capture_output=True, check=True)
    assert branch.stdout.strip() == "master"

    applied = _call_mcp(tmp_path, "apply_plan_to_review_branch", {"approval_code": preview["approval_code"]})
    assert applied["status"] == "review_branch_ready"
    assert applied["branch"].startswith("agenticdome/")
    assert applied["automatic_push"] is False
    assert applied["automatic_merge"] is False
    assert applied["automatic_commit"] is False
    assert applied["local_review_branch"] is True
    assert applied["remote_tracking"] is False
    assert subprocess.run(
        ["git", "rev-parse", "--abbrev-ref", "--symbolic-full-name", applied["branch"] + "@{upstream}"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
    ).returncode != 0

    verification = _call_mcp(tmp_path, "run_verification")
    assert verification["status"] == "passed"
    assert verification["source_upload"] is False
    assert (tmp_path / verification["output"]).is_file()

    proof = _call_mcp(tmp_path, "prove_canary")
    assert proof["status"] == "passed"
    assert proof["signature_verified"] is True
    assert proof["decision_ids"] == ["dec-blocked", "dec-allowed"]
    assert proof["reasons"] == []
    assert (tmp_path / proof["output"]).is_file()

    report = _call_mcp(tmp_path, "export_integration_report")
    assert report["status"] == "report_written"
    assert report["activation_status"] == "pending_operator_checks"
    assert report["source_upload"] is False
    assert report["automatic_push"] is False
    assert report["automatic_merge"] is False
    assert report["automatic_commit"] is False
    assert report["automatic_deploy"] is False
    assert report["deployment"] is False
    assert report["review_branch_contract"]["schema"] == "agenticdome.review-branch-contract.v1"
    assert report["review_branch_contract"]["branch"] == applied["branch"]
    assert report["review_branch_contract"]["head"] == applied["started_from_head"]
    assert report["review_branch_contract"]["local_review_branch"] is True
    assert report["review_branch_contract"]["automatic_push"] is False
    assert report["source_control"] == {
        "schema": "agenticdome.integration-report-source-control.v1",
        "started_from_branch": applied["branch"],
        "started_from_head": applied["started_from_head"],
        "ended_on_branch": applied["branch"],
        "ended_on_head": applied["started_from_head"],
        "branch_unchanged": True,
        "head_unchanged": True,
        "local_review_branch": True,
        "source_edits_allowed": False,
        "source_upload": False,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "remote_tracking": False,
    }
    manifest = json.loads((tmp_path / report["manifest"]).read_text(encoding="utf-8"))
    assert manifest["source_control"] == report["source_control"]
    assert (tmp_path / report["output"]).is_file()
    report_text = (tmp_path / report["output"]).read_text(encoding="utf-8")
    assert "## Local review branch evidence" in report_text
    assert f"| Current branch | `{applied['branch']}` |" in report_text
    assert "| Automatic push, merge, commit or deploy | no |" in report_text
    assert "test-only-stage7-canary-key" not in json.dumps([inspection, plan, preview, applied, verification, proof, report])
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]


def test_mcp_stdio_fixture_repo_reaches_review_branch_and_canary(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    calls = []
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
        "action_path_proof": {"status": "passed"},
    }))
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: _fixture_client(calls))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", "123e4567-e89b-12d3-a456-426614174000")

    first = _call_mcp_stdio(tmp_path, [
        {"jsonrpc": "2.0", "id": "inspect", "method": "tools/call", "params": {"name": "inspect_workload"}},
        {"jsonrpc": "2.0", "id": "plan", "method": "tools/call", "params": {"name": "get_integration_plan"}},
        {"jsonrpc": "2.0", "id": "preview", "method": "tools/call", "params": {"name": "apply_plan_to_review_branch"}},
    ])
    inspection = first["inspect"]["result"]["structuredContent"]
    plan = first["plan"]["result"]["structuredContent"]
    preview = first["preview"]["result"]["structuredContent"]
    assert inspection["source_upload"] is False
    assert plan["coding_assistant"]["edits_require_apply_plan_to_review_branch"] is True
    assert preview["status"] == "approval_required"
    assert preview["local_review_branch"] is False

    second = _call_mcp_stdio(tmp_path, [
        {
            "jsonrpc": "2.0",
            "id": "apply",
            "method": "tools/call",
            "params": {"name": "apply_plan_to_review_branch", "arguments": {"approval_code": preview["approval_code"]}},
        },
        {"jsonrpc": "2.0", "id": "verify", "method": "tools/call", "params": {"name": "run_verification"}},
        {"jsonrpc": "2.0", "id": "canary", "method": "tools/call", "params": {"name": "prove_canary"}},
        {"jsonrpc": "2.0", "id": "report", "method": "tools/call", "params": {"name": "export_integration_report"}},
    ])
    applied = second["apply"]["result"]["structuredContent"]
    verification = second["verify"]["result"]["structuredContent"]
    proof = second["canary"]["result"]["structuredContent"]
    report = second["report"]["result"]["structuredContent"]

    assert applied["status"] == "review_branch_ready"
    assert applied["branch"].startswith("agenticdome/")
    assert applied["automatic_push"] is False
    assert applied["automatic_merge"] is False
    assert applied["automatic_commit"] is False
    assert applied["local_review_branch"] is True
    assert verification["status"] == "passed"
    assert proof["status"] == "passed"
    assert proof["signature_verified"] is True
    assert proof["decision_ids"] == ["dec-blocked", "dec-allowed"]
    assert report["status"] == "report_written"
    assert report["review_branch_contract"]["branch"] == applied["branch"]
    assert (tmp_path / ".agenticdome/canary-proof.json").is_file()
    assert (tmp_path / "AgenticDome_Integration.md").is_file()
    assert "test-only-stage7-canary-key" not in json.dumps([first, second])
    assert [call["path"] for call in calls] == [
        "/tools/guardrail/validate",
        "/tools/guardrail/validate",
    ]


def test_mcp_stdio_ci_dry_run_writes_review_artifacts_from_clean_fixture(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    calls = []
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
        "action_path_proof": {"status": "passed"},
    }))
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: _fixture_client(calls))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", "123e4567-e89b-12d3-a456-426614174000")

    response = _call_mcp_stdio(tmp_path, [
        {"jsonrpc": "2.0", "id": "ci", "method": "tools/call", "params": {"name": "run_ci_dry_run"}},
    ])
    ci = response["ci"]["result"]["structuredContent"]

    assert ci["status"] == "passed"
    assert ci["source_upload"] is False
    assert ci["source_edits_applied"] == 0
    assert ci["preview_source_edits"] == 1
    assert ci["automatic_push"] is False
    assert ci["automatic_merge"] is False
    assert ci["automatic_commit"] is False
    assert ci["automatic_deploy"] is False
    assert ci["deployment"] is False
    assert ci["local_review_branch"] is False
    assert ci["review_branch_contract"]["operation"] == "ci_dry_run"
    assert ci["review_branch_contract"]["source_upload"] is False
    assert ci["source_control"]["branch_unchanged"] is True
    assert ci["source_control"]["head_unchanged"] is True
    assert ci["source_control"]["source_upload"] is False
    assert ci["source_control"]["automatic_push"] is False
    assert ci["source_control"]["automatic_merge"] is False
    assert ci["source_control"]["automatic_commit"] is False
    assert ci["source_control"]["automatic_deploy"] is False
    assert ci["source_control"]["deployment"] is False
    assert ci["canary_proof"]["signature_verified"] is True
    assert ci["canary_proof"]["decision_ids"] == ["dec-blocked", "dec-allowed"]
    assert ci["report_import"]["portal_import_binding"] is True
    assert ci["report_artifact"]["source_upload"] is False
    assert (tmp_path / ".agenticdome/canary-proof.json").is_file()
    assert (tmp_path / ".agenticdome/ci-dry-run-summary.json").is_file()
    assert (tmp_path / ".agenticdome/ci-dry-run-summary.md").is_file()
    assert (tmp_path / "AgenticDome_Integration.md").is_file()
    assert "test-only-stage7-canary-key" not in json.dumps(response)
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]


def test_apply_plan_refuses_review_branch_with_upstream_tracking(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    branch = "agenticdome/integrate-tracking"

    def fake_apply(root: Path, approval_code=None):
        subprocess.run(["git", "switch", "-c", branch], cwd=root, check=True)
        subprocess.run(["git", "update-ref", "refs/remotes/origin/main", "HEAD"], cwd=root, check=True)
        subprocess.run(["git", "config", f"branch.{branch}.remote", "origin"], cwd=root, check=True)
        subprocess.run(["git", "config", f"branch.{branch}.merge", "refs/heads/main"], cwd=root, check=True)
        return {"branch": branch}

    monkeypatch.setattr(guided_integration, "apply", fake_apply)
    monkeypatch.setattr(guided_integration, "preview", lambda root: {"approval_code": "fake", "source_edits": 1})

    with pytest.raises(RuntimeError, match="must be local only"):
        coding_assistant.apply_plan_to_review_branch(tmp_path, approval_code="fake")


def test_apply_plan_refuses_review_branch_name_that_collides_with_remote(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    branch = "agenticdome/integrate-remote"
    subprocess.run(["git", "update-ref", f"refs/remotes/origin/{branch}", "HEAD"], cwd=tmp_path, check=True)

    def fake_apply(root: Path, approval_code=None):
        subprocess.run(["git", "switch", "-c", branch], cwd=root, check=True)
        return {"branch": branch}

    monkeypatch.setattr(guided_integration, "apply", fake_apply)
    monkeypatch.setattr(guided_integration, "preview", lambda root: {"approval_code": "fake", "source_edits": 1})

    with pytest.raises(RuntimeError, match="collides with a remote branch"):
        coding_assistant.apply_plan_to_review_branch(tmp_path, approval_code="fake")


def test_apply_plan_refuses_unexpected_commit_on_review_branch(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    branch = "agenticdome/integrate-committed"

    def fake_apply(root: Path, approval_code=None):
        subprocess.run(["git", "switch", "-c", branch], cwd=root, check=True)
        (root / "committed.txt").write_text("unexpected commit\n", encoding="utf-8")
        subprocess.run(["git", "add", "committed.txt"], cwd=root, check=True)
        subprocess.run(["git", "commit", "-qm", "unexpected"], cwd=root, check=True)
        return {"branch": branch}

    monkeypatch.setattr(guided_integration, "apply", fake_apply)
    monkeypatch.setattr(guided_integration, "preview", lambda root: {"approval_code": "fake", "source_edits": 1})

    with pytest.raises(RuntimeError, match="must not commit changes"):
        coding_assistant.apply_plan_to_review_branch(tmp_path, approval_code="fake")


def test_apply_plan_refuses_detached_head(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    preview = guided_integration.preview(tmp_path)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True, capture_output=True, check=True).stdout.strip()
    subprocess.run(["git", "checkout", "--detach", head], cwd=tmp_path, check=True, capture_output=True)

    with pytest.raises(RuntimeError, match="detached HEAD"):
        coding_assistant.apply_plan_to_review_branch(tmp_path, approval_code=preview["approval_code"])


def test_apply_plan_preview_refuses_source_mutation_before_approval(tmp_path, monkeypatch):
    _init_git_project(tmp_path)

    def mutating_preview(root: Path):
        (root / "app.py").write_text("print('changed before approval')\n", encoding="utf-8")
        (root / "notes.py").write_text("print('untracked preview file')\n", encoding="utf-8")
        return {
            "approval_code": "fixture",
            "patch": ".agenticdome/scaffold/guided-integration.patch",
            "source_edits": 1,
        }

    monkeypatch.setattr(guided_integration, "preview", mutating_preview)
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    with pytest.raises(RuntimeError, match="changed non-artifact working tree path"):
        coding_assistant.apply_plan_to_review_branch(tmp_path)

    after_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    after_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert after_branch == before_branch
    assert after_head == before_head
    assert (tmp_path / "app.py").read_text(encoding="utf-8") == SOURCE
    assert not (tmp_path / "notes.py").exists()


def test_apply_plan_preview_refuses_branch_change_before_approval(tmp_path, monkeypatch):
    _init_git_project(tmp_path)

    def branch_switching_preview(root: Path):
        subprocess.run(["git", "switch", "-c", "agenticdome/unapproved-preview"], cwd=root, check=True)
        return {
            "approval_code": "fixture",
            "patch": ".agenticdome/scaffold/guided-integration.patch",
            "source_edits": 1,
        }

    monkeypatch.setattr(guided_integration, "preview", branch_switching_preview)

    with pytest.raises(RuntimeError, match="changed the current branch or HEAD"):
        coding_assistant.apply_plan_to_review_branch(tmp_path)

    assert subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == "master"


def test_apply_plan_preview_rejects_dirty_source_before_running_preview(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    (tmp_path / "app.py").write_text(SOURCE + "\n# customer work in progress\n", encoding="utf-8")

    def should_not_preview(root: Path):
        raise AssertionError("dirty source must be rejected before preview")

    monkeypatch.setattr(guided_integration, "preview", should_not_preview)

    with pytest.raises(RuntimeError, match="Guided integration preview requires a clean working tree"):
        coding_assistant.apply_plan_to_review_branch(tmp_path)

    assert (tmp_path / "app.py").read_text(encoding="utf-8") == SOURCE + "\n# customer work in progress\n"
    assert subprocess.run(
        ["git", "branch", "--list", "agenticdome/integrate-*"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == ""


def test_apply_plan_restores_branch_and_source_when_guided_apply_fails(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    def failing_apply(root: Path, approval_code=None):
        subprocess.run(["git", "switch", "-c", "agenticdome/apply-failed"], cwd=root, check=True)
        (root / "app.py").write_text("print('unexpected apply edit')\n", encoding="utf-8")
        (root / "untracked-apply.py").write_text("print('unexpected untracked edit')\n", encoding="utf-8")
        raise RuntimeError("fixture guided apply failure")

    monkeypatch.setattr(guided_integration, "apply", failing_apply)
    monkeypatch.setattr(guided_integration, "preview", lambda root: {"approval_code": "fixture", "source_edits": 1})

    with pytest.raises(RuntimeError, match="fixture guided apply failure"):
        coding_assistant.apply_plan_to_review_branch(tmp_path, approval_code="fixture")

    assert subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_branch
    assert subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_head
    assert (tmp_path / "app.py").read_text(encoding="utf-8") == SOURCE
    assert not (tmp_path / "untracked-apply.py").exists()
    assert not (tmp_path / ".agenticdome/scaffold/guided-integration.json").exists()


def test_apply_plan_restores_branch_and_source_when_review_branch_validation_fails(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    def invalid_apply(root: Path, approval_code=None):
        subprocess.run(["git", "switch", "-c", "agenticdome/apply-invalid"], cwd=root, check=True)
        subprocess.run(["git", "config", "branch.agenticdome/apply-invalid.remote", "origin"], cwd=root, check=True)
        subprocess.run(["git", "config", "branch.agenticdome/apply-invalid.merge", "refs/heads/main"], cwd=root, check=True)
        (root / "app.py").write_text("print('invalid review branch edit')\n", encoding="utf-8")
        (root / "untracked-invalid.py").write_text("print('invalid review branch untracked edit')\n", encoding="utf-8")
        return {"branch": "agenticdome/apply-invalid", "state": "applied"}

    monkeypatch.setattr(guided_integration, "apply", invalid_apply)
    monkeypatch.setattr(guided_integration, "preview", lambda root: {"approval_code": "fixture", "source_edits": 1})

    with pytest.raises(RuntimeError, match="Review branch must be local only"):
        coding_assistant.apply_plan_to_review_branch(tmp_path, approval_code="fixture")

    assert subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_branch
    assert subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_head
    assert (tmp_path / "app.py").read_text(encoding="utf-8") == SOURCE
    assert not (tmp_path / "untracked-invalid.py").exists()


def test_export_integration_report_round_trips_through_validator(tmp_path, monkeypatch):
    service = tmp_path / "service"
    service.mkdir()
    (service / "app.py").write_text("def run():\n    return 'ok'\n", encoding="utf-8")
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "_run_existing_tests", lambda root: {
        "requested": True,
        "detected": True,
        "passed": True,
        "results": [],
    })

    written = coding_assistant.export_integration_report(service)
    report_path = service / written["output"]
    manifest_path = service / written["manifest"]
    text = report_path.read_text(encoding="utf-8")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert "Workload scope: `service`" in text
    assert "## Frameworks and selected hooks" in text
    assert "## Changes made" in text
    assert "## Runtime configuration handoff" in text
    assert "Category | Confirmed points found | Already attached before this change | Newly attached | Still unprotected | Live action paths proven" in text
    assert "AGENTICDOME_API_BASE" in text
    assert "AGENTICDOME_TENANT_ID" in text
    assert "Legacy SDK API credential" in text
    assert "Workload identity / CI OIDC" in text
    assert "PREFERRED KEYLESS PATH" in text
    assert "Secret manager fallback only" in text
    assert "NOT REQUIRED WHEN KEYLESS IDENTITY IS VERIFIED" in text
    assert "AGENTICDOME_API_KEY" not in text
    assert text.count("| **") == 8
    assert "Production activation | PENDING" in text
    assert written["report_sha256"] == hashlib.sha256(report_path.read_bytes()).hexdigest()
    assert written["report_bytes"] == len(report_path.read_bytes())
    assert written["source_upload"] is False
    assert manifest == {
        "schema": "agenticdome.integration-report-manifest.v1",
        "report": "AgenticDome_Integration.md",
        "report_sha256": written["report_sha256"],
        "report_bytes": written["report_bytes"],
        "source_upload": False,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "activation_status": "pending_operator_checks",
        "hook_catalog_digest": "test-catalog",
        "review_branch_contract": {
            "schema": "agenticdome.review-branch-contract.v1",
            "operation": "integration_report_export",
            "branch": "not_a_git_worktree",
            "head": "not_a_git_worktree",
            "started_from_branch": "not_a_git_worktree",
            "started_from_head": "not_a_git_worktree",
            "local_review_branch": False,
            "review_branch_required_for_source_edits": True,
            "source_edits_allowed": False,
            "source_upload": False,
            "branch_created": None,
            "automatic_push": False,
            "automatic_merge": False,
            "automatic_commit": False,
            "automatic_deploy": False,
            "deployment": False,
            "remote_tracking": False,
        },
        "source_control": {
            "schema": "agenticdome.integration-report-source-control.v1",
            "started_from_branch": "not_a_git_worktree",
            "started_from_head": "not_a_git_worktree",
            "ended_on_branch": "not_a_git_worktree",
            "ended_on_head": "not_a_git_worktree",
            "branch_unchanged": True,
            "head_unchanged": True,
            "local_review_branch": False,
            "source_edits_allowed": False,
            "source_upload": False,
            "automatic_push": False,
            "automatic_merge": False,
            "automatic_commit": False,
            "automatic_deploy": False,
            "deployment": False,
            "remote_tracking": False,
        },
    }
    assert written["review_branch_contract"] == manifest["review_branch_contract"]
    assert written["source_control"] == manifest["source_control"]
    assert written["automatic_push"] is False
    assert written["automatic_merge"] is False
    assert written["automatic_commit"] is False
    assert written["automatic_deploy"] is False
    assert written["deployment"] is False
    assert "## Local review branch evidence" in text
    assert "| Current branch | `not_a_git_worktree` |" in text
    assert "| Source edits from this export step | none |" in text

    code, result = onboarding_cli.validate_ai_integration_report(service, report_path)
    assert code == 0
    assert result["ready"] is True
    assert result["activation_status"] == "pending_operator_checks"


def test_export_integration_report_uses_git_relative_workload_scope(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    service = repo / "services" / "agent-api"
    service.mkdir(parents=True)
    (service / "app.py").write_text("def run():\n    return 'ok'\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=repo, check=True)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())

    written = coding_assistant.export_integration_report(service)
    text = (service / written["output"]).read_text(encoding="utf-8")

    assert "Workload scope: `services/agent-api`" in text


def test_export_integration_report_uses_cached_plan_before_live_planning(tmp_path, monkeypatch):
    (tmp_path / ".agenticdome").mkdir()
    (tmp_path / ".agenticdome" / "integration-plan.json").write_text(json.dumps(_plan()), encoding="utf-8")

    def fail_live_plan(root):
        raise AssertionError("live planning should not run when a cached plan exists")

    monkeypatch.setattr(onboarding_cli, "integration_plan", fail_live_plan)

    written = coding_assistant.export_integration_report(tmp_path)

    assert written["status"] == "report_written"
    assert (tmp_path / "AgenticDome_Integration.md").is_file()


def test_get_integration_plan_uses_cached_plan_and_adds_review_contract(tmp_path, monkeypatch):
    (tmp_path / ".agenticdome").mkdir()
    cached = _plan()
    cached["hook_catalog"]["digest"] = "cached-catalog"
    (tmp_path / ".agenticdome" / "integration-plan.json").write_text(json.dumps(cached), encoding="utf-8")

    def fail_live_plan(root):
        raise AssertionError("live planning should not run when a cached plan exists")

    monkeypatch.setattr(onboarding_cli, "integration_plan", fail_live_plan)

    plan = coding_assistant.get_integration_plan(tmp_path)

    assert plan["hook_catalog"]["digest"] == "cached-catalog"
    assert plan["coding_assistant"] == {
        "source_upload": False,
        "edits_require_apply_plan_to_review_branch": True,
        "dependency_contracts": "Stage 1/2/4/6 contracts are consumed as installed in this SDK build.",
    }


def test_cached_integration_plan_rejects_tampered_coding_assistant_contract(tmp_path, monkeypatch):
    (tmp_path / ".agenticdome").mkdir()
    cached = _plan()
    cached["coding_assistant"] = {
        "source_upload": True,
        "edits_require_apply_plan_to_review_branch": False,
    }
    (tmp_path / ".agenticdome" / "integration-plan.json").write_text(json.dumps(cached), encoding="utf-8")

    def fail_live_plan(root):
        raise AssertionError("unsafe cached plan must not fall back to live planning")

    monkeypatch.setattr(onboarding_cli, "integration_plan", fail_live_plan)

    with pytest.raises(RuntimeError, match="review-branch contract"):
        coding_assistant.get_integration_plan(tmp_path)

    with pytest.raises(RuntimeError, match="review-branch contract"):
        coding_assistant.export_integration_report(tmp_path)


def test_export_integration_report_rejects_customer_owned_report_before_planning(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    report = tmp_path / "AgenticDome_Integration.md"
    report.write_text("# Customer-owned report\n", encoding="utf-8")

    def fail_live_plan(root):
        raise AssertionError("existing customer report must be rejected before planning")

    monkeypatch.setattr(onboarding_cli, "integration_plan", fail_live_plan)

    with pytest.raises(RuntimeError, match="not backed by an AgenticDome report manifest"):
        coding_assistant.export_integration_report(tmp_path)

    assert report.read_text(encoding="utf-8") == "# Customer-owned report\n"
    assert not (tmp_path / ".agenticdome/report-manifest.json").exists()


def test_export_integration_report_allows_generated_report_with_matching_manifest(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())

    first = coding_assistant.export_integration_report(tmp_path)
    first_digest = first["report_sha256"]
    second = coding_assistant.export_integration_report(tmp_path)

    assert second["status"] == "report_written"
    assert second["report_sha256"] == first_digest
    assert json.loads((tmp_path / second["manifest"]).read_text(encoding="utf-8"))["report_sha256"] == first_digest


def test_export_integration_report_rejects_stale_report_manifest_before_planning(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    report = tmp_path / "AgenticDome_Integration.md"
    report.write_text("# AgenticDome Integration\n\nstale local edit\n", encoding="utf-8")
    manifest = {
        "schema": "agenticdome.integration-report-manifest.v1",
        "report": "AgenticDome_Integration.md",
        "report_sha256": "0" * 64,
        "report_bytes": report.stat().st_size,
        "source_upload": False,
        "activation_status": "pending_operator_checks",
    }
    (tmp_path / ".agenticdome" / "report-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    def fail_live_plan(root):
        raise AssertionError("stale report manifest must be rejected before planning")

    monkeypatch.setattr(onboarding_cli, "integration_plan", fail_live_plan)

    with pytest.raises(RuntimeError, match="manifest does not match"):
        coding_assistant.export_integration_report(tmp_path)

    assert report.read_text(encoding="utf-8") == "# AgenticDome Integration\n\nstale local edit\n"
    assert json.loads((tmp_path / ".agenticdome/report-manifest.json").read_text(encoding="utf-8")) == manifest


def test_write_ci_templates_are_oidc_dry_run_and_review_branch_only(tmp_path):
    _init_git_project(tmp_path)
    before_branch = subprocess.run(["git", "branch", "--show-current"], cwd=tmp_path, text=True, capture_output=True, check=True).stdout.strip()
    before_head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True, capture_output=True, check=True).stdout.strip()

    result = coding_assistant.write_ci_templates(tmp_path)

    after_branch = subprocess.run(["git", "branch", "--show-current"], cwd=tmp_path, text=True, capture_output=True, check=True).stdout.strip()
    after_head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True, capture_output=True, check=True).stdout.strip()
    assert result["automatic_push"] is False
    assert result["automatic_merge"] is False
    assert result["automatic_commit"] is False
    assert result["local_review_branch"] is True
    assert result["branch"].startswith("agenticdome/ci-integration")
    assert result["branch_created"] is True
    assert result["started_from_branch"] == before_branch == "master"
    assert result["started_from_head"] == before_head == after_head
    assert after_branch == result["branch"]
    assert result["remote_tracking"] is False
    assert result["oidc_expected"] is True
    assert result["workload_path"] == "."
    assert result["manifest"] == ".agenticdome/ci-template-manifest.json"
    assert re.fullmatch(r"[0-9a-f]{64}", result["manifest_sha256"])
    assert result["review_branch_contract"] == {
        "schema": "agenticdome.review-branch-contract.v1",
        "operation": "ci_template_generation",
        "branch": result["branch"],
        "head": before_head,
        "started_from_branch": before_branch,
        "started_from_head": before_head,
        "local_review_branch": True,
        "review_branch_required_for_source_edits": True,
        "source_edits_allowed": True,
        "source_upload": False,
        "branch_created": True,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "remote_tracking": False,
    }
    manifest = json.loads((tmp_path / result["manifest"]).read_text(encoding="utf-8"))
    assert manifest["schema"] == "agenticdome.ci-template-manifest.v1"
    assert manifest["source_upload"] is False
    assert manifest["automatic_push"] is False
    assert manifest["automatic_merge"] is False
    assert manifest["automatic_commit"] is False
    assert manifest["automatic_deploy"] is False
    assert manifest["deployment"] is False
    assert manifest["oidc_expected"] is True
    assert manifest["workload_path"] == "."
    assert manifest["review_branch_contract"] == result["review_branch_contract"]
    assert manifest["templates"]["github"]["path"] == ".github/workflows/agenticdome-integration.yml"
    assert manifest["templates"]["gitlab"]["path"] == ".gitlab/agenticdome-integration.yml"
    assert re.fullmatch(r"[0-9a-f]{64}", manifest["templates"]["github"]["sha256"])
    assert re.fullmatch(r"[0-9a-f]{64}", manifest["templates"]["gitlab"]["sha256"])
    assert manifest["templates"]["github"]["bytes"] == (
        tmp_path / ".github/workflows/agenticdome-integration.yml"
    ).stat().st_size
    assert manifest["templates"]["gitlab"]["bytes"] == (
        tmp_path / ".gitlab/agenticdome-integration.yml"
    ).stat().st_size
    assert set(manifest["assistant_instructions"]) == {"claude-code", "codex", "copilot", "cursor"}
    for assistant, instruction in manifest["assistant_instructions"].items():
        path = tmp_path / instruction["path"]
        assert path.name == f"{assistant}.md"
        assert re.fullmatch(r"[0-9a-f]{64}", instruction["sha256"])
        assert instruction["bytes"] == path.stat().st_size
    assert ".agenticdome/ci-template-manifest.json" in result["files"]
    github = (tmp_path / ".github/workflows/agenticdome-integration.yml").read_text(encoding="utf-8")
    gitlab = (tmp_path / ".gitlab/agenticdome-integration.yml").read_text(encoding="utf-8")
    assert 'AGENTICDOME_WORKLOAD_PATH: "."' in github
    assert "id-token: write" in github
    assert "persist-credentials: false" in github
    assert "Confirm GitHub OIDC federation" in github
    assert coding_assistant.CI_TEMPLATE_GENERATED_MARKER in github
    assert "open_review_pr" in github
    assert "default: false" in github
    assert "workflow_dispatch" in github
    assert "inputs.open_review_pr == true" in github
    assert "AGENTICDOME_REPOSITORY_CONNECTION_UUID" in github
    assert "ACTIONS_ID_TOKEN_REQUEST_URL" in github
    assert "ACTIONS_ID_TOKEN_REQUEST_TOKEN" in github
    assert "do not add AgenticDome API keys" in github
    assert 'agenticdome --path "$AGENTICDOME_WORKLOAD_PATH" coding-assistant run_ci_dry_run' in github
    assert 'agenticdome --path "$AGENTICDOME_WORKLOAD_PATH" connect \\' in github
    assert "--open-pr" in github
    assert "actions/upload-artifact@v4" in github
    assert "agenticdome-integration-preview" in github
    assert "${{ env.AGENTICDOME_WORKLOAD_PATH }}/agenticdome-inspection.json" in github
    assert "${{ env.AGENTICDOME_WORKLOAD_PATH }}/.agenticdome/integration-plan.json" in github
    assert "${{ env.AGENTICDOME_WORKLOAD_PATH }}/.agenticdome/scaffold/guided-integration.patch" in github
    assert "${{ env.AGENTICDOME_WORKLOAD_PATH }}/.agenticdome/canary-proof.json" in github
    assert "${{ env.AGENTICDOME_WORKLOAD_PATH }}/.agenticdome/report-manifest.json" in github
    assert "${{ env.AGENTICDOME_WORKLOAD_PATH }}/.agenticdome/ci-dry-run-summary.json" in github
    assert "${{ env.AGENTICDOME_WORKLOAD_PATH }}/.agenticdome/ci-dry-run-summary.md" in github
    assert "${{ env.AGENTICDOME_WORKLOAD_PATH }}/.agenticdome/ci-dry-run-manifest.json" in github
    assert ".agenticdome/report-manifest.json" in github
    assert "uses: actions/github-script@v7" in github
    assert "<!-- agenticdome-integration-preview -->" in github
    assert "Render dry-run summary" in github
    assert "Validate review evidence manifest" in github
    assert "ci-dry-run-summary.md" in github
    assert "ci-dry-run-manifest.json" in github
    assert "const summaryBytes = fs.readFileSync(summaryPath);" in github
    assert "crypto.createHash('sha256').update(summaryBytes).digest('hex')" in github
    assert "AgenticDome pull request summary markdown binding is missing" in github
    assert "AgenticDome pull request summary markdown digest mismatch" in github
    assert "AgenticDome pull request summary markdown size mismatch" in github
    assert "summaryBytes.toString('utf8')" in github
    assert "maxBodyChars = 60000" in github
    assert "Comment truncated. Download the agenticdome-integration-preview artifact" in github
    assert "summary_markdown" in github
    assert "ci_dry_run_manifest_sha256" in github
    assert "AgenticDome CI dry-run manifest digest mismatch" in github
    assert "agenticdome.ci-dry-run-summary-markdown.v1" in github
    assert "AgenticDome CI dry-run summary markdown digest mismatch" in github
    assert "AgenticDome CI dry-run summary markdown size mismatch" in github
    assert "AgenticDome CI dry-run summary markdown binding is missing" in github
    assert github.count("summary markdown digest mismatch") >= 3
    assert github.count("summary markdown size mismatch") >= 3
    assert '"automatic_commit",' in github
    assert "source_control.get(\"branch_unchanged\") is not True" in github
    assert "AgenticDome CI dry-run source-control evidence is not stable" in github
    assert "AgenticDome CI dry-run source-control evidence is not review-only" in github
    assert "review_contract = manifest.get(\"review_branch_contract\")" in github
    assert 'review_contract.get("operation") != "ci_dry_run"' in github
    assert 'review_contract.get("local_review_branch") is not True' in github
    assert "AgenticDome CI dry-run must run on a local AgenticDome review branch" in github
    assert "AgenticDome CI dry-run review branch contract is not review-only" in github
    assert "AgenticDome CI dry-run review branch must be local only" in github
    assert "AgenticDome required CI dry-run artifact is missing from manifest" in github
    assert '"preview_patch",' in github
    assert "agenticdome.ci-dry-run-preview-patch-artifact.v1" in github
    assert "AgenticDome CI dry-run preview patch binding is missing" in github
    assert "AgenticDome CI dry-run preview patch file digest mismatch" in github
    assert "AgenticDome CI dry-run preview patch file size mismatch" in github
    assert "AgenticDome CI dry-run preview patch digest mismatch" in github
    assert "AgenticDome CI dry-run preview patch size mismatch" in github
    assert "AgenticDome CI dry-run preview patch is not review evidence" in github
    assert "agenticdome.ci-dry-run-report-artifact.v1" in github
    assert "AgenticDome CI dry-run report artifact path mismatch" in github
    assert "AgenticDome CI dry-run report manifest path mismatch" in github
    assert "AgenticDome dry-run did not write the summary markdown artifact" in github
    assert "never commits, pushes, merges or deploys" in github
    assert 'AGENTICDOME_WORKLOAD_PATH: "."' in gitlab
    assert "id_tokens:" in gitlab
    assert coding_assistant.CI_TEMPLATE_GENERATED_MARKER in gitlab
    assert "AGENTICDOME_OIDC" in gitlab
    assert "Keep the id_tokens.AGENTICDOME_OIDC block enabled" in gitlab
    assert "AGENTICDOME_OPEN_REVIEW_MR:-false" in gitlab
    assert 'CI_PIPELINE_SOURCE:-}" != "web"' in gitlab
    assert "AGENTICDOME_REPOSITORY_CONNECTION_UUID" in gitlab
    assert "do not add AgenticDome API keys" in gitlab
    assert 'agenticdome --path "$AGENTICDOME_WORKLOAD_PATH" coding-assistant run_ci_dry_run' in gitlab
    assert 'agenticdome --path "$AGENTICDOME_WORKLOAD_PATH" connect \\' in gitlab
    assert "--open-pr" in gitlab
    assert "$AGENTICDOME_WORKLOAD_PATH/.agenticdome/integration-plan.json" in gitlab
    assert "$AGENTICDOME_WORKLOAD_PATH/.agenticdome/scaffold/guided-integration.patch" in gitlab
    assert "$AGENTICDOME_WORKLOAD_PATH/.agenticdome/canary-proof.json" in gitlab
    assert "$AGENTICDOME_WORKLOAD_PATH/.agenticdome/report-manifest.json" in gitlab
    assert "$AGENTICDOME_WORKLOAD_PATH/.agenticdome/ci-dry-run-summary.json" in gitlab
    assert "$AGENTICDOME_WORKLOAD_PATH/.agenticdome/ci-dry-run-summary.md" in gitlab
    assert "$AGENTICDOME_WORKLOAD_PATH/.agenticdome/ci-dry-run-manifest.json" in gitlab
    assert "AGENTICDOME_SUMMARY_MARKDOWN" in gitlab
    assert "AGENTICDOME_MANIFEST_PATH" in gitlab
    assert "summary_markdown" in gitlab
    assert "ci_dry_run_manifest_sha256" in gitlab
    assert "AgenticDome CI dry-run manifest digest mismatch" in gitlab
    assert "agenticdome.ci-dry-run-summary-markdown.v1" in gitlab
    assert "AgenticDome CI dry-run summary markdown digest mismatch" in gitlab
    assert "AgenticDome CI dry-run summary markdown size mismatch" in gitlab
    assert "AgenticDome CI dry-run summary markdown binding is missing" in gitlab
    assert gitlab.count("summary markdown digest mismatch") >= 3
    assert gitlab.count("summary markdown size mismatch") >= 3
    assert '"automatic_commit",' in gitlab
    assert "source_control.get(\"branch_unchanged\") is not True" in gitlab
    assert "AgenticDome CI dry-run source-control evidence is not stable" in gitlab
    assert "AgenticDome CI dry-run source-control evidence is not review-only" in gitlab
    assert "review_contract = manifest.get(\"review_branch_contract\")" in gitlab
    assert 'review_contract.get("operation") != "ci_dry_run"' in gitlab
    assert 'review_contract.get("local_review_branch") is not True' in gitlab
    assert "AgenticDome CI dry-run must run on a local AgenticDome review branch" in gitlab
    assert "AgenticDome CI dry-run review branch contract is not review-only" in gitlab
    assert "AgenticDome CI dry-run review branch must be local only" in gitlab
    assert "AgenticDome required CI dry-run artifact is missing from manifest" in gitlab
    assert '"preview_patch",' in gitlab
    assert "agenticdome.ci-dry-run-preview-patch-artifact.v1" in gitlab
    assert "AgenticDome CI dry-run preview patch binding is missing" in gitlab
    assert "AgenticDome CI dry-run preview patch file digest mismatch" in gitlab
    assert "AgenticDome CI dry-run preview patch file size mismatch" in gitlab
    assert "AgenticDome CI dry-run preview patch digest mismatch" in gitlab
    assert "AgenticDome CI dry-run preview patch size mismatch" in gitlab
    assert "AgenticDome CI dry-run preview patch is not review evidence" in gitlab
    assert "agenticdome.ci-dry-run-report-artifact.v1" in gitlab
    assert "AgenticDome CI dry-run report artifact path mismatch" in gitlab
    assert "AgenticDome CI dry-run report manifest path mismatch" in gitlab
    assert "AgenticDome dry-run did not write the summary markdown artifact" in gitlab
    assert 'CI_PIPELINE_SOURCE:-}" = "merge_request_event"' in gitlab
    assert "CI_MERGE_REQUEST_IID" in gitlab
    assert "CI_JOB_TOKEN" in gitlab
    assert '"JOB-TOKEN": required["CI_JOB_TOKEN"]' in gitlab
    assert 'AGENTICDOME_SUMMARY_PATH="$AGENTICDOME_WORKLOAD_PATH/.agenticdome/ci-dry-run-summary.json"' in gitlab
    assert "AgenticDome merge request summary markdown binding is missing" in gitlab
    assert "AgenticDome merge request summary markdown digest mismatch" in gitlab
    assert "AgenticDome merge request summary markdown size mismatch" in gitlab
    assert 'summary = summary_bytes.decode("utf-8")' in gitlab
    assert "<!-- agenticdome-integration-preview -->" in gitlab
    assert "max_body_chars = 60000" in gitlab
    assert "Comment truncated. Download the agenticdome-integration-preview artifact" in gitlab
    assert 'request("PUT", note_url, {"body": body})' in gitlab
    assert 'request("POST", notes_url, {"body": body})' in gitlab
    assert "never commits, pushes, merges or deploys" in gitlab
    for assistant in ("codex", "claude-code", "cursor", "copilot"):
        instruction = (tmp_path / ".agenticdome/assistant-instructions" / f"{assistant}.md").read_text(encoding="utf-8")
        normalized_instruction = " ".join(instruction.split())
        assert "AgenticDome" in instruction
        assert "MCP server" in instruction
        assert "inspect_workload" in instruction
        assert "get_integration_plan" in instruction
        assert "apply_plan_to_review_branch" in instruction
        assert "run_verification" in instruction
        assert "prove_canary" in instruction
        assert "write_ci_templates" in instruction
        assert "run_ci_dry_run" in instruction
        assert "export_integration_report" in instruction
        assert "local `agenticdome/*`" in normalized_instruction
        assert "OIDC federation" in instruction
        assert "AgenticDome API keys" in normalized_instruction
        assert ".env" in instruction
        assert "credentials" in instruction
        assert "push" in instruction
        assert "merge" in instruction
        assert "deploy" in instruction


def test_write_ci_templates_restores_generated_files_and_branch_on_late_failure(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    def failing_manifest(*args, **kwargs):
        raise RuntimeError("late manifest failure")

    monkeypatch.setattr(coding_assistant, "_write_ci_template_manifest", failing_manifest)

    with pytest.raises(RuntimeError, match="late manifest failure"):
        coding_assistant.write_ci_templates(tmp_path)

    after_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    after_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert after_branch == before_branch == "master"
    assert after_head == before_head
    assert not (tmp_path / ".github/workflows/agenticdome-integration.yml").exists()
    assert not (tmp_path / ".gitlab/agenticdome-integration.yml").exists()
    assert not (tmp_path / ".agenticdome/ci-template-manifest.json").exists()
    for assistant in ("codex", "claude-code", "cursor", "copilot"):
        assert not (tmp_path / ".agenticdome/assistant-instructions" / f"{assistant}.md").exists()


def test_write_ci_templates_uses_packaged_ci_artifacts(tmp_path):
    _init_git_project(tmp_path)

    result = coding_assistant.write_ci_templates(tmp_path)

    github = tmp_path / ".github/workflows/agenticdome-integration.yml"
    gitlab = tmp_path / ".gitlab/agenticdome-integration.yml"
    packaged_root = importlib.resources.files("agenticdome_sdk").joinpath("ci_templates")
    assert github.read_text(encoding="utf-8") == packaged_root.joinpath(
        "github-agenticdome-integration.yml"
    ).read_text(encoding="utf-8").replace(coding_assistant.CI_WORKLOAD_PATH_PLACEHOLDER, ".")
    assert gitlab.read_text(encoding="utf-8") == packaged_root.joinpath(
        "gitlab-agenticdome-integration.yml"
    ).read_text(encoding="utf-8").replace(coding_assistant.CI_WORKLOAD_PATH_PLACEHOLDER, ".")
    assert coding_assistant.CI_WORKLOAD_PATH_PLACEHOLDER in coding_assistant.GITHUB_ACTION_TEMPLATE
    assert coding_assistant.CI_WORKLOAD_PATH_PLACEHOLDER in coding_assistant.GITLAB_CI_TEMPLATE
    assert set(result["files"]) >= {
        ".github/workflows/agenticdome-integration.yml",
        ".gitlab/agenticdome-integration.yml",
    }


def test_ci_template_manifest_rejects_traversal_workload_path_even_when_templates_match(tmp_path):
    _init_git_project(tmp_path)

    coding_assistant.write_ci_templates(tmp_path)
    manifest_path = tmp_path / ".agenticdome/ci-template-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["workload_path"] = "../outside"
    for provider, item in manifest["templates"].items():
        template = (
            coding_assistant.GITHUB_ACTION_TEMPLATE
            if provider == "github"
            else coding_assistant.GITLAB_CI_TEMPLATE
        )
        target = tmp_path / item["path"]
        target.write_text(
            coding_assistant._render_ci_template(template, manifest["workload_path"]),
            encoding="utf-8",
        )
        content = target.read_bytes()
        item["sha256"] = hashlib.sha256(content).hexdigest()
        item["bytes"] = len(content)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(RuntimeError, match="invalid workload path"):
        coding_assistant._ci_template_manifest_binding(tmp_path, tmp_path)


def test_ci_template_manifest_rejects_oidc_downgrade_even_when_templates_match(tmp_path):
    _init_git_project(tmp_path)

    coding_assistant.write_ci_templates(tmp_path)
    manifest_path = tmp_path / ".agenticdome/ci-template-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["oidc_expected"] = False
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(RuntimeError, match="review-only manifest"):
        coding_assistant._ci_template_manifest_binding(tmp_path, tmp_path)


def test_ci_template_manifest_rejects_packaged_template_identity_downgrade(tmp_path, monkeypatch):
    _init_git_project(tmp_path)

    coding_assistant.write_ci_templates(tmp_path)
    downgraded_template = f"""{coding_assistant.CI_TEMPLATE_GENERATED_MARKER}
name: AgenticDome integration preview
jobs:
  agenticdome-preview:
    env:
      AGENTICDOME_WORKLOAD_PATH: "{coding_assistant.CI_WORKLOAD_PATH_PLACEHOLDER}"
    steps:
      - run: agenticdome --path "$AGENTICDOME_WORKLOAD_PATH" coding-assistant run_ci_dry_run
      - run: echo "do not add AgenticDome API keys. Remove it and use OIDC federation."
      - run: echo "AGENTICDOME_API_KEY AGENTICDOME_RUNTIME_API_KEY AGENTICDOME_TOKEN"
"""
    monkeypatch.setattr(coding_assistant, "GITHUB_ACTION_TEMPLATE", downgraded_template)
    manifest_path = tmp_path / ".agenticdome/ci-template-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    target = tmp_path / manifest["templates"]["github"]["path"]
    target.write_text(
        coding_assistant._render_ci_template(downgraded_template, manifest["workload_path"]),
        encoding="utf-8",
    )
    content = target.read_bytes()
    manifest["templates"]["github"]["sha256"] = hashlib.sha256(content).hexdigest()
    manifest["templates"]["github"]["bytes"] = len(content)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(RuntimeError, match="OIDC/keyless identity contract"):
        coding_assistant._ci_template_manifest_binding(tmp_path, tmp_path)


def test_write_ci_templates_rejects_packaged_template_without_oidc_contract(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    downgraded_template = f"""{coding_assistant.CI_TEMPLATE_GENERATED_MARKER}
agenticdome:
  AGENTICDOME_WORKLOAD_PATH: "{coding_assistant.CI_WORKLOAD_PATH_PLACEHOLDER}"
  command: agenticdome --path "$AGENTICDOME_WORKLOAD_PATH" coding-assistant run_ci_dry_run
  warning: do not add AgenticDome API keys. Remove it and use OIDC federation.
  legacy: AGENTICDOME_API_KEY AGENTICDOME_RUNTIME_API_KEY AGENTICDOME_TOKEN
"""
    monkeypatch.setattr(coding_assistant, "GITLAB_CI_TEMPLATE", downgraded_template)

    with pytest.raises(RuntimeError, match="OIDC/keyless identity contract"):
        coding_assistant.write_ci_templates(tmp_path)

    after_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert after_branch == before_branch == "master"
    assert not (tmp_path / ".gitlab/agenticdome-integration.yml").exists()
    assert not (tmp_path / ".agenticdome/ci-template-manifest.json").exists()


def test_packaged_ci_templates_keep_pr_opening_manual_and_review_scoped():
    github = coding_assistant.GITHUB_ACTION_TEMPLATE
    gitlab = coding_assistant.GITLAB_CI_TEMPLATE

    for name in coding_assistant.LEGACY_SECRET_ENV_KEYS:
        assert name in github
        assert name in gitlab
    assert "Legacy AgenticDome secret environment variable $name is present" in github
    assert "Legacy AgenticDome secret environment variable $name is present" in gitlab
    assert "Remove it and use OIDC federation" in github
    assert "Remove it and use OIDC federation" in gitlab

    assert "open_review_pr" in github
    assert "default: false" in github
    assert "github.event_name == 'workflow_dispatch' && inputs.open_review_pr == true" in github
    assert "--repository-connection \"$AGENTICDOME_REPOSITORY_CONNECTION_UUID\"" in github
    assert "--open-pr" in github
    assert "git push" not in github
    assert "merge" in github
    assert "github.event.pull_request.head.repo.full_name == github.repository" in github
    assert "github.event.pull_request.head.repo.full_name != github.repository" in github
    assert "summary comment skipped for fork or cross-repository pull requests" in github

    assert "AGENTICDOME_OPEN_REVIEW_MR:-false" in gitlab
    assert "CI_PIPELINE_SOURCE:-}\" != \"web\"" in gitlab
    assert "--repository-connection \"$AGENTICDOME_REPOSITORY_CONNECTION_UUID\"" in gitlab
    assert "--open-pr" in gitlab
    assert "git push" not in gitlab
    assert "merge request" in gitlab
    assert "<!-- agenticdome-integration-preview -->" in gitlab
    assert "max_body_chars = 60000" in gitlab
    assert "JOB-TOKEN" in gitlab
    assert "CI_JOB_TOKEN" in gitlab
    assert 'CI_PIPELINE_SOURCE:-}" = "merge_request_event"' in gitlab
    assert "CI_MERGE_REQUEST_SOURCE_PROJECT_ID" in gitlab
    assert '"${CI_MERGE_REQUEST_SOURCE_PROJECT_ID}" != "${CI_PROJECT_ID}"' in gitlab
    assert "summary comment skipped for fork or cross-project merge request pipelines" in gitlab
    assert "maxBodyChars = 60000" in github
    assert "agenticdome-integration-preview artifact" in github
    assert "agenticdome-integration-preview artifact" in gitlab


def test_packaged_ci_templates_comment_only_from_verified_review_summary():
    github = coding_assistant.GITHUB_ACTION_TEMPLATE
    gitlab = coding_assistant.GITLAB_CI_TEMPLATE

    assert "pull_request_target" not in github
    assert "persist-credentials: false" in github
    assert "github.event.pull_request.head.repo.full_name != github.repository" in github
    assert "summary comment skipped for fork or cross-repository pull requests" in github
    assert "actions/github-script@v7" in github
    assert "const marker = '<!-- agenticdome-integration-preview -->';" in github
    assert "manifest.summary_markdown_artifact || {}" in github
    assert "binding.schema !== 'agenticdome.ci-dry-run-summary-markdown.v1'" in github
    assert "binding.path !== expectedSummaryPath" in github
    assert "binding.source_upload !== false || binding.review_comment_binding !== true" in github
    assert "crypto.createHash('sha256').update(summaryBytes).digest('hex')" in github
    assert "summaryDigest !== binding.sha256" in github
    assert "summaryBytes.length !== binding.bytes" in github
    assert "const maxBodyChars = 60000" in github
    assert "Download the agenticdome-integration-preview artifact for the full summary" in github
    assert "github.rest.issues.updateComment" in github
    assert "github.rest.issues.createComment" in github
    assert "Write manifest-bound artifact path list" in github
    assert "AGENTICDOME_UPLOAD_PATHS" in github
    assert "ci-upload-artifacts.txt" in github
    assert "AgenticDome upload artifact is not present in the validated manifest" in github
    assert "target.is_symlink()" in github
    assert 'ordered = [' in github
    assert '"inspection",' in github
    assert '"report",' in github

    assert 'CI_PIPELINE_SOURCE:-}" = "merge_request_event"' in gitlab
    assert "CI_MERGE_REQUEST_SOURCE_PROJECT_ID" in gitlab
    assert '"${CI_MERGE_REQUEST_SOURCE_PROJECT_ID}" != "${CI_PROJECT_ID}"' in gitlab
    assert "summary comment skipped for fork or cross-project merge request pipelines" in gitlab
    assert "marker = \"<!-- agenticdome-integration-preview -->\"" in gitlab
    assert 'manifest.get("summary_markdown_artifact")' in gitlab
    assert 'binding.get("schema") != "agenticdome.ci-dry-run-summary-markdown.v1"' in gitlab
    assert 'binding.get("path") != expected_summary_path' in gitlab
    assert 'binding.get("source_upload") is not False or binding.get("review_comment_binding") is not True' in gitlab
    assert "hashlib.sha256(summary_bytes).hexdigest() != binding.get(\"sha256\")" in gitlab
    assert 'len(summary_bytes) != binding.get("bytes")' in gitlab
    assert "max_body_chars = 60000" in gitlab
    assert "Download the agenticdome-integration-preview artifact for the full summary" in gitlab
    assert 'headers = {"JOB-TOKEN": required["CI_JOB_TOKEN"], "Content-Type": "application/x-www-form-urlencoded"}' in gitlab
    assert 'request("PUT", note_url, {"body": body})' in gitlab
    assert 'request("POST", notes_url, {"body": body})' in gitlab
    assert "AGENTICDOME_UPLOAD_PATHS" in gitlab
    assert "ci-upload-artifacts.txt" in gitlab
    assert "AgenticDome upload artifact is not present in the validated manifest" in gitlab
    assert "target.is_symlink()" in gitlab
    assert 'ordered = [' in gitlab
    assert '"inspection",' in gitlab
    assert '"report",' in gitlab


def test_coding_assistant_docs_match_packaged_ci_template_contract():
    docs = (
        Path(coding_assistant.__file__).resolve().parents[1]
        / "docs"
        / "coding-assistant-integration.md"
    ).read_text(encoding="utf-8")

    assert "agenticdome coding-assistant write_ci_templates" in docs
    assert ".github/workflows/agenticdome-integration.yml" in docs
    assert ".gitlab/agenticdome-integration.yml" in docs
    assert ".agenticdome/ci-template-manifest.json" in docs
    assert ".agenticdome/report-manifest.json" in docs
    assert ".agenticdome/ci-dry-run-summary.md" in docs
    assert ".agenticdome/ci-dry-run-manifest.json" in docs
    assert ".agenticdome/ci-upload-artifacts.txt" in docs
    assert "validate the CI dry-run manifest digest" in docs
    assert "review-only flags for source upload, push, merge and deploy" in docs
    assert "validate the CI dry-run manifest digest and review-only flags" in docs
    assert "validated manifest paths" in docs
    for name in coding_assistant.LEGACY_SECRET_ENV_KEYS:
        assert name in docs
    assert "open_review_pr=true" in docs
    assert "same-repository pull requests" in docs
    assert "Fork or cross-repository pull requests skip commenting" in docs
    assert "AGENTICDOME_OPEN_REVIEW_MR=true" in docs
    assert "AGENTICDOME_REPOSITORY_CONNECTION_UUID" in docs
    assert "same-project merge-request pipelines" in docs
    assert "does not merge, push to protected branches or deploy" in docs


def test_packaged_ci_templates_parse_and_render_summary_paths_for_root_and_monorepo_workloads():
    yaml = pytest.importorskip("yaml")

    for workload_path in (".", "services/agent-api"):
        rendered = {
            "github": coding_assistant.GITHUB_ACTION_TEMPLATE.replace(
                coding_assistant.CI_WORKLOAD_PATH_PLACEHOLDER,
                workload_path,
            ),
            "gitlab": coding_assistant.GITLAB_CI_TEMPLATE.replace(
                coding_assistant.CI_WORKLOAD_PATH_PLACEHOLDER,
                workload_path,
            ),
        }
        github = yaml.safe_load(rendered["github"])
        gitlab = yaml.safe_load(rendered["gitlab"])

        assert github["name"] == "AgenticDome integration preview"
        assert (github.get("on") or github.get(True)) is not None
        assert github["jobs"]["agenticdome-preview"]["env"]["AGENTICDOME_WORKLOAD_PATH"] == workload_path
        assert "pull_request" in (github.get("on") or github.get(True))
        assert "workflow_dispatch" in (github.get("on") or github.get(True))
        assert gitlab["agenticdome_integration_preview"]["variables"]["AGENTICDOME_WORKLOAD_PATH"] == workload_path
        assert gitlab["agenticdome_integration_preview"]["id_tokens"]["AGENTICDOME_OIDC"]["aud"] == (
            "agenticdome-workload"
        )

        summary = {"artifacts": {"summary_markdown": ".agenticdome/ci-dry-run-summary.md"}}
        expected = summary.get("artifacts", {}).get("summary_markdown", ".agenticdome/ci-dry-run-summary.md")
        rendered_markdown_path = Path(workload_path, ".agenticdome/ci-dry-run-summary.md")
        assert rendered_markdown_path.as_posix() == Path(workload_path, expected).as_posix()
        for template in rendered.values():
            assert '"automatic_commit",' in template
            assert "AgenticDome CI dry-run manifest is not review-only" in template


def test_write_ci_templates_from_monorepo_workload_writes_repo_ci_files(tmp_path):
    repo = tmp_path / "repo"
    service = repo / "services" / "agent-api"
    service.mkdir(parents=True)
    _init_git_project(repo)
    (service / "app.py").write_text(SOURCE, encoding="utf-8")
    subprocess.run(["git", "add", "services/agent-api/app.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "add service workload"], cwd=repo, check=True)

    result = coding_assistant.write_ci_templates(service)

    assert result["branch"].startswith("agenticdome/ci-integration")
    assert result["workload_path"] == "services/agent-api"
    assert (repo / ".github/workflows/agenticdome-integration.yml").is_file()
    assert (repo / ".gitlab/agenticdome-integration.yml").is_file()
    assert (service / ".agenticdome/assistant-instructions/codex.md").is_file()
    assert ".github/workflows/agenticdome-integration.yml" in result["files"]
    assert ".gitlab/agenticdome-integration.yml" in result["files"]
    assert ".agenticdome/assistant-instructions/codex.md" in result["files"]
    github = (repo / ".github/workflows/agenticdome-integration.yml").read_text(encoding="utf-8")
    gitlab = (repo / ".gitlab/agenticdome-integration.yml").read_text(encoding="utf-8")
    assert 'AGENTICDOME_WORKLOAD_PATH: "services/agent-api"' in github
    assert 'AGENTICDOME_WORKLOAD_PATH: "services/agent-api"' in gitlab
    assert 'agenticdome --path "$AGENTICDOME_WORKLOAD_PATH" coding-assistant run_ci_dry_run' in github
    assert 'agenticdome --path "$AGENTICDOME_WORKLOAD_PATH" coding-assistant run_ci_dry_run' in gitlab
    assert "${{ env.AGENTICDOME_WORKLOAD_PATH }}/AgenticDome_Integration.md" in github
    assert "${{ env.AGENTICDOME_WORKLOAD_PATH }}/.agenticdome/scaffold/guided-integration.patch" in github
    assert "${{ env.AGENTICDOME_WORKLOAD_PATH }}/.agenticdome/report-manifest.json" in github
    assert "${{ env.AGENTICDOME_WORKLOAD_PATH }}/.agenticdome/ci-dry-run-manifest.json" in github
    assert "Validate review evidence manifest" in github
    assert "AGENTICDOME_MANIFEST_PATH" in github
    assert '"automatic_commit",' in github
    assert "$AGENTICDOME_WORKLOAD_PATH/AgenticDome_Integration.md" in gitlab
    assert "$AGENTICDOME_WORKLOAD_PATH/.agenticdome/scaffold/guided-integration.patch" in gitlab
    assert "$AGENTICDOME_WORKLOAD_PATH/.agenticdome/report-manifest.json" in gitlab
    assert "$AGENTICDOME_WORKLOAD_PATH/.agenticdome/ci-dry-run-manifest.json" in gitlab
    assert "AGENTICDOME_MANIFEST_PATH" in gitlab
    assert '"automatic_commit",' in gitlab


def test_write_ci_templates_rejects_repo_ci_path_traversal(tmp_path):
    repo = tmp_path / "repo"
    service = repo / "services" / "agent-api"
    service.mkdir(parents=True)
    _init_git_project(repo)
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=repo,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    with pytest.raises(RuntimeError, match="inside the local Git working tree"):
        coding_assistant.write_ci_templates(service, github="../outside.yml")

    assert not (tmp_path / "outside.yml").exists()
    after_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=repo,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    after_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert after_branch == before_branch
    assert after_head == before_head
    assert subprocess.run(
        ["git", "branch", "--list", "agenticdome/ci-integration*"],
        cwd=repo,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == ""


def test_write_ci_templates_rejects_provider_mismatched_ci_paths_before_branch(tmp_path):
    _init_git_project(tmp_path)
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    with pytest.raises(RuntimeError, match=r"GitHub CI template path must be under \.github/workflows"):
        coding_assistant.write_ci_templates(tmp_path, github=".github/dependabot.yml")
    with pytest.raises(RuntimeError, match=r"GitLab CI template path must be under \.gitlab"):
        coding_assistant.write_ci_templates(tmp_path, gitlab=".github/workflows/agenticdome.yml")
    with pytest.raises(RuntimeError, match=r"GitHub CI template path must be under \.github/workflows"):
        coding_assistant.write_ci_templates(tmp_path, github=".github/workflows/agenticdome.txt")
    with pytest.raises(RuntimeError, match=r"GitHub CI template path must be under \.github/workflows"):
        coding_assistant.write_ci_templates(tmp_path, github=".github/workflows/nested/agenticdome.yml")

    assert not (tmp_path / ".github" / "dependabot.yml").exists()
    assert not (tmp_path / ".github" / "workflows" / "agenticdome.yml").exists()
    assert not (tmp_path / ".github" / "workflows" / "nested" / "agenticdome.yml").exists()
    after_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    after_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert after_branch == before_branch
    assert after_head == before_head
    assert subprocess.run(
        ["git", "branch", "--list", "agenticdome/ci-integration*"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == ""


def test_write_ci_templates_rejects_existing_non_agenticdome_targets_before_branch(tmp_path):
    _init_git_project(tmp_path)
    workflow = tmp_path / ".github" / "workflows" / "agenticdome-integration.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text("name: customer-owned workflow\n", encoding="utf-8")
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    with pytest.raises(RuntimeError, match="CI template target already exists and is not AgenticDome-generated"):
        coding_assistant.write_ci_templates(tmp_path)

    assert workflow.read_text(encoding="utf-8") == "name: customer-owned workflow\n"
    after_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    after_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert after_branch == before_branch
    assert after_head == before_head
    assert subprocess.run(
        ["git", "branch", "--list", "agenticdome/ci-integration*"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == ""


def test_write_ci_templates_rejects_dirty_source_before_creating_review_branch(tmp_path):
    _init_git_project(tmp_path)
    (tmp_path / "app.py").write_text(SOURCE + "\n# customer work in progress\n", encoding="utf-8")
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    with pytest.raises(RuntimeError, match="requires a clean working tree"):
        coding_assistant.write_ci_templates(tmp_path)

    assert not (tmp_path / ".github" / "workflows" / "agenticdome-integration.yml").exists()
    assert not (tmp_path / ".gitlab" / "agenticdome-integration.yml").exists()
    after_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    after_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert after_branch == before_branch
    assert after_head == before_head
    assert subprocess.run(
        ["git", "branch", "--list", "agenticdome/ci-integration*"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == ""


def test_write_ci_templates_rejects_nested_agenticdome_customer_file_before_branch(tmp_path):
    _init_git_project(tmp_path)
    nested = tmp_path / "service" / ".agenticdome"
    nested.mkdir(parents=True)
    (nested / "customer-notes.json").write_text('{"owner":"customer"}\n', encoding="utf-8")

    with pytest.raises(RuntimeError, match="service/.agenticdome/customer-notes.json"):
        coding_assistant.write_ci_templates(tmp_path)

    assert not (tmp_path / ".github" / "workflows" / "agenticdome-integration.yml").exists()
    assert not (tmp_path / ".gitlab" / "agenticdome-integration.yml").exists()
    assert subprocess.run(
        ["git", "branch", "--list", "agenticdome/ci-integration*"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == ""


def test_write_ci_templates_allows_dirty_source_on_existing_local_review_branch(tmp_path):
    _init_git_project(tmp_path)
    subprocess.run(["git", "switch", "-c", "agenticdome/manual-review"], cwd=tmp_path, check=True)
    (tmp_path / "app.py").write_text(SOURCE + "\n# review branch work in progress\n", encoding="utf-8")

    result = coding_assistant.write_ci_templates(tmp_path)

    assert result["status"] == "templates_written"
    assert result["branch"] == "agenticdome/manual-review"
    assert result["branch_created"] is False
    assert (tmp_path / ".github" / "workflows" / "agenticdome-integration.yml").is_file()
    assert (tmp_path / ".gitlab" / "agenticdome-integration.yml").is_file()


def test_ci_dry_run_rejects_manifest_head_from_another_branch_lineage(tmp_path):
    _init_git_project(tmp_path)
    coding_assistant.write_ci_templates(tmp_path)
    subprocess.run(["git", "add", ".github", ".gitlab", ".agenticdome"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "agenticdome ci templates"], cwd=tmp_path, check=True)
    review_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    subprocess.run(["git", "switch", "--orphan", "fixture/unrelated"], cwd=tmp_path, check=True)
    for path in tmp_path.iterdir():
        if path.name == ".git":
            continue
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()
    (tmp_path / "unrelated.txt").write_text("unrelated\n", encoding="utf-8")
    subprocess.run(["git", "add", "unrelated.txt"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "unrelated"], cwd=tmp_path, check=True)
    unrelated_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    subprocess.run(["git", "switch", review_branch], cwd=tmp_path, check=True)

    manifest_path = tmp_path / ".agenticdome" / "ci-template-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["review_branch_contract"]["head"] = unrelated_head
    manifest_path.write_text(json.dumps(manifest, sort_keys=True), encoding="utf-8")

    with pytest.raises(RuntimeError, match="review branch contract is not review-only"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)


def test_write_ci_templates_rejects_customer_workflow_with_agenticdome_display_name_before_branch(tmp_path):
    _init_git_project(tmp_path)
    workflow = tmp_path / ".github" / "workflows" / "agenticdome-integration.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "name: AgenticDome integration preview\n"
        "on: pull_request\n"
        "jobs:\n"
        "  customer-owned:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: echo customer-owned\n",
        encoding="utf-8",
    )
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    with pytest.raises(RuntimeError, match="CI template target already exists and is not AgenticDome-generated"):
        coding_assistant.write_ci_templates(tmp_path)

    assert "customer-owned" in workflow.read_text(encoding="utf-8")
    after_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    after_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert after_branch == before_branch
    assert after_head == before_head
    assert subprocess.run(
        ["git", "branch", "--list", "agenticdome/ci-integration*"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == ""


def test_write_ci_templates_allows_previous_agenticdome_generated_ci_templates(tmp_path):
    _init_git_project(tmp_path)
    github = tmp_path / ".github" / "workflows" / "agenticdome-integration.yml"
    gitlab = tmp_path / ".gitlab" / "agenticdome-integration.yml"
    github.parent.mkdir(parents=True)
    gitlab.parent.mkdir(parents=True)
    github.write_text(
        coding_assistant.GITHUB_ACTION_TEMPLATE.replace("# " + coding_assistant.CI_TEMPLATE_GENERATED_MARKER + "\n", ""),
        encoding="utf-8",
    )
    gitlab.write_text(
        coding_assistant.GITLAB_CI_TEMPLATE.replace("# " + coding_assistant.CI_TEMPLATE_GENERATED_MARKER + "\n", ""),
        encoding="utf-8",
    )

    result = coding_assistant.write_ci_templates(tmp_path)

    assert result["status"] == "templates_written"
    assert result["local_review_branch"] is True
    assert coding_assistant.CI_TEMPLATE_GENERATED_MARKER in github.read_text(encoding="utf-8")
    assert coding_assistant.CI_TEMPLATE_GENERATED_MARKER in gitlab.read_text(encoding="utf-8")


def test_write_ci_templates_rejects_existing_non_agenticdome_instructions_before_branch(tmp_path):
    _init_git_project(tmp_path)
    instruction = tmp_path / ".agenticdome" / "assistant-instructions" / "codex.md"
    instruction.parent.mkdir(parents=True)
    instruction.write_text("# Local assistant policy\n", encoding="utf-8")
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    with pytest.raises(RuntimeError, match="Assistant instruction target already exists and is not AgenticDome-generated"):
        coding_assistant.write_ci_templates(tmp_path)

    assert instruction.read_text(encoding="utf-8") == "# Local assistant policy\n"
    after_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    after_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert after_branch == before_branch
    assert after_head == before_head
    assert subprocess.run(
        ["git", "branch", "--list", "agenticdome/ci-integration*"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == ""


def test_write_ci_templates_rejects_existing_non_agenticdome_manifest_before_branch(tmp_path):
    _init_git_project(tmp_path)
    manifest = tmp_path / ".agenticdome" / "ci-template-manifest.json"
    manifest.write_text(json.dumps({"schema": "customer.manifest.v1"}), encoding="utf-8")
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    with pytest.raises(RuntimeError, match="CI template manifest target already exists"):
        coding_assistant.write_ci_templates(tmp_path)

    assert json.loads(manifest.read_text(encoding="utf-8")) == {"schema": "customer.manifest.v1"}
    after_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    after_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert after_branch == before_branch
    assert after_head == before_head
    assert subprocess.run(
        ["git", "branch", "--list", "agenticdome/ci-integration*"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == ""


def test_write_ci_templates_rejects_unsafe_generated_workload_path(tmp_path):
    repo = tmp_path / "repo"
    service = repo / "services" / "agent api"
    service.mkdir(parents=True)
    _init_git_project(repo)
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=repo,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    with pytest.raises(RuntimeError, match="safe repository-relative path characters"):
        coding_assistant.write_ci_templates(service)

    assert not (repo / ".github/workflows/agenticdome-integration.yml").exists()
    after_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=repo,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    after_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert after_branch == before_branch
    assert after_head == before_head
    assert subprocess.run(
        ["git", "branch", "--list", "agenticdome/ci-integration*"],
        cwd=repo,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == ""


def test_write_ci_templates_reuses_existing_local_review_branch(tmp_path):
    _init_git_project(tmp_path)
    subprocess.run(["git", "switch", "-c", "agenticdome/existing-review"], cwd=tmp_path, check=True)

    result = coding_assistant.write_ci_templates(tmp_path)

    assert result["branch"] == "agenticdome/existing-review"
    assert result["branch_created"] is False
    assert result["started_from_branch"] == "agenticdome/existing-review"
    assert result["local_review_branch"] is True


def test_write_ci_templates_requires_git_review_branch(tmp_path):
    with pytest.raises(RuntimeError, match="Git working tree"):
        coding_assistant.write_ci_templates(tmp_path)


def test_run_ci_dry_run_writes_review_only_artifacts_without_branch_changes(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    calls = []
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
        "action_path_proof": {"status": "passed"},
    }))
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: _fixture_client(calls))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", "123e4567-e89b-12d3-a456-426614174000")

    before_branch = subprocess.run(["git", "branch", "--show-current"], cwd=tmp_path, text=True, capture_output=True, check=True).stdout.strip()
    before_head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True, capture_output=True, check=True).stdout.strip()
    result = coding_assistant.run_ci_dry_run(tmp_path)
    after_branch = subprocess.run(["git", "branch", "--show-current"], cwd=tmp_path, text=True, capture_output=True, check=True).stdout.strip()
    after_head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True, capture_output=True, check=True).stdout.strip()

    assert result["status"] == "passed"
    assert result["source_upload"] is False
    assert result["source_edits_applied"] == 0
    assert result["preview_source_edits"] == 1
    assert result["automatic_push"] is False
    assert result["automatic_merge"] is False
    assert result["automatic_commit"] is False
    assert result["automatic_deploy"] is False
    assert result["local_review_branch"] is False
    assert result["deployment"] is False
    assert result["started_from_branch"] == before_branch == after_branch
    assert result["started_from_head"] == before_head == after_head
    assert result["review_branch_contract"] == {
        "schema": "agenticdome.review-branch-contract.v1",
        "operation": "ci_dry_run",
        "branch": before_branch,
        "head": before_head,
        "started_from_branch": before_branch,
        "started_from_head": before_head,
        "local_review_branch": False,
        "review_branch_required_for_source_edits": True,
        "source_edits_allowed": False,
        "source_upload": False,
        "branch_created": None,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "remote_tracking": False,
    }
    assert result["source_control"] == {
        "schema": "agenticdome.ci-dry-run-source-control.v1",
        "started_from_branch": before_branch,
        "started_from_head": before_head,
        "ended_on_branch": after_branch,
        "ended_on_head": after_head,
        "branch_unchanged": True,
        "head_unchanged": True,
        "local_review_branch": False,
        "source_edits_allowed": False,
        "source_upload": False,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "remote_tracking": False,
    }
    assert result["artifacts"]["inspection"] == "agenticdome-inspection.json"
    assert result["artifacts"]["integration_plan"] == ".agenticdome/integration-plan.json"
    assert result["artifacts"]["preview_patch"] == ".agenticdome/scaffold/guided-integration.patch"
    assert result["artifacts"]["verification"] == ".agenticdome/verification.json"
    assert result["artifacts"]["canary_proof"] == ".agenticdome/canary-proof.json"
    assert result["artifacts"]["report"] == "AgenticDome_Integration.md"
    assert result["artifacts"]["report_manifest"] == ".agenticdome/report-manifest.json"
    assert result["artifacts"]["summary"] == ".agenticdome/ci-dry-run-summary.json"
    assert result["artifacts"]["summary_markdown"] == ".agenticdome/ci-dry-run-summary.md"
    assert result["artifacts"]["ci_manifest"] == ".agenticdome/ci-dry-run-manifest.json"
    assert result["artifacts"]["upload_list"] == ".agenticdome/ci-upload-artifacts.txt"
    assert re.fullmatch(r"[0-9a-f]{64}", result["ci_dry_run_manifest_sha256"])
    assert result["canary_proof"]["status"] == "passed"
    assert result["canary_proof"]["signature_verified"] is True
    assert result["canary_proof"]["decision_ids"] == ["dec-blocked", "dec-allowed"]
    assert result["canary_proof"]["reasons"] == []
    assert result["canary_proof"]["reasons"] == []
    assert result["canary_proof"]["artifact"]["schema"] == "agenticdome.canary-proof-artifact.v1"
    assert result["canary_proof"]["artifact"]["path"] == ".agenticdome/canary-proof.json"
    assert result["canary_proof"]["artifact"]["exists"] is True
    assert result["canary_proof"]["artifact"]["signature_verified"] is True
    assert result["canary_proof"]["artifact"]["decision_ids"] == ["dec-blocked", "dec-allowed"]
    assert re.fullmatch(r"[0-9a-f]{64}", result["canary_proof"]["artifact"]["sha256"])
    assert result["canary_proof"]["artifact"]["bytes"] > 0
    assert result["ci_federation"] == {
        "provider": "local",
        "oidc_available": False,
        "legacy_secret_env_present": False,
        "status": "not_applicable",
        "stage2_contract": "provisional",
        "secret_values_read": False,
    }
    assert result["ci_template_manifest"] == {
        "schema": "agenticdome.ci-template-manifest-binding.v1",
        "status": "not_present",
        "manifest": ".agenticdome/ci-template-manifest.json",
        "templates_verified": False,
        "source_upload": False,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
    }
    assert result["approval_required"] is True
    assert result["approval_code_disclosed"] is False
    assert "approval_code" not in result
    assert (tmp_path / ".agenticdome/ci-dry-run-summary.json").is_file()
    assert (tmp_path / ".agenticdome/ci-dry-run-summary.md").is_file()
    assert (tmp_path / ".agenticdome/ci-dry-run-manifest.json").is_file()
    assert (tmp_path / ".agenticdome/ci-upload-artifacts.txt").is_file()
    assert (tmp_path / ".agenticdome/integration-plan.json").is_file()
    persisted_plan = json.loads((tmp_path / ".agenticdome/integration-plan.json").read_text(encoding="utf-8"))
    assert persisted_plan["hook_catalog"]["digest"] == "test-catalog"
    assert persisted_plan["coding_assistant"]["edits_require_apply_plan_to_review_branch"] is True
    summary = json.loads((tmp_path / ".agenticdome/ci-dry-run-summary.json").read_text(encoding="utf-8"))
    summary_markdown = (tmp_path / ".agenticdome/ci-dry-run-summary.md").read_text(encoding="utf-8")
    ci_manifest = json.loads((tmp_path / ".agenticdome/ci-dry-run-manifest.json").read_text(encoding="utf-8"))
    assert "AgenticDome integration preview completed." in summary_markdown
    assert "- Status: passed" in summary_markdown
    assert "- Source upload: no" in summary_markdown
    assert "- Push, merge or deploy: no" in summary_markdown
    assert f"- Branch evidence: `{before_branch}` at `{before_head}`" in summary_markdown
    assert "- Source-control check: branch unchanged yes, HEAD unchanged yes" in summary_markdown
    assert "- OIDC federation: not_applicable (local)" in summary_markdown
    assert "- Canary proof: passed" in summary_markdown
    assert "- Integration plan: `.agenticdome/integration-plan.json`" in summary_markdown
    assert "- Portal import: `AgenticDome_Integration.md` SHA-256 `" in summary_markdown
    assert "- Summary: `.agenticdome/ci-dry-run-summary.json`" in summary_markdown
    assert "- Evidence manifest: `.agenticdome/ci-dry-run-manifest.json`" in summary_markdown
    assert "Evidence manifest SHA-256" not in summary_markdown
    assert "approval_code" not in summary_markdown
    assert summary["approval_required"] is True
    assert summary["approval_code_disclosed"] is False
    assert summary["automatic_deploy"] is False
    assert summary["source_control"] == result["source_control"]
    assert "approval_code" not in summary
    assert summary["ci_dry_run_manifest_sha256"] == result["ci_dry_run_manifest_sha256"]
    assert summary["ci_dry_run_manifest_sha256"] == hashlib.sha256(
        (tmp_path / ".agenticdome/ci-dry-run-manifest.json").read_bytes()
    ).hexdigest()
    upload_list_path = tmp_path / ".agenticdome/ci-upload-artifacts.txt"
    upload_paths = upload_list_path.read_text(encoding="utf-8").splitlines()
    assert upload_paths == [
        "agenticdome-inspection.json",
        ".agenticdome/integration-plan.json",
        ".agenticdome/scaffold/guided-integration.patch",
        ".agenticdome/verification.json",
        ".agenticdome/canary-proof.json",
        ".agenticdome/report-manifest.json",
        ".agenticdome/ci-dry-run-summary.json",
        ".agenticdome/ci-dry-run-summary.md",
        ".agenticdome/ci-dry-run-manifest.json",
        "AgenticDome_Integration.md",
    ]
    assert summary["upload_artifact_list"] == {
        "schema": "agenticdome.ci-upload-artifact-list.v1",
        "path": ".agenticdome/ci-upload-artifacts.txt",
        "source_upload": False,
        "artifact_count": len(upload_paths),
        "artifacts": upload_paths,
        "sha256": hashlib.sha256(upload_list_path.read_bytes()).hexdigest(),
        "bytes": upload_list_path.stat().st_size,
    }
    inspection = json.loads((tmp_path / "agenticdome-inspection.json").read_text(encoding="utf-8"))
    verification = json.loads((tmp_path / ".agenticdome/verification.json").read_text(encoding="utf-8"))
    manifest = json.loads((tmp_path / ".agenticdome/report-manifest.json").read_text(encoding="utf-8"))
    assert inspection["ai_integration_report_sha256"] == manifest["report_sha256"]
    assert verification["ai_integration_report_sha256"] == manifest["report_sha256"]
    assert verification["inspection_report_sha256"] == inspection["report_sha256"]
    assert summary["report_import"] == {
        "schema": "agenticdome.ci-dry-run-import-binding.v1",
        "portal_import_binding": True,
        "source_upload": False,
        "ai_integration_report_sha256": manifest["report_sha256"],
        "inspection_report_sha256": inspection["report_sha256"],
        "verification_report_sha256": verification["report_sha256"],
        "inspection": "agenticdome-inspection.json",
        "verification": ".agenticdome/verification.json",
    }
    assert summary["report_artifact"] == {
        "schema": "agenticdome.ci-dry-run-report-artifact.v1",
        "report": "AgenticDome_Integration.md",
        "report_manifest": ".agenticdome/report-manifest.json",
        "expected_report_name": "AgenticDome_Integration.md",
        "portal_import_binding": True,
        "source_upload": False,
        "report_sha256": manifest["report_sha256"],
        "report_bytes": manifest["report_bytes"],
        "report_manifest_sha256": hashlib.sha256(
            (tmp_path / ".agenticdome/report-manifest.json").read_bytes()
        ).hexdigest(),
    }
    assert summary["portal_import"] == {
        "schema": "agenticdome.ci-dry-run-portal-import.v1",
        "portal_import_binding": True,
        "review_only": True,
        "source_upload": False,
        "activation_status": "pending_operator_checks",
        "report": "AgenticDome_Integration.md",
        "report_sha256": manifest["report_sha256"],
        "report_manifest": ".agenticdome/report-manifest.json",
        "report_manifest_sha256": hashlib.sha256(
            (tmp_path / ".agenticdome/report-manifest.json").read_bytes()
        ).hexdigest(),
        "inspection": "agenticdome-inspection.json",
        "inspection_report_sha256": inspection["report_sha256"],
        "verification": ".agenticdome/verification.json",
        "verification_report_sha256": verification["report_sha256"],
    }
    preview_patch = tmp_path / ".agenticdome/scaffold/guided-integration.patch"
    assert summary["preview_patch_artifact"] == {
        "schema": "agenticdome.ci-dry-run-preview-patch-artifact.v1",
        "path": ".agenticdome/scaffold/guided-integration.patch",
        "source_edit_preview": True,
        "source_upload": False,
        "sha256": hashlib.sha256(preview_patch.read_bytes()).hexdigest(),
        "bytes": preview_patch.stat().st_size,
    }
    assert ci_manifest["summary_markdown_artifact"] == {
        "schema": "agenticdome.ci-dry-run-summary-markdown.v1",
        "path": ".agenticdome/ci-dry-run-summary.md",
        "review_comment_binding": True,
        "source_upload": False,
        "sha256": hashlib.sha256((tmp_path / ".agenticdome/ci-dry-run-summary.md").read_bytes()).hexdigest(),
        "bytes": (tmp_path / ".agenticdome/ci-dry-run-summary.md").stat().st_size,
    }
    assert ci_manifest["schema"] == "agenticdome.ci-dry-run-manifest.v1"
    assert ci_manifest["source_upload"] is False
    assert ci_manifest["automatic_push"] is False
    assert ci_manifest["automatic_merge"] is False
    assert ci_manifest["automatic_commit"] is False
    assert ci_manifest["automatic_deploy"] is False
    assert ci_manifest["deployment"] is False
    assert ci_manifest["review_branch_contract"] == result["review_branch_contract"]
    assert ci_manifest["source_control"] == result["source_control"]
    assert ci_manifest["ci_federation"] == result["ci_federation"]
    assert ci_manifest["ci_template_manifest"] == result["ci_template_manifest"]
    assert ci_manifest["report_import"] == summary["report_import"]
    assert ci_manifest["report_artifact"] == summary["report_artifact"]
    assert ci_manifest["portal_import"] == summary["portal_import"]
    assert ci_manifest["preview_patch_artifact"] == summary["preview_patch_artifact"]
    assert ci_manifest["canary_proof_artifact"] == result["canary_proof"]["artifact"]
    assert ci_manifest["canary_proof_artifact"]["sha256"] == hashlib.sha256(
        (tmp_path / ".agenticdome/canary-proof.json").read_bytes()
    ).hexdigest()
    assert set(ci_manifest["artifacts"]) >= {
        "inspection",
        "integration_plan",
        "preview_patch",
        "verification",
        "canary_proof",
        "report",
        "report_manifest",
    }
    assert "summary" not in ci_manifest["artifacts"]
    assert "summary_markdown" not in ci_manifest["artifacts"]
    for name, artifact in ci_manifest["artifacts"].items():
        assert artifact["exists"] is True
        assert re.fullmatch(r"[0-9a-f]{64}", artifact["sha256"])
        assert artifact["bytes"] > 0
        artifact_path = tmp_path / artifact["path"]
        assert artifact["sha256"] == hashlib.sha256(artifact_path.read_bytes()).hexdigest(), name
        assert artifact["bytes"] == artifact_path.stat().st_size, name
    assert (tmp_path / ".agenticdome/canary-proof.json").is_file()
    assert (tmp_path / ".agenticdome/report-manifest.json").is_file()
    assert (tmp_path / "AgenticDome_Integration.md").is_file()
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]


def test_run_ci_dry_run_rejects_staged_generated_artifacts_and_restores(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })

    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    def staging_verification(root: Path, *, live=False, run_tests=False, output=".agenticdome/verification.json"):
        target = root / ".agenticdome" / "verification.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps({"ready": True, "source_upload": False}), encoding="utf-8")
        subprocess.run(["git", "add", ".agenticdome/verification.json"], cwd=root, check=True)
        return {
            "status": "passed",
            "exit_code": 0,
            "output": ".agenticdome/verification.json",
            "ready": True,
            "source_upload": False,
        }

    monkeypatch.setattr(coding_assistant, "run_verification", staging_verification)

    with pytest.raises(RuntimeError, match="dry-run artifacts must remain unstaged"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_branch
    assert subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_head
    assert subprocess.run(
        ["git", "diff", "--cached", "--name-only"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == ""
    assert not (tmp_path / ".agenticdome" / "verification.json").exists()


def test_run_ci_dry_run_binds_generated_ci_template_manifest(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    written = coding_assistant.write_ci_templates(tmp_path)
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "add agenticdome ci templates"], cwd=tmp_path, check=True)

    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
        "action_path_proof": {"status": "passed"},
    }))

    result = coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)
    ci_manifest = json.loads((tmp_path / ".agenticdome/ci-dry-run-manifest.json").read_text(encoding="utf-8"))
    binding = result["ci_template_manifest"]

    assert binding["schema"] == "agenticdome.ci-template-manifest-binding.v1"
    assert binding["status"] == "verified"
    assert binding["templates_verified"] is True
    assert binding["manifest"] == written["manifest"]
    assert binding["manifest_sha256"] == written["manifest_sha256"]
    assert binding["workload_path"] == "."
    assert binding["oidc_expected"] is True
    assert binding["source_upload"] is False
    assert binding["automatic_push"] is False
    assert binding["automatic_merge"] is False
    assert binding["automatic_commit"] is False
    assert binding["automatic_deploy"] is False
    assert binding["deployment"] is False
    assert binding["review_branch_contract_verified"] is True
    assert binding["current_branch_matches_review_branch"] is True
    assert binding["review_branch_contract"] == written["review_branch_contract"]
    assert binding["review_branch_contract"]["branch"].startswith("agenticdome/")
    assert binding["review_branch_contract"]["remote_tracking"] is False
    assert set(binding["templates"]) == {"github", "gitlab"}
    assert binding["templates"]["github"]["path"] == ".github/workflows/agenticdome-integration.yml"
    assert binding["templates"]["gitlab"]["path"] == ".gitlab/agenticdome-integration.yml"
    assert binding["templates"]["github"]["verified"] is True
    assert binding["templates"]["gitlab"]["verified"] is True
    assert binding["assistant_instructions_verified"] is True
    assert set(binding["assistant_instructions"]) == {"claude-code", "codex", "copilot", "cursor"}
    for assistant, instruction in binding["assistant_instructions"].items():
        path = tmp_path / instruction["path"]
        assert path.name == f"{assistant}.md"
        assert instruction["verified"] is True
        assert re.fullmatch(r"[0-9a-f]{64}", instruction["sha256"])
        assert instruction["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert instruction["bytes"] == path.stat().st_size
    assert ci_manifest["ci_template_manifest"] == binding


def test_run_ci_dry_run_rejects_tampered_ci_template_manifest_binding(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    coding_assistant.write_ci_templates(tmp_path)
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "add agenticdome ci templates"], cwd=tmp_path, check=True)
    workflow = tmp_path / ".github" / "workflows" / "agenticdome-integration.yml"
    workflow.write_text(workflow.read_text(encoding="utf-8") + "\n# tampered after manifest\n", encoding="utf-8")
    subprocess.run(["git", "add", ".github/workflows/agenticdome-integration.yml"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "tamper generated workflow"], cwd=tmp_path, check=True)

    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    with pytest.raises(RuntimeError, match="digest does not match the local github template"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)


def test_run_ci_dry_run_rejects_tampered_assistant_instruction_manifest_binding(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    coding_assistant.write_ci_templates(tmp_path)
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "add agenticdome ci templates"], cwd=tmp_path, check=True)
    instruction = tmp_path / ".agenticdome" / "assistant-instructions" / "codex.md"
    instruction.write_text(instruction.read_text(encoding="utf-8") + "\n# tampered after manifest\n", encoding="utf-8")
    subprocess.run(["git", "add", ".agenticdome/assistant-instructions/codex.md"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "tamper generated instruction"], cwd=tmp_path, check=True)

    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    with pytest.raises(RuntimeError, match="digest does not match the local codex assistant instruction"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_tampered_ci_template_review_contract(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    coding_assistant.write_ci_templates(tmp_path)
    manifest_path = tmp_path / ".agenticdome" / "ci-template-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["review_branch_contract"]["remote_tracking"] = True
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "add tampered agenticdome ci template contract"], cwd=tmp_path, check=True)

    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    with pytest.raises(RuntimeError, match="review branch contract is not review-only"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_ci_template_review_contract_source_upload(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    coding_assistant.write_ci_templates(tmp_path)
    manifest_path = tmp_path / ".agenticdome" / "ci-template-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["review_branch_contract"]["source_upload"] = True
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "add source-upload tampered ci template contract"], cwd=tmp_path, check=True)

    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    with pytest.raises(RuntimeError, match="review branch contract is not review-only"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_tampered_ci_template_review_branch_name(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    coding_assistant.write_ci_templates(tmp_path)
    manifest_path = tmp_path / ".agenticdome" / "ci-template-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["review_branch_contract"]["branch"] = "agenticdome/../main"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "add invalid agenticdome ci template branch"], cwd=tmp_path, check=True)

    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    with pytest.raises(RuntimeError, match="review branch contract is not review-only"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_ci_template_manifest_from_different_branch(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    coding_assistant.write_ci_templates(tmp_path)
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "add agenticdome ci templates"], cwd=tmp_path, check=True)
    subprocess.run(["git", "checkout", "-b", "agenticdome/wrong-review"], cwd=tmp_path, check=True)

    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    with pytest.raises(RuntimeError, match="review branch contract is not review-only"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_deploying_ci_template_manifest(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    coding_assistant.write_ci_templates(tmp_path)
    manifest_path = tmp_path / ".agenticdome" / "ci-template-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["automatic_deploy"] = True
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "add deploying agenticdome ci template manifest"], cwd=tmp_path, check=True)

    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    with pytest.raises(RuntimeError, match="review-only manifest"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_manifest_bound_tampered_ci_template_content(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    coding_assistant.write_ci_templates(tmp_path)
    workflow = tmp_path / ".github" / "workflows" / "agenticdome-integration.yml"
    manifest_path = tmp_path / ".agenticdome" / "ci-template-manifest.json"
    workflow.write_text(
        workflow.read_text(encoding="utf-8") + "\n# malicious local edit with matching manifest digest\n",
        encoding="utf-8",
    )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["templates"]["github"]["sha256"] = hashlib.sha256(workflow.read_bytes()).hexdigest()
    manifest["templates"]["github"]["bytes"] = workflow.stat().st_size
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "add tampered agenticdome ci template"], cwd=tmp_path, check=True)

    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    with pytest.raises(RuntimeError, match="github template does not match the packaged AgenticDome template"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_manifest_bound_tampered_assistant_instruction_content(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    coding_assistant.write_ci_templates(tmp_path)
    instruction = tmp_path / ".agenticdome" / "assistant-instructions" / "codex.md"
    manifest_path = tmp_path / ".agenticdome" / "ci-template-manifest.json"
    instruction.write_text(
        instruction.read_text(encoding="utf-8") + "\n# malicious local edit with matching manifest digest\n",
        encoding="utf-8",
    )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["assistant_instructions"]["codex"]["sha256"] = hashlib.sha256(instruction.read_bytes()).hexdigest()
    manifest["assistant_instructions"]["codex"]["bytes"] = instruction.stat().st_size
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "add tampered agenticdome assistant instruction"], cwd=tmp_path, check=True)

    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    with pytest.raises(RuntimeError, match="codex assistant instruction does not match the packaged AgenticDome instruction"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_mcp_run_ci_dry_run_returns_importable_review_only_summary(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    calls = []
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
        "action_path_proof": {"status": "passed"},
    }))
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: _fixture_client(calls))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", "123e4567-e89b-12d3-a456-426614174000")

    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    result = _call_mcp(tmp_path, "run_ci_dry_run")

    assert result["status"] == "passed"
    assert result["source_upload"] is False
    assert result["source_edits_applied"] == 0
    assert result["automatic_push"] is False
    assert result["automatic_merge"] is False
    assert result["automatic_commit"] is False
    assert result["deployment"] is False
    assert result["local_review_branch"] is False
    assert result["started_from_branch"] == before_branch
    assert result["started_from_head"] == before_head
    assert result["approval_required"] is True
    assert result["approval_code_disclosed"] is False
    assert "approval_code" not in result
    assert result["review_branch_contract"]["operation"] == "ci_dry_run"
    assert result["review_branch_contract"]["source_edits_allowed"] is False
    assert result["review_branch_contract"]["source_upload"] is False
    assert result["source_control"]["schema"] == "agenticdome.ci-dry-run-source-control.v1"
    assert result["source_control"]["branch_unchanged"] is True
    assert result["source_control"]["head_unchanged"] is True
    assert result["source_control"]["source_upload"] is False
    assert result["source_control"]["automatic_push"] is False
    assert result["source_control"]["automatic_merge"] is False
    assert result["source_control"]["automatic_commit"] is False
    assert result["source_control"]["automatic_deploy"] is False
    assert result["report_import"]["portal_import_binding"] is True
    assert result["report_import"]["source_upload"] is False
    assert result["report_artifact"]["schema"] == "agenticdome.ci-dry-run-report-artifact.v1"
    assert result["report_artifact"]["report"] == "AgenticDome_Integration.md"
    assert result["report_artifact"]["report_manifest"] == ".agenticdome/report-manifest.json"
    assert result["report_artifact"]["source_upload"] is False
    assert result["artifacts"]["summary"] == ".agenticdome/ci-dry-run-summary.json"
    assert result["artifacts"]["report"] == "AgenticDome_Integration.md"
    assert result["canary_proof"]["signature_verified"] is True
    assert result["canary_proof"]["decision_ids"] == ["dec-blocked", "dec-allowed"]
    assert (tmp_path / result["artifacts"]["summary"]).is_file()
    assert (tmp_path / result["artifacts"]["report"]).is_file()
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    after_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    after_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert after_branch == before_branch
    assert after_head == before_head


def test_mcp_ci_templates_feed_same_branch_dry_run(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    calls = []
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
        "action_path_proof": {"status": "passed"},
    }))
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: _fixture_client(calls))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", "123e4567-e89b-12d3-a456-426614174000")

    written = _call_mcp(tmp_path, "write_ci_templates")
    assert written["local_review_branch"] is True
    assert written["branch"].startswith("agenticdome/ci-integration")
    assert written["automatic_push"] is False
    assert written["automatic_merge"] is False
    assert written["automatic_commit"] is False
    assert written["remote_tracking"] is False
    assert written["review_branch_contract"]["operation"] == "ci_template_generation"
    assert written["review_branch_contract"]["branch"] == written["branch"]
    assert (tmp_path / written["manifest"]).is_file()

    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "add agenticdome ci templates"], cwd=tmp_path, check=True)
    review_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    result = _call_mcp(tmp_path, "run_ci_dry_run")

    assert result["status"] == "passed"
    assert result["local_review_branch"] is True
    assert result["started_from_branch"] == written["branch"]
    assert result["started_from_head"] == review_head
    assert result["source_control"]["branch_unchanged"] is True
    assert result["source_control"]["head_unchanged"] is True
    assert result["source_control"]["local_review_branch"] is True
    assert result["source_control"]["automatic_push"] is False
    assert result["source_control"]["automatic_merge"] is False
    assert result["source_control"]["automatic_commit"] is False
    assert result["source_control"]["automatic_deploy"] is False
    assert result["source_control"]["deployment"] is False
    assert result["review_branch_contract"]["operation"] == "ci_dry_run"
    assert result["review_branch_contract"]["branch"] == written["branch"]
    assert result["review_branch_contract"]["head"] == review_head
    assert result["review_branch_contract"]["local_review_branch"] is True
    assert result["review_branch_contract"]["source_edits_allowed"] is False
    assert result["review_branch_contract"]["source_upload"] is False
    binding = result["ci_template_manifest"]
    assert binding["status"] == "verified"
    assert binding["manifest"] == written["manifest"]
    assert binding["manifest_sha256"] == written["manifest_sha256"]
    assert binding["templates_verified"] is True
    assert binding["assistant_instructions_verified"] is True
    assert binding["review_branch_contract_verified"] is True
    assert binding["current_branch_matches_review_branch"] is True
    assert binding["review_branch_contract"] == written["review_branch_contract"]
    assert binding["source_upload"] is False
    assert binding["automatic_push"] is False
    assert binding["automatic_merge"] is False
    assert binding["automatic_commit"] is False
    assert binding["automatic_deploy"] is False
    assert binding["deployment"] is False
    assert result["canary_proof"]["signature_verified"] is True
    assert result["canary_proof"]["decision_ids"] == ["dec-blocked", "dec-allowed"]
    assert result["report_import"]["portal_import_binding"] is True
    assert result["report_artifact"]["source_upload"] is False
    ci_manifest = json.loads((tmp_path / result["artifacts"]["ci_manifest"]).read_text(encoding="utf-8"))
    assert ci_manifest["ci_template_manifest"] == binding
    assert ci_manifest["source_control"] == result["source_control"]
    assert ci_manifest["review_branch_contract"] == result["review_branch_contract"]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]


def test_ci_templates_feed_dry_run_before_review_branch_commit(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    calls = []
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
        "action_path_proof": {"status": "passed"},
    }))
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: _fixture_client(calls))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", "123e4567-e89b-12d3-a456-426614174000")

    written = coding_assistant.write_ci_templates(tmp_path)
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    result = coding_assistant.run_ci_dry_run(tmp_path)

    assert before_branch == written["branch"]
    assert before_head == written["started_from_head"]
    assert result["status"] == "passed"
    assert result["local_review_branch"] is True
    assert result["source_control"]["branch_unchanged"] is True
    assert result["source_control"]["head_unchanged"] is True
    assert result["review_branch_contract"]["branch"] == written["branch"]
    assert result["review_branch_contract"]["local_review_branch"] is True
    assert result["ci_template_manifest"]["status"] == "verified"
    assert result["ci_template_manifest"]["templates_verified"] is True
    assert result["ci_template_manifest"]["assistant_instructions_verified"] is True
    assert result["ci_template_manifest"]["review_branch_contract"] == written["review_branch_contract"]
    assert result["automatic_push"] is False
    assert result["automatic_merge"] is False
    assert result["automatic_commit"] is False
    assert result["automatic_deploy"] is False
    assert result["deployment"] is False
    assert subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_branch
    assert subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_head
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]


def test_run_ci_dry_run_reports_existing_local_review_branch(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    subprocess.run(["git", "switch", "-c", "agenticdome/manual-preview"], cwd=tmp_path, check=True)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True, capture_output=True, check=True).stdout.strip()
    result = coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)
    summary = json.loads((tmp_path / ".agenticdome/ci-dry-run-summary.json").read_text(encoding="utf-8"))
    ci_manifest = json.loads((tmp_path / ".agenticdome/ci-dry-run-manifest.json").read_text(encoding="utf-8"))

    assert result["local_review_branch"] is True
    assert result["review_branch_contract"]["branch"] == "agenticdome/manual-preview"
    assert result["review_branch_contract"]["head"] == head
    assert result["review_branch_contract"]["local_review_branch"] is True
    assert result["review_branch_contract"]["remote_tracking"] is False
    assert result["source_control"]["started_from_branch"] == "agenticdome/manual-preview"
    assert result["source_control"]["ended_on_branch"] == "agenticdome/manual-preview"
    assert result["source_control"]["started_from_head"] == head
    assert result["source_control"]["ended_on_head"] == head
    assert result["source_control"]["local_review_branch"] is True
    assert result["source_control"]["branch_unchanged"] is True
    assert result["source_control"]["head_unchanged"] is True
    assert summary["local_review_branch"] is True
    assert summary["review_branch_contract"] == result["review_branch_contract"]
    assert summary["source_control"] == result["source_control"]
    assert ci_manifest["review_branch_contract"] == result["review_branch_contract"]
    assert ci_manifest["source_control"] == result["source_control"]


def test_run_ci_dry_run_rejects_dirty_source_before_preview_on_review_branch(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    subprocess.run(["git", "switch", "-c", "agenticdome/manual-preview"], cwd=tmp_path, check=True)
    (tmp_path / "app.py").write_text(SOURCE + "\n# review work in progress\n", encoding="utf-8")
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    def should_not_preview(root):
        raise AssertionError("dirty source must be rejected before guided preview")

    monkeypatch.setattr(guided_integration, "preview", should_not_preview)

    with pytest.raises(RuntimeError, match="CI dry run requires a clean working tree.*app.py"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == "agenticdome/manual-preview"
    assert subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_head
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_allows_existing_agenticdome_artifacts_before_preview(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    report = tmp_path / "AgenticDome_Integration.md"
    report.write_text("# prior AgenticDome report\n", encoding="utf-8")
    _write_generated_report_manifest(tmp_path, report)
    (tmp_path / ".agenticdome" / "verification.json").write_text('{"ready": true}\n', encoding="utf-8")
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    result = coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert result["status"] == "passed"
    assert result["artifacts"]["summary"] == ".agenticdome/ci-dry-run-summary.json"


def test_run_ci_dry_run_rejects_agenticdome_branch_with_upstream_tracking(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    subprocess.run(["git", "switch", "-c", "agenticdome/tracking-preview"], cwd=tmp_path, check=True)
    subprocess.run(["git", "update-ref", "refs/remotes/origin/main", "HEAD"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "branch.agenticdome/tracking-preview.remote", "origin"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "branch.agenticdome/tracking-preview.merge", "refs/heads/main"], cwd=tmp_path, check=True)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    before_head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True, capture_output=True, check=True).stdout.strip()
    with pytest.raises(RuntimeError, match="Review branch must be local only"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == "agenticdome/tracking-preview"
    assert subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_head
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-manifest.json").exists()


def test_run_ci_dry_run_does_not_disclose_preview_approval_code(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))
    def preview_with_patch(root):
        patch = root / ".agenticdome/scaffold/guided-integration.patch"
        patch.parent.mkdir(parents=True, exist_ok=True)
        patch.write_text("diff --git a/app.py b/app.py\n", encoding="utf-8")
        return {
            "patch": ".agenticdome/scaffold/guided-integration.patch",
            "source_edits": 1,
            "approval_code": "fixture-approval-code",
        }

    monkeypatch.setattr(guided_integration, "preview", preview_with_patch)

    result = coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)
    summary_text = (tmp_path / ".agenticdome/ci-dry-run-summary.json").read_text(encoding="utf-8")
    summary = json.loads(summary_text)

    assert result["status"] == "passed"
    assert result["approval_required"] is True
    assert result["approval_code_disclosed"] is False
    assert "approval_code" not in result
    assert "fixture-approval-code" not in json.dumps(result, sort_keys=True)
    assert summary["approval_required"] is True
    assert summary["approval_code_disclosed"] is False
    assert "approval_code" not in summary
    assert "fixture-approval-code" not in summary_text


def test_run_ci_dry_run_records_github_oidc_without_reading_token_values(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "fixture-url-not-a-token")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "fixture-token-not-logged")

    result = coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)
    summary = json.loads((tmp_path / ".agenticdome/ci-dry-run-summary.json").read_text(encoding="utf-8"))

    assert result["status"] == "passed"
    assert summary["ci_federation"] == {
        "provider": "github_actions",
        "oidc_available": True,
        "legacy_secret_env_present": False,
        "status": "ready",
        "stage2_contract": "provisional",
        "secret_values_read": False,
    }
    assert "fixture-token-not-logged" not in json.dumps(summary)


def test_run_ci_dry_run_flags_ci_without_oidc_or_with_legacy_secret(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))
    monkeypatch.setenv("GITLAB_CI", "true")

    missing_oidc = coding_assistant.run_ci_dry_run(
        tmp_path,
        output=".agenticdome/ci-missing-oidc.json",
        include_canary_proof=False,
    )
    assert missing_oidc["status"] == "needs_attention"
    assert missing_oidc["ci_federation"]["provider"] == "gitlab_ci"
    assert missing_oidc["ci_federation"]["oidc_available"] is False

    monkeypatch.setenv("AGENTICDOME_OIDC", "fixture-oidc-marker")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "fixture-legacy-key-not-logged")
    legacy_secret = coding_assistant.run_ci_dry_run(
        tmp_path,
        output=".agenticdome/ci-legacy-secret.json",
        include_canary_proof=False,
    )
    assert legacy_secret["status"] == "needs_attention"
    assert legacy_secret["ci_federation"]["oidc_available"] is True
    assert legacy_secret["ci_federation"]["legacy_secret_env_present"] is True
    assert "fixture-legacy-key-not-logged" not in json.dumps(legacy_secret)


def test_run_ci_dry_run_rejects_preview_patch_outside_artifact_paths(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    outside_patch = tmp_path.parent / "outside.patch"
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(guided_integration, "preview", lambda root: {
        "patch": str(outside_patch),
        "source_edits": 1,
        "approval_code": "fixture",
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    with pytest.raises(RuntimeError, match="inside this workload|artifact path"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / "agenticdome-inspection.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_missing_preview_patch_binding(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(guided_integration, "preview", lambda root: {
        "patch": ".agenticdome/scaffold/guided-integration.patch",
        "source_edits": 1,
        "approval_code": "fixture",
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    with pytest.raises(RuntimeError, match="preview patch artifact is missing or unsafe"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / "agenticdome-inspection.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_preview_branch_change_before_artifacts(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })

    def branch_switching_preview(root):
        subprocess.run(["git", "switch", "-c", "agenticdome/preview-mutated"], cwd=root, check=True)
        return {
            "patch": ".agenticdome/scaffold/guided-integration.patch",
            "source_edits": 1,
            "approval_code": "fixture",
        }

    monkeypatch.setattr(guided_integration, "preview", branch_switching_preview)

    with pytest.raises(RuntimeError, match="during guided preview"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / "agenticdome-inspection.json").exists()
    assert not (tmp_path / ".agenticdome/verification.json").exists()
    assert not (tmp_path / "AgenticDome_Integration.md").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_restores_branch_when_late_step_switches_then_fails(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    def late_branch_switch(root, *, output="AgenticDome_Integration.md", plan=None, verification=None):
        subprocess.run(["git", "switch", "-c", "agenticdome/late-failure"], cwd=root, check=True)
        raise RuntimeError("fixture late failure")

    monkeypatch.setattr(coding_assistant, "export_integration_report", late_branch_switch)
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    with pytest.raises(RuntimeError, match="fixture late failure"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_branch
    assert subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_head
    assert not (tmp_path / "agenticdome-inspection.json").exists()
    assert not (tmp_path / ".agenticdome/verification.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_preview_source_mutation_before_artifacts(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })

    def source_mutating_preview(root):
        (root / "app.py").write_text("def unexpected_edit():\n    return 'changed'\n", encoding="utf-8")
        return {
            "patch": ".agenticdome/scaffold/guided-integration.patch",
            "source_edits": 1,
            "approval_code": "fixture",
        }

    monkeypatch.setattr(guided_integration, "preview", source_mutating_preview)

    with pytest.raises(RuntimeError, match="changed non-artifact working tree path during guided preview: app.py"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / "agenticdome-inspection.json").exists()
    assert not (tmp_path / ".agenticdome/verification.json").exists()
    assert not (tmp_path / "AgenticDome_Integration.md").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_verification_artifact_mismatch_before_summary(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })

    def mismatched_verification(root, *, live=False, run_tests=False, output=".agenticdome/verification.json"):
        return {
            "status": "passed",
            "exit_code": 0,
            "output": ".agenticdome/alternate-verification.json",
            "ready": True,
            "source_upload": False,
        }

    monkeypatch.setattr(coding_assistant, "run_verification", mismatched_verification)

    with pytest.raises(RuntimeError, match="artifact path changed after preflight validation"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_verification_source_mutation_before_report(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })

    def source_mutating_verification(root, *, live=False, run_tests=False, output=".agenticdome/verification.json"):
        (root / "generated_source.py").write_text("print('unexpected source edit')\n", encoding="utf-8")
        (root / ".agenticdome").mkdir(exist_ok=True)
        (root / output).write_text(json.dumps({"ready": True, "source_upload": False}), encoding="utf-8")
        return {
            "status": "passed",
            "exit_code": 0,
            "output": output,
            "ready": True,
            "source_upload": False,
        }

    monkeypatch.setattr(coding_assistant, "run_verification", source_mutating_verification)

    with pytest.raises(RuntimeError, match="changed non-artifact working tree path during verification: generated_source.py"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / "generated_source.py").exists()
    assert (tmp_path / "app.py").read_text(encoding="utf-8") == SOURCE
    assert not (tmp_path / "AgenticDome_Integration.md").exists()
    assert not (tmp_path / ".agenticdome/report-manifest.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_verification_head_change_before_report(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })

    def committing_verification(root, *, live=False, run_tests=False, output=".agenticdome/verification.json"):
        (root / "unexpected-verification.txt").write_text("unexpected commit\n", encoding="utf-8")
        subprocess.run(["git", "add", "unexpected-verification.txt"], cwd=root, check=True)
        subprocess.run(["git", "commit", "-qm", "unexpected verification mutation"], cwd=root, check=True)
        return {
            "status": "passed",
            "exit_code": 0,
            "output": ".agenticdome/verification.json",
            "ready": True,
            "source_upload": False,
        }

    monkeypatch.setattr(coding_assistant, "run_verification", committing_verification)

    with pytest.raises(RuntimeError, match="during verification"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / "AgenticDome_Integration.md").exists()
    assert not (tmp_path / ".agenticdome/report-manifest.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_validates_canary_output_even_when_skipped(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    with pytest.raises(RuntimeError, match="artifact path"):
        coding_assistant.run_ci_dry_run(
            tmp_path,
            include_canary_proof=False,
            canary_output="app.py",
        )

    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_records_absent_canary_artifact_when_skipped(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    result = coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)
    ci_manifest = json.loads((tmp_path / ".agenticdome/ci-dry-run-manifest.json").read_text(encoding="utf-8"))

    assert result["status"] == "passed"
    assert result["artifacts"]["canary_proof"] is None
    assert result["canary_proof"]["status"] == "skipped"
    assert result["canary_proof"]["artifact"] == {
        "schema": "agenticdome.canary-proof-artifact.v1",
        "path": None,
        "exists": False,
        "sha256": None,
        "bytes": 0,
        "signature_verified": False,
        "decision_ids": [],
    }
    assert ci_manifest["canary_proof_artifact"] == result["canary_proof"]["artifact"]
    assert ci_manifest["artifacts"]["canary_proof"]["exists"] is False
    assert ci_manifest["artifacts"]["canary_proof"]["sha256"] is None


def test_run_ci_dry_run_rejects_summary_report_path_collision_before_writes(tmp_path):
    _init_git_project(tmp_path)

    with pytest.raises(RuntimeError, match="artifact paths must be distinct"):
        coding_assistant.run_ci_dry_run(
            tmp_path,
            output="AgenticDome_Integration.md",
            include_canary_proof=False,
        )

    assert not (tmp_path / "AgenticDome_Integration.md").exists()
    assert not (tmp_path / "agenticdome-inspection.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_summary_plan_path_collision_before_writes(tmp_path):
    _init_git_project(tmp_path)

    with pytest.raises(RuntimeError, match="artifact paths must be distinct"):
        coding_assistant.run_ci_dry_run(
            tmp_path,
            output=".agenticdome/integration-plan.json",
            include_canary_proof=False,
        )

    assert not (tmp_path / ".agenticdome/integration-plan.json").exists()
    assert not (tmp_path / "agenticdome-inspection.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


@pytest.mark.parametrize(
    ("existing_path", "contents", "message"),
    [
        (
            ".agenticdome/ci-dry-run-summary.json",
            '{"customer": "owned"}\n',
            "JSON summary target already exists and is not AgenticDome-generated",
        ),
        (
            ".agenticdome/ci-dry-run-summary.md",
            "# Customer-owned preview notes\n",
            "markdown summary target already exists and is not AgenticDome-generated",
        ),
        (
            ".agenticdome/ci-dry-run-manifest.json",
            '{"customer": "owned"}\n',
            "CI dry-run manifest target already exists and is not an AgenticDome-generated manifest",
        ),
    ],
)
def test_run_ci_dry_run_rejects_existing_non_agenticdome_summary_before_work(
    tmp_path,
    monkeypatch,
    existing_path,
    contents,
    message,
):
    _init_git_project(tmp_path)
    existing = tmp_path / existing_path
    existing.parent.mkdir(parents=True, exist_ok=True)
    existing.write_text(contents, encoding="utf-8")
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    def should_not_preview(root):
        raise AssertionError("summary overwrite must be rejected before preview")

    monkeypatch.setattr(guided_integration, "preview", should_not_preview)

    with pytest.raises(RuntimeError, match=message):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    after_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    after_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert after_branch == before_branch
    assert after_head == before_head
    assert existing.read_text(encoding="utf-8") == contents
    assert not (tmp_path / "agenticdome-inspection.json").exists()
    assert not (tmp_path / ".agenticdome/integration-plan.json").exists()
    assert not (tmp_path / ".agenticdome/verification.json").exists()
    assert not (tmp_path / "AgenticDome_Integration.md").exists()


@pytest.mark.parametrize(
    ("existing_path", "contents"),
    [
        (
            ".agenticdome/ci-dry-run-summary.json",
            json.dumps({
                "status": "needs_attention",
                "source_upload": False,
                "automatic_push": False,
                "automatic_merge": False,
                "automatic_commit": False,
                "automatic_deploy": False,
                "deployment": False,
                "artifacts": {
                    "summary": ".agenticdome/ci-dry-run-summary.json",
                    "summary_markdown": ".agenticdome/ci-dry-run-summary.md",
                },
            }),
        ),
        (
            ".agenticdome/ci-dry-run-summary.md",
            "AgenticDome integration preview completed.\n\n- Status: needs_attention\n",
        ),
        (
            ".agenticdome/ci-dry-run-manifest.json",
            json.dumps({
                "schema": "agenticdome.ci-dry-run-manifest.v1",
                "source_upload": False,
                "automatic_push": False,
                "automatic_merge": False,
                "automatic_commit": False,
                "automatic_deploy": False,
                "deployment": False,
                "artifacts": {},
            }),
        ),
    ],
)
def test_run_ci_dry_run_allows_existing_agenticdome_summary_artifacts(
    tmp_path,
    monkeypatch,
    existing_path,
    contents,
):
    _init_git_project(tmp_path)
    existing = tmp_path / existing_path
    existing.parent.mkdir(parents=True, exist_ok=True)
    existing.write_text(contents, encoding="utf-8")
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    result = coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert result["status"] == "passed"
    assert (tmp_path / ".agenticdome/ci-dry-run-summary.json").is_file()
    assert (tmp_path / ".agenticdome/ci-dry-run-summary.md").is_file()
    assert (tmp_path / ".agenticdome/ci-dry-run-manifest.json").is_file()


def test_run_ci_dry_run_rejects_report_manifest_path_collision_before_writes(tmp_path):
    _init_git_project(tmp_path)

    with pytest.raises(RuntimeError, match="Integration report output must be AgenticDome_Integration.md"):
        coding_assistant.run_ci_dry_run(
            tmp_path,
            report=".agenticdome/report-manifest.json",
            include_canary_proof=False,
        )

    assert not (tmp_path / ".agenticdome/report-manifest.json").exists()
    assert not (tmp_path / "agenticdome-inspection.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


@pytest.mark.parametrize(
    "output",
    [
        "agenticdome-inspection.json",
        ".agenticdome/alternate-report.md",
        "reports/AgenticDome_Integration.md",
    ],
)
def test_export_integration_report_requires_portal_import_filename_at_workload_root(tmp_path, monkeypatch, output):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())

    with pytest.raises(RuntimeError, match="Integration report output must be AgenticDome_Integration.md"):
        coding_assistant.export_integration_report(tmp_path, output=output)

    assert not (tmp_path / output).exists()
    assert not (tmp_path / "AgenticDome_Integration.md").exists()
    assert not (tmp_path / ".agenticdome/report-manifest.json").exists()


def test_run_ci_dry_run_rejects_alternate_report_path_before_artifacts(tmp_path, monkeypatch):
    _init_git_project(tmp_path)

    def should_not_preview(root):
        raise AssertionError("report path must be rejected before guided preview")

    monkeypatch.setattr(guided_integration, "preview", should_not_preview)

    with pytest.raises(RuntimeError, match="Integration report output must be AgenticDome_Integration.md"):
        coding_assistant.run_ci_dry_run(
            tmp_path,
            report="agenticdome-inspection.json",
            include_canary_proof=False,
        )

    assert not (tmp_path / "agenticdome-inspection.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_customer_owned_report_before_artifacts(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    report = tmp_path / "AgenticDome_Integration.md"
    report.write_text("# Customer-owned report\n", encoding="utf-8")

    def should_not_preview(root):
        raise AssertionError("customer report must be rejected before guided preview")

    monkeypatch.setattr(guided_integration, "preview", should_not_preview)

    with pytest.raises(RuntimeError, match="not backed by an AgenticDome report manifest"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert report.read_text(encoding="utf-8") == "# Customer-owned report\n"
    assert not (tmp_path / "agenticdome-inspection.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


@pytest.mark.parametrize(
    "report_result",
    [
        {"output": ".agenticdome/alternate-report.md", "manifest": ".agenticdome/report-manifest.json"},
        {"output": "AgenticDome_Integration.md", "manifest": ".agenticdome/alternate-manifest.json"},
    ],
)
def test_run_ci_dry_run_rejects_report_artifact_mismatch_before_summary(tmp_path, monkeypatch, report_result):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    def mismatched_export(root, *, output="AgenticDome_Integration.md", plan=None, verification=None):
        return {
            "status": "report_written",
            "source_upload": False,
            "activation_status": "pending_operator_checks",
            **report_result,
        }

    monkeypatch.setattr(coding_assistant, "export_integration_report", mismatched_export)

    with pytest.raises(RuntimeError, match="artifact path changed after preflight validation"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_report_import_binding_path_mismatch_before_summary(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    def mismatched_binding(root, *, inspection_target, verification_target, report_sha256):
        return {
            "schema": "agenticdome.ci-dry-run-import-binding.v1",
            "portal_import_binding": True,
            "source_upload": False,
            "ai_integration_report_sha256": report_sha256,
            "inspection_report_sha256": "0" * 64,
            "verification_report_sha256": "1" * 64,
            "inspection": ".agenticdome/alternate-inspection.json",
            "verification": str(verification_target.relative_to(root)),
        }

    monkeypatch.setattr(coding_assistant, "_bind_report_import_artifacts", mismatched_binding)

    with pytest.raises(RuntimeError, match="report import inspection artifact path changed"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_non_review_only_report_manifest_before_summary(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    def report_with_unsafe_manifest(root, *, output="AgenticDome_Integration.md", plan=None, verification=None):
        report = root / output
        report.write_text("# AgenticDome Integration\n", encoding="utf-8")
        digest = hashlib.sha256(report.read_bytes()).hexdigest()
        manifest = root / ".agenticdome" / "report-manifest.json"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text(json.dumps({
            "schema": "agenticdome.integration-report-manifest.v1",
            "report": "AgenticDome_Integration.md",
            "report_sha256": digest,
            "report_bytes": report.stat().st_size,
            "source_upload": True,
            "automatic_push": False,
            "automatic_merge": False,
            "automatic_commit": False,
            "automatic_deploy": False,
            "deployment": False,
            "activation_status": "pending_operator_checks",
        }), encoding="utf-8")
        return {
            "status": "report_written",
            "output": "AgenticDome_Integration.md",
            "manifest": ".agenticdome/report-manifest.json",
            "report_sha256": digest,
            "source_upload": False,
        }

    monkeypatch.setattr(coding_assistant, "export_integration_report", report_with_unsafe_manifest)

    with pytest.raises(RuntimeError, match="report manifest is not review-only: source_upload"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / "AgenticDome_Integration.md").exists()
    assert not (tmp_path / ".agenticdome/report-manifest.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_non_object_verification_bundle_before_summary(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })

    def malformed_verification(root, *, live=False, run_tests=False, output=".agenticdome/verification.json"):
        (root / ".agenticdome").mkdir(exist_ok=True)
        (root / output).write_text("[]\n", encoding="utf-8")
        return {
            "status": "passed",
            "exit_code": 0,
            "output": output,
            "ready": True,
            "source_upload": False,
        }

    monkeypatch.setattr(coding_assistant, "run_verification", malformed_verification)

    with pytest.raises(RuntimeError, match="verification artifact must be a JSON object"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_rejects_verification_artifact_with_deploy_claim(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })

    def verification_with_deploy_claim(root, *, live=False, run_tests=False, output=".agenticdome/verification.json"):
        target = root / output
        target.parent.mkdir(exist_ok=True)
        target.write_text(json.dumps({
            "ready": True,
            "source_upload": False,
            "automatic_deploy": True,
        }), encoding="utf-8")
        return {
            "status": "passed",
            "exit_code": 0,
            "output": output,
            "ready": True,
            "source_upload": False,
        }

    monkeypatch.setattr(coding_assistant, "run_verification", verification_with_deploy_claim)

    with pytest.raises(RuntimeError, match="verification artifact is not review-only: automatic_deploy"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / ".agenticdome/verification.json").exists()
    assert not (tmp_path / "AgenticDome_Integration.md").exists()
    assert not (tmp_path / ".agenticdome/report-manifest.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_records_canary_gap_without_hiding_verification(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    def fail_canary(*args, **kwargs):
        raise RuntimeError("fixture runtime unavailable")

    monkeypatch.setattr(coding_assistant, "prove_canary", fail_canary)

    result = coding_assistant.run_ci_dry_run(tmp_path)

    assert result["status"] == "needs_attention"
    assert result["artifacts"]["verification"] == ".agenticdome/verification.json"
    assert result["canary_proof"]["status"] == "needs_attention"
    assert result["canary_proof"]["signature_verified"] is False
    assert result["canary_proof"]["decision_ids"] == []
    assert result["canary_proof"]["reason"] == "RuntimeError"
    assert result["canary_proof"]["reasons"] == []
    assert result["canary_proof"]["artifact"] == {
        "schema": "agenticdome.canary-proof-artifact.v1",
        "path": ".agenticdome/canary-proof.json",
        "exists": False,
        "sha256": None,
        "bytes": 0,
        "signature_verified": False,
        "decision_ids": [],
    }
    assert (tmp_path / ".agenticdome/ci-dry-run-summary.json").is_file()


def test_run_ci_dry_run_rejects_generated_report_with_legacy_secret_env_name(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    def report_with_secret_env(root, *, output="AgenticDome_Integration.md", plan=None, verification=None):
        report = root / output
        report.write_text("Do not publish AGENTICDOME_API_KEY in CI artifacts.\n", encoding="utf-8")
        manifest = root / ".agenticdome" / "report-manifest.json"
        manifest.parent.mkdir(exist_ok=True)
        manifest.write_text(json.dumps({"schema": "fixture"}), encoding="utf-8")
        return {
            "status": "report_written",
            "output": output,
            "manifest": ".agenticdome/report-manifest.json",
            "report_sha256": "0" * 64,
            "source_upload": False,
        }

    monkeypatch.setattr(coding_assistant, "export_integration_report", report_with_secret_env)

    with pytest.raises(RuntimeError, match="contains legacy secret environment name AGENTICDOME_API_KEY"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / "AgenticDome_Integration.md").exists()
    assert not (tmp_path / ".agenticdome/report-manifest.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.md").exists()


def test_run_ci_dry_run_rejects_generated_artifact_with_obvious_secret_value(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })

    def verification_with_secret_value(root, *, live=False, run_tests=False, output=".agenticdome/verification.json"):
        target = root / output
        target.parent.mkdir(exist_ok=True)
        target.write_text(json.dumps({
            "ready": True,
            "source_upload": False,
            "runtime_token": "sk_" + "fixturevaluewithtwentyfivechars",
        }), encoding="utf-8")
        return {
            "status": "passed",
            "exit_code": 0,
            "output": output,
            "ready": True,
            "source_upload": False,
        }

    monkeypatch.setattr(coding_assistant, "run_verification", verification_with_secret_value)

    with pytest.raises(RuntimeError, match="appears to contain a credential value"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (tmp_path / ".agenticdome/verification.json").exists()
    assert not (tmp_path / "AgenticDome_Integration.md").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_removes_new_empty_artifact_dirs_after_failure(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    def write_nested_canary(
        root,
        *,
        output=".agenticdome/proofs/canary-proof.json",
        framework_path="generic_python.guarded_tool_executor",
    ):
        target = root / output
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps({
            "status": "passed",
            "signature": "fixture",
            "decision_ids": ["dec-blocked", "dec-allowed"],
        }), encoding="utf-8")
        return {
            "status": "passed",
            "output": output,
            "signature_verified": True,
            "decision_ids": ["dec-blocked", "dec-allowed"],
            "source_upload": False,
        }

    def report_with_secret_env(root, *, output="AgenticDome_Integration.md", plan=None, verification=None):
        report = root / output
        report.write_text("Do not publish AGENTICDOME_TOKEN in CI artifacts.\n", encoding="utf-8")
        manifest = root / ".agenticdome" / "report-manifest.json"
        manifest.write_text(json.dumps({"schema": "fixture"}), encoding="utf-8")
        return {
            "status": "report_written",
            "output": output,
            "manifest": ".agenticdome/report-manifest.json",
            "report_sha256": "0" * 64,
            "source_upload": False,
        }

    monkeypatch.setattr(coding_assistant, "prove_canary", write_nested_canary)
    monkeypatch.setattr(coding_assistant, "export_integration_report", report_with_secret_env)

    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    with pytest.raises(RuntimeError, match="contains legacy secret environment name AGENTICDOME_TOKEN"):
        coding_assistant.run_ci_dry_run(
            tmp_path,
            output=".agenticdome/ci/fail-summary.json",
            canary_output=".agenticdome/proofs/canary-proof.json",
        )

    assert subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_branch
    assert subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_head
    assert not (tmp_path / ".agenticdome/proofs").exists()
    assert not (tmp_path / ".agenticdome/ci").exists()
    assert not (tmp_path / ".agenticdome/report-manifest.json").exists()
    assert not (tmp_path / "AgenticDome_Integration.md").exists()
    assert (tmp_path / ".agenticdome/config.json").is_file()


def test_run_ci_dry_run_removes_preview_patch_after_late_secret_failure(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    preview_patch = tmp_path / ".agenticdome/scaffold/guided-integration.patch"
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })

    def preview_with_patch(root):
        preview_patch.parent.mkdir(parents=True, exist_ok=True)
        preview_patch.write_text("diff --git a/app.py b/app.py\n", encoding="utf-8")
        return {
            "patch": ".agenticdome/scaffold/guided-integration.patch",
            "source_edits": 1,
            "approval_code": "fixture",
        }

    def verification_with_secret_value(root, *, live=False, run_tests=False, output=".agenticdome/verification.json"):
        target = root / output
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps({
                "ready": True,
                "source_upload": False,
                "observed": "AKIA0000000000000000",
            }),
            encoding="utf-8",
        )
        return {
            "status": "passed",
            "exit_code": 0,
            "output": output,
            "ready": True,
            "source_upload": False,
        }

    monkeypatch.setattr(guided_integration, "preview", preview_with_patch)
    monkeypatch.setattr(coding_assistant, "run_verification", verification_with_secret_value)

    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    with pytest.raises(RuntimeError, match="appears to contain a credential value"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_branch
    assert subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_head
    assert not preview_patch.exists()
    assert not (tmp_path / ".agenticdome/scaffold").exists()
    assert not (tmp_path / ".agenticdome/verification.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()
    assert (tmp_path / ".agenticdome/config.json").is_file()


def test_run_ci_dry_run_restores_existing_generated_artifacts_on_secret_failure(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    (tmp_path / ".agenticdome").mkdir(exist_ok=True)
    summary = tmp_path / ".agenticdome/ci-dry-run-summary.json"
    summary_markdown = tmp_path / ".agenticdome/ci-dry-run-summary.md"
    report = tmp_path / "AgenticDome_Integration.md"
    verification = tmp_path / ".agenticdome/verification.json"
    summary.write_text(json.dumps({
        "status": "needs_attention",
        "source_upload": False,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
        "artifacts": {
            "summary": ".agenticdome/ci-dry-run-summary.json",
            "summary_markdown": ".agenticdome/ci-dry-run-summary.md",
        },
    }), encoding="utf-8")
    summary_markdown.write_text("AgenticDome integration preview completed.\n\n- Status: needs_attention\n", encoding="utf-8")
    report.write_text("# Previous AgenticDome Integration\n", encoding="utf-8")
    manifest = _write_generated_report_manifest(tmp_path, report)
    verification.write_text(json.dumps({"ready": False, "source_upload": False}), encoding="utf-8")
    previous = {
        summary: summary.read_bytes(),
        summary_markdown: summary_markdown.read_bytes(),
        report: report.read_bytes(),
        manifest: manifest.read_bytes(),
        verification: verification.read_bytes(),
    }
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })

    def verification_with_secret_value(root, *, live=False, run_tests=False, output=".agenticdome/verification.json"):
        target = root / output
        target.parent.mkdir(exist_ok=True)
        target.write_text(json.dumps({
            "ready": True,
            "source_upload": False,
            "runtime_token": "sk_" + "fixturevaluewithtwentyfivechars",
        }), encoding="utf-8")
        return {
            "status": "passed",
            "exit_code": 0,
            "output": output,
            "ready": True,
            "source_upload": False,
        }

    monkeypatch.setattr(coding_assistant, "run_verification", verification_with_secret_value)

    with pytest.raises(RuntimeError, match="appears to contain a credential value"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    for path, contents in previous.items():
        assert path.read_bytes() == contents
    assert not (tmp_path / "agenticdome-inspection.json").exists()
    assert not (tmp_path / ".agenticdome/integration-plan.json").exists()


def test_run_ci_dry_run_removes_new_symlink_artifact_after_late_failure(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })

    def symlinked_verification(root, *, live=False, run_tests=False, output=".agenticdome/verification.json"):
        target = root / output
        target.parent.mkdir(parents=True, exist_ok=True)
        target.symlink_to(outside / "verification.json")
        return {
            "status": "passed",
            "exit_code": 0,
            "output": output,
            "ready": True,
            "source_upload": False,
        }

    monkeypatch.setattr(coding_assistant, "run_verification", symlinked_verification)
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    with pytest.raises(RuntimeError, match="symlinked files or directories"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_branch
    assert subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_head
    assert not (tmp_path / ".agenticdome/verification.json").exists()
    assert not (outside / "verification.json").exists()
    assert not (tmp_path / "AgenticDome_Integration.md").exists()
    assert not (tmp_path / ".agenticdome/report-manifest.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_run_ci_dry_run_removes_new_fifo_artifact_after_late_failure(tmp_path, monkeypatch):
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO fixtures require os.mkfifo")
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })

    def fifo_verification(root, *, live=False, run_tests=False, output=".agenticdome/verification.json"):
        target = root / output
        target.parent.mkdir(parents=True, exist_ok=True)
        os.mkfifo(target)
        return {
            "status": "passed",
            "exit_code": 0,
            "output": output,
            "ready": True,
            "source_upload": False,
        }

    monkeypatch.setattr(coding_assistant, "run_verification", fifo_verification)
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()

    with pytest.raises(RuntimeError, match="verification artifact must be a regular JSON file"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_branch
    assert subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == before_head
    assert not (tmp_path / ".agenticdome/verification.json").exists()
    assert not (tmp_path / "AgenticDome_Integration.md").exists()
    assert not (tmp_path / ".agenticdome/report-manifest.json").exists()
    assert not (tmp_path / ".agenticdome/ci-dry-run-summary.json").exists()


def test_prove_canary_rejects_unsafe_framework_path_before_runtime(tmp_path, monkeypatch):
    def should_not_create_client(*args, **kwargs):
        raise AssertionError("unsafe canary path must be rejected before runtime client setup")

    monkeypatch.setattr(canary, "AgenticDomeClient", should_not_create_client)

    with pytest.raises(RuntimeError, match="framework_path must contain"):
        coding_assistant.prove_canary(tmp_path, framework_path="../unsafe path")

    assert not (tmp_path / ".agenticdome" / "canary-proof.json").exists()


def test_mcp_prove_canary_rejects_unsafe_framework_path_without_running_tool(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("unsafe canary path must be rejected before the canary tool runs")

    monkeypatch.setattr(canary, "AgenticDomeClient", should_not_run)

    response = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "bad-canary-path",
            "method": "tools/call",
            "params": {
                "name": "prove_canary",
                "arguments": {"framework_path": "bad path\nwith newline"},
            },
        },
        tmp_path,
    )

    assert response["id"] == "bad-canary-path"
    assert response["result"]["isError"] is True
    assert response["result"]["structuredContent"]["status"] == "error"
    assert response["result"]["structuredContent"]["source_upload"] is False
    assert response["result"]["_meta"]["agenticdome"]["tool"] == "prove_canary"
    assert "framework_path must contain" in response["result"]["structuredContent"]["message"]
    assert not (tmp_path / ".agenticdome" / "canary-proof.json").exists()


def test_artifact_outputs_refuse_source_overwrite(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    with pytest.raises(RuntimeError, match="Integration report output must be AgenticDome_Integration.md"):
        coding_assistant.export_integration_report(tmp_path, output="app.py")
    with pytest.raises(RuntimeError, match="artifact path"):
        coding_assistant.run_verification(tmp_path, output="app.py")
    with pytest.raises(RuntimeError, match="CI template path"):
        coding_assistant.write_ci_templates(tmp_path, github="app.py")

    assert (tmp_path / "app.py").read_text(encoding="utf-8") == SOURCE


def test_artifact_outputs_refuse_symlinked_paths(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    before_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    before_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    (tmp_path / ".agenticdome").mkdir(exist_ok=True)
    (tmp_path / "real-artifacts").mkdir()
    (tmp_path / ".agenticdome" / "linked").symlink_to(tmp_path / "real-artifacts", target_is_directory=True)
    (tmp_path / ".agenticdome" / "linked-file.json").symlink_to(tmp_path / "real-artifacts" / "out.json")
    (tmp_path / ".agenticdome" / "assistant-instructions").mkdir()
    (tmp_path / ".agenticdome" / "assistant-instructions" / "codex.md").symlink_to(tmp_path / "real-artifacts" / "codex.md")
    monkeypatch.setattr(onboarding_cli, "verify_project", lambda root, live=False, run_tests=False: (0, {
        "ready": True,
        "source_upload": False,
    }))

    with pytest.raises(RuntimeError, match="symlinked"):
        coding_assistant.run_verification(tmp_path, output=".agenticdome/linked/verification.json")
    with pytest.raises(RuntimeError, match="symlinked"):
        coding_assistant.run_verification(tmp_path, output=".agenticdome/linked-file.json")
    with pytest.raises(RuntimeError, match="symlinked"):
        coding_assistant.write_ci_templates(tmp_path)
    after_branch = subprocess.run(
        ["git", "branch", "--show-current"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    after_head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert after_branch == before_branch
    assert after_head == before_head
    assert subprocess.run(
        ["git", "branch", "--list", "agenticdome/ci-integration*"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip() == ""


def test_run_ci_dry_run_refuses_symlinked_inspection_output(tmp_path, monkeypatch):
    _init_git_project(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (tmp_path / "agenticdome-inspection.json").symlink_to(outside / "inspection.json")
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })

    with pytest.raises(RuntimeError, match="symlinked"):
        coding_assistant.run_ci_dry_run(tmp_path, include_canary_proof=False)

    assert not (outside / "inspection.json").exists()


def test_cached_plan_and_verification_refuse_symlinked_agenticdome_directory(tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "integration-plan.json").write_text(json.dumps(_plan()), encoding="utf-8")
    (outside / "verification.json").write_text(json.dumps({"ready": True}), encoding="utf-8")
    (tmp_path / ".agenticdome").symlink_to(outside, target_is_directory=True)

    def fail_live_plan(root):
        raise AssertionError("symlinked cached plan must not fall back to live planning")

    monkeypatch.setattr(onboarding_cli, "integration_plan", fail_live_plan)

    with pytest.raises(RuntimeError, match="symlinked"):
        coding_assistant.export_integration_report(tmp_path)


def test_coding_assistant_cli_dispatches_manifest_and_report(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    assert onboarding_cli.main(["--path", str(tmp_path), "coding-assistant", "manifest"]) == 0
    assert "apply_plan_to_review_branch" in capsys.readouterr().out

    assert onboarding_cli.main([
        "--path", str(tmp_path),
        "coding-assistant",
        "export_integration_report",
        "--output", "AgenticDome_Integration.md",
    ]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "report_written"
    assert (tmp_path / "AgenticDome_Integration.md").is_file()


def test_coding_assistant_cli_reports_non_object_arguments_plainly(tmp_path):
    with pytest.raises(SystemExit) as exc:
        onboarding_cli.main([
            "--path", str(tmp_path),
            "coding-assistant",
            "export_integration_report",
            "--arguments", "[]",
        ])

    assert str(exc.value) == "Arguments for export_integration_report must be a JSON object."


def test_coding_assistant_cli_reports_malformed_json_plainly(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("malformed CLI JSON must be rejected before the tool runs")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)

    with pytest.raises(SystemExit) as exc:
        onboarding_cli.main([
            "--path", str(tmp_path),
            "coding-assistant",
            "export_integration_report",
            "--arguments", "{",
        ])

    assert str(exc.value) == "Arguments for export_integration_report must be a valid JSON object."


def test_coding_assistant_module_cli_reports_malformed_json_plainly(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("malformed module CLI JSON must be rejected before the tool runs")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)

    with pytest.raises(SystemExit) as exc:
        coding_assistant.main([
            "--path", str(tmp_path),
            "export_integration_report",
            "--arguments", "{",
        ])

    assert str(exc.value) == "Arguments for export_integration_report must be a valid JSON object."


def test_coding_assistant_module_can_run_as_python_module(tmp_path):
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "agenticdome_sdk.coding_assistant",
            "manifest",
            "--path",
            str(tmp_path),
        ],
        text=True,
        capture_output=True,
        env={
            **os.environ,
            "PYTHONPATH": str(Path(coding_assistant.__file__).resolve().parents[1]),
        },
        check=True,
    )
    payload = json.loads(completed.stdout)
    assert payload["automatic_push"] is False
    assert "apply_plan_to_review_branch" in payload["tools"]


def test_mcp_server_lists_required_tools_with_readonly_annotations(tmp_path):
    response = coding_assistant.mcp_response(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        tmp_path,
    )

    assert response["result"]["tools"]
    tools = {tool["name"]: tool for tool in response["result"]["tools"]}
    assert "inspect_workload" in tools
    assert "apply_plan_to_review_branch" in tools
    manifest_tools = coding_assistant.tool_manifest()["tools"]
    for name, contract in manifest_tools.items():
        annotations = tools[name]["annotations"]
        mutates = bool(contract["mutates"])
        assert annotations["readOnlyHint"] is (not mutates)
        assert annotations["idempotentHint"] is (not mutates)
        assert annotations["destructiveHint"] is False
        assert annotations["openWorldHint"] is False
    assert tools["run_verification"]["inputSchema"]["properties"]["run_tests"]["type"] == "boolean"
    assert tools["run_ci_dry_run"]["inputSchema"]["properties"]["run_tests"]["type"] == "boolean"


def test_mcp_server_initialize_advertises_static_instruction_resources(tmp_path):
    response = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "init",
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "fixture-assistant", "version": "0"},
            },
        },
        tmp_path,
    )

    assert response["id"] == "init"
    assert response["result"]["serverInfo"]["name"] == "agenticdome-coding-assistant"
    assert response["result"]["capabilities"]["tools"]["listChanged"] is False
    assert response["result"]["capabilities"]["resources"]["listChanged"] is False
    assert response["result"]["capabilities"]["resources"]["subscribe"] is False
    assert response["result"]["capabilities"]["prompts"]["listChanged"] is False


@pytest.mark.parametrize("params, expected", [
    ([], "initialize params must be a JSON object"),
    ({"protocolVersion": []}, "protocolVersion must be a short string"),
    ({"protocolVersion": "x" * 64}, "protocolVersion must be a short string"),
    ({"capabilities": []}, "capabilities must be a JSON object"),
    ({"clientInfo": []}, "clientInfo must be a JSON object"),
])
def test_mcp_server_rejects_malformed_initialize_params(tmp_path, params, expected):
    response = coding_assistant.mcp_response(
        {"jsonrpc": "2.0", "id": "bad-init", "method": "initialize", "params": params},
        tmp_path,
    )

    assert response["id"] == "bad-init"
    assert response["error"]["code"] == -32000
    assert expected in response["error"]["message"]


def test_mcp_server_exposes_assistant_instruction_resources_without_source_upload(tmp_path):
    list_response = coding_assistant.mcp_response(
        {"jsonrpc": "2.0", "id": "resources", "method": "resources/list"},
        tmp_path,
    )

    resources = {resource["uri"]: resource for resource in list_response["result"]["resources"]}
    codex_uri = coding_assistant.MCP_INSTRUCTION_URI_PREFIX + "codex"
    assert codex_uri in resources
    assert resources[codex_uri]["mimeType"] == "text/markdown"
    assert "Contains no source code or credentials" in resources[codex_uri]["description"]

    read_response = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "codex-resource",
            "method": "resources/read",
            "params": {"uri": codex_uri},
        },
        tmp_path,
    )

    contents = read_response["result"]["contents"]
    assert contents == [{
        "uri": codex_uri,
        "mimeType": "text/markdown",
        "text": coding_assistant.ASSISTANT_INSTRUCTIONS["codex"],
    }]
    assert "Do not push, merge, deploy" in contents[0]["text"]
    assert "write_ci_templates" in contents[0]["text"]
    assert "AGENTICDOME_API_KEY" not in json.dumps(list_response)
    assert "AGENTICDOME_API_KEY" not in json.dumps(read_response)


def test_mcp_server_exposes_assistant_instruction_prompts_without_source_upload(tmp_path):
    list_response = coding_assistant.mcp_response(
        {"jsonrpc": "2.0", "id": "prompts", "method": "prompts/list"},
        tmp_path,
    )

    prompts = {prompt["name"]: prompt for prompt in list_response["result"]["prompts"]}
    assert set(prompts) == {"claude-code", "codex", "copilot", "cursor"}
    assert prompts["codex"]["arguments"] == []
    assert "safety instructions" in prompts["codex"]["description"]

    get_response = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "codex-prompt",
            "method": "prompts/get",
            "params": {"name": "codex"},
        },
        tmp_path,
    )

    messages = get_response["result"]["messages"]
    assert messages == [{
        "role": "user",
        "content": {
            "type": "text",
            "text": coding_assistant.ASSISTANT_INSTRUCTIONS["codex"],
        },
    }]
    assert "Do not push, merge, deploy" in messages[0]["content"]["text"]
    assert "write_ci_templates" in messages[0]["content"]["text"]
    assert "AGENTICDOME_API_KEY" not in json.dumps(list_response)
    assert "AGENTICDOME_API_KEY" not in json.dumps(get_response)


def test_mcp_server_rejects_unknown_or_malformed_resources(tmp_path):
    unsafe_uri = "file:///tmp/customer-private-uri-1234567890"
    malformed = coding_assistant.mcp_response(
        {"jsonrpc": "2.0", "id": "bad-resource", "method": "resources/read", "params": {"uri": []}},
        tmp_path,
    )
    unknown = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "unknown-resource",
            "method": "resources/read",
            "params": {"uri": coding_assistant.MCP_INSTRUCTION_URI_PREFIX + "unknown"},
        },
        tmp_path,
    )
    unsafe = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "unsafe-resource",
            "method": "resources/read",
            "params": {"uri": unsafe_uri},
        },
        tmp_path,
    )
    too_long = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "long-resource",
            "method": "resources/read",
            "params": {"uri": coding_assistant.MCP_INSTRUCTION_URI_PREFIX + ("x" * 260)},
        },
        tmp_path,
    )

    assert malformed["error"]["code"] == -32000
    assert "params.uri must be a non-empty string" in malformed["error"]["message"]
    assert unknown["error"]["code"] == -32000
    assert "Unknown AgenticDome coding-assistant resource" in unknown["error"]["message"]
    assert unsafe["error"]["code"] == -32000
    assert unsafe["error"]["message"] == "Unknown AgenticDome coding-assistant resource."
    assert unsafe_uri not in json.dumps(unsafe)
    assert too_long["error"]["code"] == -32000
    assert "params.uri must be a short string" in too_long["error"]["message"]


@pytest.mark.parametrize("params, expected", [
    ([], "prompts/get params must be a JSON object"),
    ({"name": []}, "prompts/get params.name must be a non-empty string"),
    ({"name": "codex", "arguments": []}, "prompts/get params.arguments must be a JSON object"),
    ({"name": "codex", "arguments": {"mode": "edit"}}, "prompts do not accept arguments"),
    ({"name": "unknown"}, "Unknown AgenticDome coding-assistant prompt"),
])
def test_mcp_server_rejects_unknown_or_malformed_prompts(tmp_path, params, expected):
    response = coding_assistant.mcp_response(
        {"jsonrpc": "2.0", "id": "bad-prompt", "method": "prompts/get", "params": params},
        tmp_path,
    )

    assert response["error"]["code"] == -32000
    assert expected in response["error"]["message"]


def test_mcp_server_does_not_reflect_unknown_prompt_names(tmp_path):
    unsafe_name = "customer-private-prompt-1234567890"
    unknown = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "unknown-prompt",
            "method": "prompts/get",
            "params": {"name": unsafe_name},
        },
        tmp_path,
    )
    too_long = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "long-prompt",
            "method": "prompts/get",
            "params": {"name": "x" * 80},
        },
        tmp_path,
    )

    assert unknown["error"]["code"] == -32000
    assert unknown["error"]["message"] == "Unknown AgenticDome coding-assistant prompt."
    assert unsafe_name not in json.dumps(unknown)
    assert too_long["error"]["code"] == -32000
    assert "params.name must be a short safe string" in too_long["error"]["message"]


def test_mcp_server_calls_tool_and_returns_structured_content(tmp_path, monkeypatch):
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    response = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "export_integration_report",
                "arguments": {"output": "AgenticDome_Integration.md"},
            },
        },
        tmp_path,
    )

    assert response["id"] == 2
    assert response["result"]["isError"] is False
    assert response["result"]["_meta"]["agenticdome"] == {
        "schema": "agenticdome.mcp-tool-result.v1",
        "tool": "export_integration_report",
        "read_only": False,
        "source_upload": False,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
    }
    assert response["result"]["structuredContent"]["status"] == "report_written"
    assert response["result"]["content"][0]["type"] == "text"
    assert (tmp_path / "AgenticDome_Integration.md").is_file()


def test_mcp_tool_result_metadata_binds_readonly_tool_without_source_upload(tmp_path, monkeypatch):
    monkeypatch.setattr(onboarding_cli, "inspect_repository", lambda root: {})
    monkeypatch.setattr(onboarding_cli, "_exportable_inspection", lambda raw: {
        "schema": onboarding_cli.SCHEMA,
        "source_upload": False,
        "scope": {"complete": True},
        "mcp_protection": {"detected": False},
        "openclaw_protection": {"ready": False},
    })

    response = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "inspect-meta",
            "method": "tools/call",
            "params": {"name": "inspect_workload", "arguments": {}},
        },
        tmp_path,
    )

    assert response["id"] == "inspect-meta"
    assert response["result"]["structuredContent"]["source_upload"] is False
    assert response["result"]["_meta"]["agenticdome"] == {
        "schema": "agenticdome.mcp-tool-result.v1",
        "tool": "inspect_workload",
        "read_only": True,
        "source_upload": False,
        "automatic_push": False,
        "automatic_merge": False,
        "automatic_commit": False,
        "automatic_deploy": False,
        "deployment": False,
    }


def test_call_tool_rejects_arguments_outside_declared_schema(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("malformed tool arguments must be rejected before the tool runs")

    monkeypatch.setattr(coding_assistant, "run_verification", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "run_verification", should_not_run)

    with pytest.raises(RuntimeError, match="Unsupported argument"):
        coding_assistant.call_tool("run_verification", tmp_path, {"unexpected": True})

    with pytest.raises(RuntimeError, match="must be boolean"):
        coding_assistant.call_tool("run_verification", tmp_path, {"run_tests": "yes"})


def test_call_tool_rejects_non_object_arguments_before_running_tool(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("malformed tool arguments must be rejected before the tool runs")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)

    with pytest.raises(RuntimeError, match="must be a JSON object"):
        coding_assistant.call_tool("export_integration_report", tmp_path, ["not", "an", "object"])

    with pytest.raises(RuntimeError, match="must be a JSON object"):
        coding_assistant.call_tool("export_integration_report", tmp_path, "not an object")


def test_mcp_server_reports_schema_errors_without_running_tool(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("malformed MCP arguments must be rejected before the tool runs")

    monkeypatch.setattr(coding_assistant, "run_ci_dry_run", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "run_ci_dry_run", should_not_run)

    response = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "bad-args",
            "method": "tools/call",
            "params": {"name": "run_ci_dry_run", "arguments": {"include_canary_proof": "true"}},
        },
        tmp_path,
    )

    assert response["id"] == "bad-args"
    assert response["result"]["isError"] is True
    assert response["result"]["structuredContent"]["status"] == "error"
    assert response["result"]["structuredContent"]["automatic_push"] is False
    assert "include_canary_proof" in response["result"]["structuredContent"]["message"]
    assert "must be boolean" in response["result"]["structuredContent"]["message"]


def test_mcp_server_rejects_non_object_arguments_without_running_tool(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("malformed MCP arguments must be rejected before the tool runs")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)

    response = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "bad-args-shape",
            "method": "tools/call",
            "params": {"name": "export_integration_report", "arguments": []},
        },
        tmp_path,
    )

    assert response["id"] == "bad-args-shape"
    assert response["error"]["code"] == -32000
    assert "must be a JSON object" in response["error"]["message"]


@pytest.mark.parametrize("bad_id", [True, False, [], {}, {"nested": "id"}])
def test_mcp_server_rejects_invalid_request_id_without_running_tool(tmp_path, monkeypatch, bad_id):
    def should_not_run(*args, **kwargs):
        raise AssertionError("malformed JSON-RPC ids must be rejected before the tool runs")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)

    response = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": bad_id,
            "method": "tools/call",
            "params": {
                "name": "export_integration_report",
                "arguments": {"output": "AgenticDome_Integration.md"},
            },
        },
        tmp_path,
    )

    assert response["id"] is None
    assert response["error"]["code"] == -32600
    assert "request id must be a string, number or null" in response["error"]["message"]
    assert not (tmp_path / "AgenticDome_Integration.md").exists()


@pytest.mark.parametrize("bad_id", [math.nan, math.inf, -math.inf])
def test_mcp_server_rejects_non_finite_request_id_without_running_tool(tmp_path, monkeypatch, bad_id):
    def should_not_run(*args, **kwargs):
        raise AssertionError("non-finite JSON-RPC ids must be rejected before the tool runs")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)

    response = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": bad_id,
            "method": "tools/call",
            "params": {
                "name": "export_integration_report",
                "arguments": {"output": "AgenticDome_Integration.md"},
            },
        },
        tmp_path,
    )

    assert response["id"] is None
    assert response["error"]["code"] == -32600
    assert "request id must be a finite number" in response["error"]["message"]
    assert not (tmp_path / "AgenticDome_Integration.md").exists()


@pytest.mark.parametrize("jsonrpc, method, expected", [
    (None, "tools/call", "must declare jsonrpc 2.0"),
    ("1.0", "tools/call", "must declare jsonrpc 2.0"),
    ("2.0", None, "method must be a non-empty string"),
    ("2.0", [], "method must be a non-empty string"),
    ("2.0", {}, "method must be a non-empty string"),
])
def test_mcp_server_rejects_malformed_json_rpc_envelope_without_running_tool(
    tmp_path,
    monkeypatch,
    jsonrpc,
    method,
    expected,
):
    def should_not_run(*args, **kwargs):
        raise AssertionError("malformed JSON-RPC envelopes must be rejected before the tool runs")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)
    request = {
        "id": "bad-jsonrpc-envelope",
        "params": {
            "name": "export_integration_report",
            "arguments": {"output": "AgenticDome_Integration.md"},
        },
    }
    if jsonrpc is not None:
        request["jsonrpc"] = jsonrpc
    if method is not None:
        request["method"] = method

    response = coding_assistant.mcp_response(request, tmp_path)

    assert response["id"] == "bad-jsonrpc-envelope"
    assert response["error"]["code"] == -32600
    assert expected in response["error"]["message"]
    assert not (tmp_path / "AgenticDome_Integration.md").exists()


@pytest.mark.parametrize("params, expected", [
    (None, "params must be a JSON object"),
    ([], "params must be a JSON object"),
    ({}, "params.name must be a non-empty string"),
    ({"name": ["export_integration_report"], "arguments": {}}, "params.name must be a non-empty string"),
    ({"name": "export_integration_report<script>", "arguments": {}}, "params.name must be a short safe string"),
    ({"name": "x" * 81, "arguments": {}}, "params.name must be a short safe string"),
    ({"name": "export_integration_report", "arguments": []}, "Arguments for export_integration_report must be a JSON object"),
])
def test_mcp_server_rejects_malformed_tool_call_envelope_without_running_tool(
    tmp_path,
    monkeypatch,
    params,
    expected,
):
    def should_not_run(*args, **kwargs):
        raise AssertionError("malformed MCP envelope must be rejected before the tool runs")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)
    request = {"jsonrpc": "2.0", "id": "bad-envelope", "method": "tools/call"}
    if params is not None:
        request["params"] = params

    response = coding_assistant.mcp_response(request, tmp_path)

    assert response["id"] == "bad-envelope"
    assert response["error"]["code"] == -32000
    assert expected in response["error"]["message"]


def test_mcp_server_does_not_reflect_unknown_tool_names(tmp_path, monkeypatch):
    unsafe_name = "unknown_tool_stage7_reflection_marker"

    def should_not_run(*args, **kwargs):
        raise AssertionError("unknown MCP tools must be rejected before any tool runs")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)

    response = coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "id": "unknown-tool",
            "method": "tools/call",
            "params": {"name": unsafe_name, "arguments": {}},
        },
        tmp_path,
    )

    assert response["id"] == "unknown-tool"
    assert response["error"]["code"] == -32000
    assert response["error"]["message"] == "Unknown AgenticDome coding-assistant tool."
    assert unsafe_name not in json.dumps(response)
    with pytest.raises(RuntimeError) as excinfo:
        coding_assistant.call_tool(unsafe_name, tmp_path, {})
    assert str(excinfo.value) == "Unknown AgenticDome coding-assistant tool."
    assert unsafe_name not in str(excinfo.value)


def test_mcp_server_suppresses_notification_responses_without_running_tool(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("notification-shaped tool calls must not run tools")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)

    assert coding_assistant.mcp_response({"jsonrpc": "2.0", "method": "tools/list"}, tmp_path) is None
    assert coding_assistant.mcp_response({"jsonrpc": "2.0", "method": "unknown/notification"}, tmp_path) is None
    assert coding_assistant.mcp_response(
        {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "export_integration_report", "arguments": {"output": "AgenticDome_Integration.md"}},
        },
        tmp_path,
    ) is None

    assert not (tmp_path / "AgenticDome_Integration.md").exists()


def test_mcp_stdio_handles_initialize_notifications_and_errors(tmp_path):
    incoming = io.StringIO("\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "missing_tool"}}),
        "",
    ]))
    outgoing = io.StringIO()

    assert coding_assistant.serve_mcp_stdio(tmp_path, incoming, outgoing) == 0
    responses = [json.loads(line) for line in outgoing.getvalue().splitlines()]
    assert len(responses) == 2
    assert responses[0]["result"]["serverInfo"]["name"] == "agenticdome-coding-assistant"
    assert responses[1]["error"]["code"] == -32000
    assert "Unknown AgenticDome coding-assistant tool" in responses[1]["error"]["message"]


def test_mcp_stdio_default_request_budget_is_positive(monkeypatch):
    monkeypatch.delenv("AGENTICDOME_MCP_MAX_REQUESTS", raising=False)

    assert coding_assistant._mcp_stdio_max_requests() == coding_assistant.MCP_STDIO_DEFAULT_MAX_REQUESTS

    with pytest.raises(RuntimeError, match="positive integer"):
        coding_assistant._mcp_stdio_max_requests({"AGENTICDOME_MCP_MAX_REQUESTS": "0"})
    with pytest.raises(RuntimeError, match="positive integer"):
        coding_assistant._mcp_stdio_max_requests({"AGENTICDOME_MCP_MAX_REQUESTS": "not-a-number"})


def test_mcp_stdio_default_error_budget_is_positive(monkeypatch):
    monkeypatch.delenv("AGENTICDOME_MCP_MAX_ERRORS", raising=False)

    assert coding_assistant._mcp_stdio_max_errors() == coding_assistant.MCP_STDIO_DEFAULT_MAX_ERRORS

    with pytest.raises(RuntimeError, match="positive integer"):
        coding_assistant._mcp_stdio_max_errors({"AGENTICDOME_MCP_MAX_ERRORS": "0"})
    with pytest.raises(RuntimeError, match="positive integer"):
        coding_assistant._mcp_stdio_max_errors({"AGENTICDOME_MCP_MAX_ERRORS": "not-a-number"})


def test_mcp_stdio_exits_after_configured_request_budget(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTICDOME_MCP_MAX_REQUESTS", "2")
    incoming = io.StringIO("\n".join([
        json.dumps({"jsonrpc": "2.0", "id": "first", "method": "tools/list"}),
        json.dumps({"jsonrpc": "2.0", "id": "second", "method": "tools/list"}),
        json.dumps({"jsonrpc": "2.0", "id": "third", "method": "tools/list"}),
        "",
    ]))
    outgoing = io.StringIO()

    assert coding_assistant.serve_mcp_stdio(tmp_path, incoming, outgoing) == 0
    responses = [json.loads(line) for line in outgoing.getvalue().splitlines()]

    assert [response["id"] for response in responses] == ["first", "second", "third"]
    assert "result" in responses[0]
    assert "result" in responses[1]
    assert responses[2]["error"]["code"] == -32000
    assert "request budget exceeded" in responses[2]["error"]["message"]
    assert "after 2 requests" in responses[2]["error"]["message"]


def test_mcp_stdio_exits_after_configured_error_budget_without_running_later_tools(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("mutating tools after the MCP error budget must not run")

    monkeypatch.setenv("AGENTICDOME_MCP_MAX_ERRORS", "2")
    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)
    incoming = io.StringIO("\n".join([
        "{",
        "[]",
        json.dumps({"jsonrpc": "2.0", "id": "listed", "method": "tools/list"}),
        json.dumps({
            "jsonrpc": "2.0",
            "id": "report",
            "method": "tools/call",
            "params": {
                "name": "export_integration_report",
                "arguments": {"output": "AgenticDome_Integration.md"},
            },
        }),
        "",
    ]))
    outgoing = io.StringIO()

    assert coding_assistant.serve_mcp_stdio(tmp_path, incoming, outgoing) == 0
    responses = [json.loads(line) for line in outgoing.getvalue().splitlines()]

    assert len(responses) == 2
    assert [response["id"] for response in responses] == [None, None]
    assert responses[0]["error"]["code"] == -32700
    assert responses[1]["error"]["code"] == -32700
    assert "batch request must not be empty" in responses[1]["error"]["message"]
    assert not (tmp_path / "AgenticDome_Integration.md").exists()


def test_mcp_stdio_error_budget_counts_dispatcher_errors_before_later_tools(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("mutating tools after the MCP dispatcher error budget must not run")

    monkeypatch.setenv("AGENTICDOME_MCP_MAX_ERRORS", "2")
    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)
    incoming = io.StringIO("\n".join([
        json.dumps({"jsonrpc": "2.0", "id": "unknown-method", "method": "missing/method"}),
        json.dumps({"jsonrpc": "2.0", "id": "bad-tool", "method": "tools/call", "params": {"name": "missing_tool"}}),
        json.dumps({
            "jsonrpc": "2.0",
            "id": "report",
            "method": "tools/call",
            "params": {
                "name": "export_integration_report",
                "arguments": {"output": "AgenticDome_Integration.md"},
            },
        }),
        "",
    ]))
    outgoing = io.StringIO()

    assert coding_assistant.serve_mcp_stdio(tmp_path, incoming, outgoing) == 0
    responses = [json.loads(line) for line in outgoing.getvalue().splitlines()]

    assert [response["id"] for response in responses] == ["unknown-method", "bad-tool"]
    assert responses[0]["error"]["code"] == -32601
    assert responses[1]["error"]["code"] == -32000
    assert "Unknown AgenticDome coding-assistant tool" in responses[1]["error"]["message"]
    assert not (tmp_path / "AgenticDome_Integration.md").exists()


def test_mcp_stdio_budget_counts_batch_entries_before_running_tools(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("batch over the MCP request budget must not run mutating tools")

    monkeypatch.setenv("AGENTICDOME_MCP_MAX_REQUESTS", "2")
    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)
    batch = [
        {"jsonrpc": "2.0", "id": "listed", "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": "report",
            "method": "tools/call",
            "params": {
                "name": "export_integration_report",
                "arguments": {"output": "AgenticDome_Integration.md"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
    ]
    outgoing = io.StringIO()

    assert coding_assistant.serve_mcp_stdio(tmp_path, io.StringIO(json.dumps(batch) + "\n"), outgoing) == 0
    responses = [json.loads(line) for line in outgoing.getvalue().splitlines()]

    assert len(responses) == 1
    assert responses[0]["id"] is None
    assert responses[0]["error"]["code"] == -32000
    assert "request budget exceeded" in responses[0]["error"]["message"]
    assert not (tmp_path / "AgenticDome_Integration.md").exists()


def test_mcp_stdio_suppresses_unknown_and_malformed_notifications(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("notification-shaped tool calls must not run tools")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)

    incoming = io.StringIO("\n".join([
        json.dumps({"jsonrpc": "2.0", "method": "unknown/notification"}),
        json.dumps({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "export_integration_report", "arguments": {"output": "AgenticDome_Integration.md"}},
        }),
        json.dumps({"jsonrpc": "2.0", "id": "listed", "method": "tools/list"}),
        "",
    ]))
    outgoing = io.StringIO()

    assert coding_assistant.serve_mcp_stdio(tmp_path, incoming, outgoing) == 0
    responses = [json.loads(line) for line in outgoing.getvalue().splitlines()]
    assert len(responses) == 1
    assert responses[0]["id"] == "listed"
    assert responses[0]["result"]["tools"]
    assert not (tmp_path / "AgenticDome_Integration.md").exists()


def test_mcp_stdio_rejects_non_standard_json_constants_without_running_tool(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("non-standard JSON constants must be rejected before tools run")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)

    incoming = io.StringIO(
        '{"jsonrpc":"2.0","id":NaN,"method":"tools/call",'
        '"params":{"name":"export_integration_report","arguments":{"output":"AgenticDome_Integration.md"}}}\n'
    )
    outgoing = io.StringIO()

    assert coding_assistant.serve_mcp_stdio(tmp_path, incoming, outgoing) == 0
    responses = [json.loads(line) for line in outgoing.getvalue().splitlines()]
    assert len(responses) == 1
    assert responses[0]["id"] is None
    assert responses[0]["error"]["code"] == -32700
    assert "non-finite number is not allowed" in responses[0]["error"]["message"]
    assert not (tmp_path / "AgenticDome_Integration.md").exists()


def test_mcp_stdio_handles_batch_requests_and_suppresses_batch_notifications(tmp_path, monkeypatch):
    monkeypatch.setattr(onboarding_cli, "integration_plan", lambda root: _plan())
    incoming = io.StringIO(json.dumps([
        {"jsonrpc": "2.0", "id": "init", "method": "initialize"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": "tools", "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": "report",
            "method": "tools/call",
            "params": {
                "name": "export_integration_report",
                "arguments": {"output": "AgenticDome_Integration.md"},
            },
        },
    ]) + "\n")
    outgoing = io.StringIO()

    assert coding_assistant.serve_mcp_stdio(tmp_path, incoming, outgoing) == 0
    responses = [json.loads(line) for line in outgoing.getvalue().splitlines()]

    assert len(responses) == 1
    batch = responses[0]
    assert [response["id"] for response in batch] == ["init", "tools", "report"]
    assert batch[0]["result"]["serverInfo"]["name"] == "agenticdome-coding-assistant"
    assert batch[1]["result"]["tools"]
    assert batch[2]["result"]["structuredContent"]["status"] == "report_written"
    assert (tmp_path / "AgenticDome_Integration.md").is_file()


def test_mcp_stdio_batch_with_only_notifications_writes_no_response_or_artifact(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("batch notifications must not run mutating tools")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)
    incoming = io.StringIO(json.dumps([
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": "export_integration_report",
                "arguments": {"output": "AgenticDome_Integration.md"},
            },
        },
    ]) + "\n")
    outgoing = io.StringIO()

    assert coding_assistant.serve_mcp_stdio(tmp_path, incoming, outgoing) == 0

    assert outgoing.getvalue() == ""
    assert not (tmp_path / "AgenticDome_Integration.md").exists()


def test_mcp_stdio_rejects_malformed_batch_entries_without_running_tool(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("malformed batch entries must not run mutating tools")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)
    incoming = io.StringIO(json.dumps([
        [],
        {
            "jsonrpc": "2.0",
            "id": "bad-args",
            "method": "tools/call",
            "params": {"name": "export_integration_report", "arguments": []},
        },
    ]) + "\n")
    outgoing = io.StringIO()

    assert coding_assistant.serve_mcp_stdio(tmp_path, incoming, outgoing) == 0
    responses = [json.loads(line) for line in outgoing.getvalue().splitlines()]

    assert len(responses) == 1
    batch = responses[0]
    assert batch[0]["id"] is None
    assert batch[0]["error"]["code"] == -32600
    assert "batch entries must be objects" in batch[0]["error"]["message"]
    assert batch[1]["id"] == "bad-args"
    assert batch[1]["error"]["code"] == -32000
    assert "must be a JSON object" in batch[1]["error"]["message"]
    assert not (tmp_path / "AgenticDome_Integration.md").exists()


def test_mcp_stdio_batch_stops_at_error_budget_before_later_tools(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("batch entries after the MCP error budget must not run")

    monkeypatch.setenv("AGENTICDOME_MCP_MAX_ERRORS", "2")
    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)
    incoming = io.StringIO(json.dumps([
        [],
        {
            "jsonrpc": "2.0",
            "id": "bad-tool",
            "method": "tools/call",
            "params": {"name": "missing_tool"},
        },
        {
            "jsonrpc": "2.0",
            "id": "report",
            "method": "tools/call",
            "params": {
                "name": "export_integration_report",
                "arguments": {"output": "AgenticDome_Integration.md"},
            },
        },
    ]) + "\n")
    outgoing = io.StringIO()

    assert coding_assistant.serve_mcp_stdio(tmp_path, incoming, outgoing) == 0
    responses = [json.loads(line) for line in outgoing.getvalue().splitlines()]

    assert len(responses) == 1
    batch = responses[0]
    assert [response["id"] for response in batch] == [None, "bad-tool"]
    assert batch[0]["error"]["code"] == -32600
    assert batch[1]["error"]["code"] == -32000
    assert "Unknown AgenticDome coding-assistant tool" in batch[1]["error"]["message"]
    assert not (tmp_path / "AgenticDome_Integration.md").exists()


def test_mcp_stdio_batch_counts_tool_failures_before_later_tools(tmp_path, monkeypatch):
    def failing_plan(root):
        raise RuntimeError("fixture planning failed")

    def should_not_run(*args, **kwargs):
        raise AssertionError("batch entries after a tool failure must not run")

    monkeypatch.setenv("AGENTICDOME_MCP_MAX_ERRORS", "1")
    monkeypatch.setattr(onboarding_cli, "integration_plan", failing_plan)
    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)
    incoming = io.StringIO(json.dumps([
        {"jsonrpc": "2.0", "id": "plan", "method": "tools/call", "params": {"name": "get_integration_plan"}},
        {
            "jsonrpc": "2.0",
            "id": "report",
            "method": "tools/call",
            "params": {
                "name": "export_integration_report",
                "arguments": {"output": "AgenticDome_Integration.md"},
            },
        },
    ]) + "\n")
    outgoing = io.StringIO()

    assert coding_assistant.serve_mcp_stdio(tmp_path, incoming, outgoing) == 0
    responses = [json.loads(line) for line in outgoing.getvalue().splitlines()]

    assert len(responses) == 1
    batch = responses[0]
    assert [response["id"] for response in batch] == ["plan"]
    assert batch[0]["result"]["isError"] is True
    assert batch[0]["result"]["structuredContent"]["status"] == "error"
    assert batch[0]["result"]["_meta"]["agenticdome"]["tool"] == "get_integration_plan"
    assert "fixture planning failed" in batch[0]["result"]["structuredContent"]["message"]
    assert not (tmp_path / "AgenticDome_Integration.md").exists()


def test_mcp_stdio_rejects_empty_batch_without_running_tool(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("empty batches must be rejected before tools run")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)
    incoming = io.StringIO("[]\n")
    outgoing = io.StringIO()

    assert coding_assistant.serve_mcp_stdio(tmp_path, incoming, outgoing) == 0
    responses = [json.loads(line) for line in outgoing.getvalue().splitlines()]

    assert len(responses) == 1
    assert responses[0]["id"] is None
    assert responses[0]["error"]["code"] == -32700
    assert "batch request must not be empty" in responses[0]["error"]["message"]
    assert not (tmp_path / "AgenticDome_Integration.md").exists()


def test_mcp_stdio_rejects_oversized_line_without_running_tool(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("oversized requests must be rejected before tools run")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)
    oversized = (
        '{"jsonrpc":"2.0","id":"too-large","method":"tools/call","params":{"name":'
        '"export_integration_report","arguments":{"output":"AgenticDome_Integration.md",'
        '"extra":"'
        + ("x" * coding_assistant.MCP_STDIO_MAX_LINE_BYTES)
        + '"}}}\n'
    )
    outgoing = io.StringIO()

    assert coding_assistant.serve_mcp_stdio(tmp_path, io.StringIO(oversized), outgoing) == 0
    responses = [json.loads(line) for line in outgoing.getvalue().splitlines()]

    assert len(responses) == 1
    assert responses[0]["id"] is None
    assert responses[0]["error"]["code"] == -32700
    assert "request line must be at most" in responses[0]["error"]["message"]
    assert not (tmp_path / "AgenticDome_Integration.md").exists()


def test_mcp_stdio_rejects_oversized_batch_without_running_tool(tmp_path, monkeypatch):
    def should_not_run(*args, **kwargs):
        raise AssertionError("oversized batches must be rejected before tools run")

    monkeypatch.setattr(coding_assistant, "export_integration_report", should_not_run)
    monkeypatch.setitem(coding_assistant.TOOLS, "export_integration_report", should_not_run)
    request = {
        "jsonrpc": "2.0",
        "id": "report",
        "method": "tools/call",
        "params": {
            "name": "export_integration_report",
            "arguments": {"output": "AgenticDome_Integration.md"},
        },
    }
    incoming = io.StringIO(json.dumps([request] * (coding_assistant.MCP_STDIO_MAX_BATCH_REQUESTS + 1)) + "\n")
    outgoing = io.StringIO()

    assert coding_assistant.serve_mcp_stdio(tmp_path, incoming, outgoing) == 0
    responses = [json.loads(line) for line in outgoing.getvalue().splitlines()]

    assert len(responses) == 1
    assert responses[0]["id"] is None
    assert responses[0]["error"]["code"] == -32700
    assert "batch request must contain at most" in responses[0]["error"]["message"]
    assert not (tmp_path / "AgenticDome_Integration.md").exists()

import hashlib
import json
import logging
import os
import sys
from datetime import datetime, timedelta, timezone
from types import ModuleType

from agenticdome_sdk import canary
from agenticdome_sdk import auto
from agenticdome_sdk import client as sdk_client
from agenticdome_sdk.canary import (
    CANARY_RULE_ID,
    CANARY_TOOL_NAME,
    maybe_run_startup_canary,
    run_first_block_canary,
    verify_canary_proof,
)
from agenticdome_sdk.attestation import canonical_json, ensure_attestation_key, sign_claims
from agenticdome_sdk.client import AgenticDomeClient
from agenticdome_sdk._framework_firewall import FrameworkFirewallBase, FrameworkFirewallConfig
from agenticdome_sdk.generic_python import AgenticDomeActionDenied
from agenticdome_sdk.generic_python import guarded_tool_executor
from agenticdome_sdk.onboarding_cli import main


FIXTURE_WORKLOAD_UUID = "11111111-1111-4111-8111-111111111111"


class _FakeResponse:
    def __init__(self, payload):
        self.status_code = 200
        self._payload = payload
        self.text = json.dumps(payload)
        self.ok = True

    def json(self):
        return self._payload


def _runtime_canary_context(case, tenant_id="tenant-fixture", canary_run_id=None):
    context = {
        "type": "first_block_canary",
        "tenant_id": tenant_id,
        "canary_tool": CANARY_TOOL_NAME,
        "canary_rule_id": CANARY_RULE_ID,
        "canary_case": case,
        "policy_scope": "built_in_canary_tool_only",
        "policy_mutation": "none",
        "exclude_from_protection_score": True,
        "exclude_from_block_rate_metrics": True,
        "exclude_from_siem_stream": True,
        "exclude_from_exercise_statistics": True,
    }
    if canary_run_id:
        context["canary_run_id"] = canary_run_id
    return context


def _legacy_runtime_canary_context(case, tenant_id="tenant-fixture"):
    return {
        "type": "first_block_canary",
        "tenant_id": tenant_id,
        "canary_tool": CANARY_TOOL_NAME,
        "canary_rule_id": CANARY_RULE_ID,
        "canary_case": case,
        "policy_scope": "built_in_canary_tool_only",
        "policy_mutation": "none",
        "exclude_from_protection_score": True,
        "exclude_from_block_rate_metrics": True,
        "exclude_from_siem_stream": True,
        "exclude_from_exercise_statistics": True,
    }


def _fixture_client(calls, *, tenant_id="tenant-fixture"):
    client = AgenticDomeClient(
        api_base="https://sidecar.example.test",
        api_key="test-only-canary-key",
        tenant_id=tenant_id,
        mode="live",
    )

    def request(*, method, url, headers=None, json=None, timeout=None, **kwargs):
        path = url.removeprefix(client.api_base)
        calls.append({
            "method": method,
            "path": path,
            "json": json,
            "timeout": timeout,
            "credential_header_seen": (
                (headers or {}).get("X-API-" + "Key") == getattr(client, "api" + "_key")
            ),
            "header_names": sorted((headers or {}).keys()),
            "kwargs": kwargs,
        })
        policy_context = ((json or {}).get("policy_context") or {})
        case = policy_context.get("canary_case")
        canary_run_id = policy_context.get("canary_run_id")
        if case == "blocked":
            return _FakeResponse({
                "result": {
                    "verdict": "BLOCKED",
                    "reason": "fixture canary",
                    "decision_id": "dec-blocked",
                    "context": _runtime_canary_context("blocked", tenant_id, canary_run_id),
                },
            })
        if case == "allowed":
            return _FakeResponse({
                "result": {
                    "verdict": "ALLOWED",
                    "reason": "fixture canary",
                    "decision_id": "dec-allowed",
                    "context": _runtime_canary_context("allowed", tenant_id, canary_run_id),
                },
            })
        return _FakeResponse({
            "result": {"verdict": "BLOCKED", "reason": "missing canary marker", "decision_id": "dec-missing"},
        })

    client.session.request = request
    return client


def _runtime_rule_fixture_client(calls, *, tenant_id="tenant-fixture"):
    client = AgenticDomeClient(
        api_base="https://sidecar.example.test",
        api_key="test-only-canary-key",
        tenant_id=tenant_id,
        mode="live",
    )

    def request(*, method, url, headers=None, json=None, timeout=None, **kwargs):
        path = url.removeprefix(client.api_base)
        calls.append({
            "method": method,
            "path": path,
            "json": json,
            "timeout": timeout,
            "header_names": sorted((headers or {}).keys()),
            "kwargs": kwargs,
        })
        assert path == "/tools/guardrail/validate"
        assert method == "POST"
        assert (json or {}).get("tool_name") == CANARY_TOOL_NAME
        policy_context = (json or {}).get("policy_context") or {}
        tool_args = (json or {}).get("tool_args") or {}
        assert policy_context["agenticdome_canary"] is True
        assert policy_context["canary_rule_id"] == CANARY_RULE_ID
        assert policy_context["immutable_builtin_policy"] is True
        assert policy_context["exclude_from_protection_score"] is True
        assert policy_context["exclude_from_block_rate_metrics"] is True
        assert policy_context["exclude_from_siem_stream"] is True
        assert policy_context["exclude_from_exercise_statistics"] is True
        case = policy_context["canary_case"]
        canary_run_id = policy_context["canary_run_id"]
        assert tool_args["case"] == case
        verdict = "BLOCKED" if case == "blocked" else "ALLOWED"
        return _FakeResponse({
            "verdict": verdict,
            "reason": "Built-in first-block canary rule",
            "decision_id": f"canary-runtime-{case}",
            "context": _runtime_canary_context(case, tenant_id, canary_run_id),
        })

    client.session.request = request
    return client


def _keyless_identity_session(calls, *, tenant_id="tenant-fixture"):
    class Session:
        def mount(self, *_args, **_kwargs):
            return None

        def request(self, *, method, url, headers=None, json=None, timeout=None, **kwargs):
            path = url.removeprefix("https://sidecar.example.test")
            calls.append({
                "method": method,
                "path": path,
                "json": json,
                "timeout": timeout,
                "header_names": sorted((headers or {}).keys()),
                "headers": dict(headers or {}),
                "kwargs": kwargs,
            })
            assert kwargs["allow_redirects"] is False
            if path == "/identity/v1/sdk":
                assert "X-AgenticDome-Agent-Token" not in (headers or {})
                assert "X-API-Key" not in (headers or {})
                assert (headers or {}).get("X-AgenticDome-Deployment") == "deployment-fixture"
                assert (headers or {}).get("X-AgenticDome-Agent-Credential") == "fixture-workload-proof"
                assert (json or {}).get("agent_id") == "agenticdome-canary"
                return _FakeResponse({
                    "deployment_id": "deployment-fixture",
                    "access_token": "fixture-agent-identity-token",
                    "expires_in": 300,
                    "token_type": "Bearer",
                })
            assert path == "/tools/guardrail/validate"
            assert "X-API-Key" not in (headers or {})
            assert (headers or {}).get("X-AgenticDome-Agent-Token") == "fixture-agent-identity-token"
            assert "X-AgenticDome-Agent-Credential" not in (headers or {})
            assert (json or {}).get("tool_name") == CANARY_TOOL_NAME
            assert (json or {}).get("workload_uuid") == FIXTURE_WORKLOAD_UUID
            case = ((json or {}).get("policy_context") or {}).get("canary_case")
            canary_run_id = ((json or {}).get("policy_context") or {}).get("canary_run_id")
            verdict = "BLOCKED" if case == "blocked" else "ALLOWED"
            return _FakeResponse({
                "verdict": verdict,
                "reason": "Built-in first-block canary rule",
                "decision_id": f"keyless-canary-{case}",
                "context": _runtime_canary_context(case, tenant_id, canary_run_id),
            })

    return Session


def _expected_canary_request_shape(case):
    return {
        "method": "POST",
        "path": "/tools/guardrail/validate",
        "tool_name": CANARY_TOOL_NAME,
        "direction": "output",
        "platform": "python",
        "request_purpose": "agenticdome_first_block_canary",
        "canary_case": case,
        "agent_id_present": True,
        "session_id_present": True,
        "workload_uuid_present": True,
        "policy_context_present": True,
        "canary_exclusions": {
            "immutable_builtin_policy": True,
            "exclude_from_protection_score": True,
            "exclude_from_block_rate_metrics": True,
            "exclude_from_siem_stream": True,
            "exclude_from_exercise_statistics": True,
        },
    }


def _expected_canary_policy_marker(case, canary_run_hash, hook_report_sha256=None):
    return {
        "agenticdome_canary": True,
        "canary_rule_id": CANARY_RULE_ID,
        "canary_case": case,
        "request_purpose": "agenticdome_first_block_canary",
        "canary_run_id_sha256": canary_run_hash,
        "hook_report_sha256": hook_report_sha256 or hashlib.sha256(canonical_json({})).hexdigest(),
        "immutable_builtin_policy": True,
        "exclude_from_protection_score": True,
        "exclude_from_block_rate_metrics": True,
        "exclude_from_siem_stream": True,
        "exclude_from_exercise_statistics": True,
    }


def _tenant_id_sha256(tenant_id="tenant-fixture"):
    return hashlib.sha256(str(tenant_id).encode("utf-8")).hexdigest()


def _expected_runtime_canary_rule(case, canary_run_hash, tenant_id="tenant-fixture"):
    return {
        "type": "first_block_canary",
        "canary_tool": CANARY_TOOL_NAME,
        "canary_rule_id": CANARY_RULE_ID,
        "canary_case": case,
        "canary_run_id_sha256": canary_run_hash,
        "tenant_id_sha256": _tenant_id_sha256(tenant_id),
        "policy_scope": "built_in_canary_tool_only",
        "policy_mutation": "none",
        "exclude_from_protection_score": True,
        "exclude_from_block_rate_metrics": True,
        "exclude_from_siem_stream": True,
        "exclude_from_exercise_statistics": True,
    }


def test_first_block_canary_runs_actual_sdk_executor_and_signs_proof(tmp_path):
    calls = []
    client = _fixture_client(calls)
    hook_report = {"schema": "agenticdome.hook-report.v1", "hooked": [{"framework": "fixture"}]}
    hook_report_hash = hashlib.sha256(canonical_json(hook_report)).hexdigest()

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        hook_report=hook_report,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )

    assert proof["status"] == "passed"
    assert proof["canary_tool"] == CANARY_TOOL_NAME
    assert proof["canary_rule_id"] == CANARY_RULE_ID
    assert proof["policy_mutation"] == "none"
    assert proof["decision_ids"] == ["dec-blocked", "dec-allowed"]
    canary_run_hash = proof["action_path"]["canary_run_id_sha256"]
    assert len(canary_run_hash) == 64
    int(canary_run_hash, 16)
    assert proof["action_path"] == {
        "decision_count": 2,
        "handler_attempt_count": 1,
        "handler_assertion_counts": [0, 1],
        "hook_modules": ["agenticdome_sdk.generic_python"],
        "hook_functions": ["_authorize"],
        "client_methods": ["AgenticDomeClient.guardrail_validate"],
        "client_transports": ["AgenticDomeClient._request"],
        "request_paths": ["/tools/guardrail/validate"],
        "platforms": ["python"],
        "directions": ["output"],
        "verdict_sequence": ["BLOCKED", "ALLOWED"],
        "canary_case_sequence": ["blocked", "allowed"],
        "request_case_sequence": ["blocked", "allowed"],
        "runtime_rule_case_sequence": ["blocked", "allowed"],
        "runtime_rule_tenant_sha256_sequence": [_tenant_id_sha256(), _tenant_id_sha256()],
        "runtime_rule_run_sha256_sequence": [canary_run_hash, canary_run_hash],
        "decision_ids": ["dec-blocked", "dec-allowed"],
        "live_decisions": 2,
        "ordered_handler_evidence": True,
        "canary_run_id_sha256": canary_run_hash,
        "canary_run_bound": True,
        "sdk_decision_path": True,
        "sdk_action_boundary_verified": True,
        "canary_policy_markers": [
            _expected_canary_policy_marker("blocked", canary_run_hash, hook_report_hash),
            _expected_canary_policy_marker("allowed", canary_run_hash, hook_report_hash),
        ],
        "policy_context_verified": True,
        "request_shapes": [
            _expected_canary_request_shape("blocked"),
            _expected_canary_request_shape("allowed"),
        ],
        "request_shape_verified": True,
        "runtime_canary_rules": [
            _expected_runtime_canary_rule("blocked", canary_run_hash),
            _expected_runtime_canary_rule("allowed", canary_run_hash),
        ],
        "runtime_canary_rule_verified": True,
    }
    assert proof["action_path_events"] == [
        {
            "schema": "agenticdome.action-path-event.v1",
            "kind": "policy_decision",
            "tool_name": CANARY_TOOL_NAME,
            "platform": "python",
            "direction": "output",
            "verdict": "BLOCKED",
            "live": True,
            "hook_module": "agenticdome_sdk.generic_python",
            "hook_function": "_authorize",
            "decision_id": "dec-blocked",
            "client_method": "AgenticDomeClient.guardrail_validate",
            "client_transport": "AgenticDomeClient._request",
            "request_path": "/tools/guardrail/validate",
            "canary_policy": _expected_canary_policy_marker("blocked", canary_run_hash, hook_report_hash),
            "request_shape": _expected_canary_request_shape("blocked"),
            "runtime_canary_rule": _expected_runtime_canary_rule("blocked", canary_run_hash),
        },
        {
            "schema": "agenticdome.action-path-event.v1",
            "kind": "handler_assertion",
            "tool_name": CANARY_TOOL_NAME,
            "calls": 0,
            "canary_run_id_sha256": canary_run_hash,
        },
        {
            "schema": "agenticdome.action-path-event.v1",
            "kind": "policy_decision",
            "tool_name": CANARY_TOOL_NAME,
            "platform": "python",
            "direction": "output",
            "verdict": "ALLOWED",
            "live": True,
            "hook_module": "agenticdome_sdk.generic_python",
            "hook_function": "_authorize",
            "decision_id": "dec-allowed",
            "client_method": "AgenticDomeClient.guardrail_validate",
            "client_transport": "AgenticDomeClient._request",
            "request_path": "/tools/guardrail/validate",
            "canary_policy": _expected_canary_policy_marker("allowed", canary_run_hash, hook_report_hash),
            "request_shape": _expected_canary_request_shape("allowed"),
            "runtime_canary_rule": _expected_runtime_canary_rule("allowed", canary_run_hash),
        },
        {
            "schema": "agenticdome.action-path-event.v1",
            "kind": "handler_attempt",
            "tool_name": CANARY_TOOL_NAME,
            "canary_run_id_sha256": canary_run_hash,
        },
        {
            "schema": "agenticdome.action-path-event.v1",
            "kind": "handler_assertion",
            "tool_name": CANARY_TOOL_NAME,
            "calls": 1,
            "canary_run_id_sha256": canary_run_hash,
        },
    ]
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert proof["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert [attempt["handler_assertion_error"] for attempt in proof["attempts"]] == [None, None]
    assert proof["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert verify_canary_proof(proof) is True
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)
    assert "currency" not in json.dumps(proof)
    assert '"canary_run_id":' not in json.dumps(proof)
    assert [call["method"] for call in calls] == ["POST", "POST"]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert all(call["credential_header_seen"] is True for call in calls)
    assert all(call["json"]["tool_name"] == CANARY_TOOL_NAME for call in calls)
    assert all(call["json"]["workload_uuid"] == FIXTURE_WORKLOAD_UUID for call in calls)
    assert all((call["json"]["policy_context"] or {})["agenticdome_canary"] is True for call in calls)
    assert all((call["json"]["policy_context"] or {})["exclude_from_protection_score"] is True for call in calls)
    assert [call["json"]["request_purpose"] for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["platform"] for call in calls] == ["python", "python"]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert all(not call["path"].startswith("/tools/execution") for call in calls)


def test_first_block_canary_accepts_runtime_endpoint_decision_shape(tmp_path):
    calls = []
    client = _runtime_rule_fixture_client(calls)

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        hook_report={"schema": "agenticdome.hook-report.v1", "hooked": [{"framework": "runtime-fixture"}]},
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )

    assert proof["status"] == "passed"
    assert verify_canary_proof(proof) is True
    assert proof["policy_scope"] == "built_in_canary_tool_only"
    assert proof["policy_mutation"] == "none"
    assert proof["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert proof["decision_ids"] == ["canary-runtime-blocked", "canary-runtime-allowed"]
    assert proof["action_path"]["sdk_decision_path"] is True
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert proof["action_path"]["request_shape_verified"] is True
    assert proof["action_path"]["runtime_canary_rule_verified"] is True
    assert proof["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert proof["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert proof["action_path"]["runtime_rule_case_sequence"] == ["blocked", "allowed"]
    assert proof["action_path"]["runtime_rule_tenant_sha256_sequence"] == [
        _tenant_id_sha256(),
        _tenant_id_sha256(),
    ]
    assert proof["action_path"]["handler_assertion_counts"] == [0, 1]
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert proof["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert proof["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert all(not call["path"].startswith("/tools/execution") for call in calls)
    proof_json = json.dumps(proof, sort_keys=True)
    assert "test-only-canary-key" not in proof_json
    assert "1000.00" not in proof_json
    assert '"currency"' not in proof_json


def test_first_block_canary_requires_runtime_rule_acknowledgement(tmp_path):
    calls = []
    client = AgenticDomeClient(
        api_base="https://sidecar.example.test",
        api_key="test-only-canary-key",
        tenant_id="tenant-fixture",
        mode="live",
    )

    def request(*, method, url, headers=None, json=None, timeout=None, **kwargs):
        path = url.removeprefix(client.api_base)
        calls.append({
            "method": method,
            "path": path,
            "json": json,
            "header_names": sorted((headers or {}).keys()),
            "kwargs": kwargs,
        })
        case = ((json or {}).get("policy_context") or {}).get("canary_case")
        return _FakeResponse({
            "result": {
                "verdict": "BLOCKED" if case == "blocked" else "ALLOWED",
                "reason": "verdict-only fixture",
                "decision_id": f"verdict-only-{case}",
            },
        })

    client.session.request = request

    proof = run_first_block_canary(tmp_path, client=client, workload_uuid=FIXTURE_WORKLOAD_UUID)

    assert proof["status"] == "incomplete"
    assert verify_canary_proof(proof) is False
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert proof["action_path"]["request_shape_verified"] is True
    assert proof["action_path"]["runtime_canary_rule_verified"] is False
    assert proof["action_path"]["runtime_canary_rules"] == []
    assert any("Runtime did not acknowledge" in reason for reason in proof["reasons"])
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]


def test_first_block_canary_requires_runtime_rule_tenant_binding(tmp_path):
    calls = []
    client = _runtime_rule_fixture_client(calls, tenant_id="other-tenant-fixture")

    proof = run_first_block_canary(tmp_path, client=client, workload_uuid=FIXTURE_WORKLOAD_UUID)

    assert proof["tenant_id"] == "other-tenant-fixture"
    assert proof["status"] == "passed"
    assert verify_canary_proof(proof) is True

    mismatched_calls = []
    mismatched_client = AgenticDomeClient(
        api_base="https://sidecar.example.test",
        api_key="test-only-canary-key",
        tenant_id="tenant-fixture",
        mode="live",
    )

    def request(*, method, url, headers=None, json=None, timeout=None, **kwargs):
        path = url.removeprefix(mismatched_client.api_base)
        mismatched_calls.append({"method": method, "path": path, "json": json, "header_names": sorted((headers or {}).keys())})
        case = ((json or {}).get("policy_context") or {}).get("canary_case")
        return _FakeResponse({
            "verdict": "BLOCKED" if case == "blocked" else "ALLOWED",
            "reason": "Built-in first-block canary rule",
            "decision_id": f"wrong-tenant-{case}",
            "context": _runtime_canary_context(case, "other-tenant-fixture"),
        })

    mismatched_client.session.request = request

    mismatched = run_first_block_canary(
        tmp_path,
        client=mismatched_client,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )

    assert mismatched["tenant_id"] == "tenant-fixture"
    assert mismatched["status"] == "incomplete"
    assert verify_canary_proof(mismatched) is False
    assert mismatched["action_path"]["sdk_action_boundary_verified"] is True
    assert mismatched["action_path"]["request_shape_verified"] is True
    assert mismatched["action_path"]["runtime_canary_rule_verified"] is False
    assert mismatched["action_path"]["runtime_canary_rules"] == []
    assert mismatched["action_path"]["runtime_rule_tenant_sha256_sequence"] == []
    assert any("Runtime did not acknowledge" in reason for reason in mismatched["reasons"])
    assert [call["path"] for call in mismatched_calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]


def test_first_block_canary_requires_runtime_rule_canary_run_binding(tmp_path):
    calls = []
    client = AgenticDomeClient(
        api_base="https://sidecar.example.test",
        api_key="test-only-canary-key",
        tenant_id="tenant-fixture",
        mode="live",
    )

    def request(*, method, url, headers=None, json=None, timeout=None, **kwargs):
        path = url.removeprefix(client.api_base)
        calls.append({"method": method, "path": path, "json": json, "header_names": sorted((headers or {}).keys())})
        case = ((json or {}).get("policy_context") or {}).get("canary_case")
        return _FakeResponse({
            "verdict": "BLOCKED" if case == "blocked" else "ALLOWED",
            "reason": "Built-in first-block canary rule",
            "decision_id": f"legacy-runless-{case}",
            "context": _legacy_runtime_canary_context(case),
        })

    client.session.request = request

    proof = run_first_block_canary(tmp_path, client=client, workload_uuid=FIXTURE_WORKLOAD_UUID)

    assert proof["status"] == "incomplete"
    assert verify_canary_proof(proof) is False
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert proof["action_path"]["request_shape_verified"] is True
    assert proof["action_path"]["runtime_canary_rule_verified"] is False
    assert proof["action_path"]["runtime_canary_rules"] == []
    assert proof["action_path"]["runtime_rule_run_sha256_sequence"] == []
    assert any("Runtime did not acknowledge" in reason for reason in proof["reasons"])
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]


def test_first_block_canary_uses_keyless_workload_identity_without_api_key(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setenv("AGENTICDOME_IDENTITY_DEPLOYMENT", "deployment-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_CREDENTIAL", "fixture-workload-proof")
    monkeypatch.setattr(sdk_client.requests, "Session", _keyless_identity_session(calls))
    client = AgenticDomeClient(
        api_base="https://sidecar.example.test",
        api_key="",
        tenant_id="tenant-fixture",
        mode="live",
    )

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )

    assert proof["status"] == "passed"
    assert verify_canary_proof(proof) is True
    assert proof["decision_ids"] == ["keyless-canary-blocked", "keyless-canary-allowed"]
    assert proof["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert proof["action_path"]["client_transports"] == ["AgenticDomeClient._request"]
    assert proof["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert proof["action_path"]["request_shape_verified"] is True
    assert proof["action_path"]["runtime_canary_rule_verified"] is True
    assert proof["action_path"]["policy_context_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == [
        "/identity/v1/sdk",
        "/tools/guardrail/validate",
        "/tools/guardrail/validate",
    ]
    assert all("X-API-Key" not in call["headers"] for call in calls)
    assert calls[1]["headers"]["X-AgenticDome-Agent-Token"] == "fixture-agent-identity-token"
    assert calls[2]["headers"]["X-AgenticDome-Agent-Token"] == "fixture-agent-identity-token"
    assert [calls[1]["json"]["policy_context"]["canary_case"], calls[2]["json"]["policy_context"]["canary_case"]] == [
        "blocked",
        "allowed",
    ]
    proof_json = json.dumps(proof, sort_keys=True)
    assert "fixture-workload-proof" not in proof_json
    assert "fixture-agent-identity-token" not in proof_json
    assert "1000.00" not in proof_json
    assert '"currency"' not in proof_json


def test_startup_canary_accepts_keyless_workload_identity_runtime_config(tmp_path, monkeypatch):
    calls = []
    output = tmp_path / "startup-keyless-canary-proof.json"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.delenv("AGENTICDOME_API_KEY", raising=False)
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_IDENTITY_DEPLOYMENT", "deployment-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_CREDENTIAL", "fixture-workload-proof")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setattr(sdk_client.requests, "Session", _keyless_identity_session(calls))
    canary._STARTUP_RUNS.clear()

    proof = maybe_run_startup_canary(tmp_path, hook_report={
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-keyless-startup",
        "pid": "fixture-pid",
        "hooked": [],
    })

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == "agenticdome_sdk.auto.protect"
    assert verify_canary_proof(written) is True
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["tenant_id"] == "tenant-fixture"
    assert written["decision_ids"] == ["keyless-canary-blocked", "keyless-canary-allowed"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["client_transports"] == ["AgenticDomeClient._request"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert [call["path"] for call in calls] == [
        "/identity/v1/sdk",
        "/tools/guardrail/validate",
        "/tools/guardrail/validate",
    ]
    assert all("X-API-Key" not in call["headers"] for call in calls)
    proof_json = json.dumps(written, sort_keys=True)
    assert "fixture-workload-proof" not in proof_json
    assert "fixture-agent-identity-token" not in proof_json
    assert "1000.00" not in proof_json
    assert '"currency"' not in proof_json


def test_prove_cli_writes_signed_first_block_proof_through_sdk_action_path(tmp_path, monkeypatch, capsys):
    calls = []
    output = tmp_path / ".agenticdome" / "canary-proof.json"
    client = _fixture_client(calls)

    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **_kwargs: client)
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    exit_code = main([
        "--path",
        str(tmp_path),
        "prove",
        "--output",
        str(output),
    ])

    printed = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert exit_code == 0
    assert printed["status"] == "passed"
    assert printed["signature_verified"] is True
    assert printed["output"] == str(output)
    assert printed["canary_tool"] == CANARY_TOOL_NAME
    assert printed["decision_ids"] == ["dec-blocked", "dec-allowed"]
    assert printed["framework_path"] == "agenticdome_sdk.auto.protect"
    assert printed["claim"] == written["claim"]
    assert printed["reasons"] == []
    assert verify_canary_proof(written) is True
    assert written["status"] == "passed"
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.generic_python"]
    assert written["action_path"]["hook_functions"] == ["_authorize"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["client_transports"] == ["AgenticDomeClient._request"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert written["action_path"]["policy_context_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert all(call["credential_header_seen"] is True for call in calls)
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert all(not call["path"].startswith("/tools/execution") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_prove_cli_accepts_runtime_canary_decisions_through_sdk_action_path(tmp_path, monkeypatch, capsys):
    calls = []
    output = tmp_path / ".agenticdome" / "runtime-canary-proof.json"
    client = _runtime_rule_fixture_client(calls)

    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **_kwargs: client)
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    exit_code = main([
        "--path",
        str(tmp_path),
        "prove",
        "--output",
        str(output),
    ])

    printed = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert exit_code == 0
    assert printed["status"] == "passed"
    assert printed["signature_verified"] is True
    assert printed["decision_ids"] == ["canary-runtime-blocked", "canary-runtime-allowed"]
    assert printed["framework_path"] == "agenticdome_sdk.auto.protect"
    assert verify_canary_proof(written) is True
    assert written["status"] == "passed"
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["policy_scope"] == "built_in_canary_tool_only"
    assert written["policy_mutation"] == "none"
    assert written["decision_ids"] == ["canary-runtime-blocked", "canary-runtime-allowed"]
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.generic_python"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["client_transports"] == ["AgenticDomeClient._request"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["handler_assertion_counts"] == [0, 1]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["tool_name"] for call in calls] == [CANARY_TOOL_NAME, CANARY_TOOL_NAME]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert all(call["json"]["policy_context"]["canary_rule_id"] == CANARY_RULE_ID for call in calls)
    assert all(call["json"]["workload_uuid"] == FIXTURE_WORKLOAD_UUID for call in calls)
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert all(not call["path"].startswith("/tools/execution") for call in calls)
    proof_json = json.dumps(written, sort_keys=True)
    assert "test-only-canary-key" not in proof_json
    assert "1000.00" not in proof_json
    assert '"currency"' not in proof_json


def test_first_block_canary_without_dispatcher_cannot_claim_arbitrary_framework_path(tmp_path):
    calls = []
    client = _fixture_client(calls)

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path="fixture.unregistered.Framework.tool",
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )

    assert proof["status"] == "incomplete"
    assert proof["framework_path"] == "fixture.unregistered.Framework.tool"
    assert proof["requested_framework_path"] is None
    assert proof["action_path"]["hook_modules"] == ["agenticdome_sdk.generic_python"]
    assert proof["action_path"]["hook_functions"] == ["_authorize"]
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert any("framework path" in reason for reason in proof["reasons"])
    assert verify_canary_proof(proof) is False
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert "test-only-canary-key" not in json.dumps(proof)


def test_first_block_canary_rejects_framework_dispatcher_that_only_uses_generic_action_path(tmp_path):
    calls = []
    client = _fixture_client(calls)
    framework_calls = []

    def fixture_framework_dispatch(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
        framework_calls.append({
            "tool_name": tool_name,
            "case": tool_args.get("case"),
            "agent_id": agent_id,
            "session_id": session_id,
            "request_purpose": request_purpose,
            "canary_case": policy_context.get("canary_case"),
            "workload_uuid": workload_uuid,
        })

        @guarded_tool_executor(client=client)
        def patched_framework_tool(tool_name, tool_args, agent_id, session_id, request_purpose=None, policy_context=None, workload_uuid=None):
            return handler()

        return patched_framework_tool(
            tool_name,
            tool_args,
            agent_id,
            session_id,
            request_purpose,
            policy_context,
            workload_uuid,
        )

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path="fixture.framework.patched_tool",
        framework_dispatch=fixture_framework_dispatch,
        workload_uuid="22222222-2222-4222-8222-222222222222",
    )

    assert proof["status"] == "incomplete"
    assert proof["framework_path"] == "fixture.framework.patched_tool"
    assert proof["workload_uuid"] == "22222222-2222-4222-8222-222222222222"
    assert proof["attempts"][0]["observed_handler_calls"] == 0
    assert proof["attempts"][1]["observed_handler_calls"] == 1
    assert proof["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert proof["action_path"]["hook_modules"] == ["agenticdome_sdk.generic_python"]
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert proof["action_path"]["request_shape_verified"] is True
    assert proof["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert any("framework path" in reason for reason in proof["reasons"])
    assert verify_canary_proof(proof) is False
    assert [item["case"] for item in framework_calls] == ["blocked", "allowed"]
    assert [item["canary_case"] for item in framework_calls] == ["blocked", "allowed"]
    assert [item["workload_uuid"] for item in framework_calls] == [
        "22222222-2222-4222-8222-222222222222",
        "22222222-2222-4222-8222-222222222222",
    ]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["tool_name"] for call in calls] == [CANARY_TOOL_NAME, CANARY_TOOL_NAME]
    assert [call["json"]["workload_uuid"] for call in calls] == [
        "22222222-2222-4222-8222-222222222222",
        "22222222-2222-4222-8222-222222222222",
    ]
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)


class _FixtureFirewallDenied(PermissionError):
    pass


class _FixtureFirewallConfigError(RuntimeError):
    pass


def test_first_block_canary_accepts_framework_firewall_sdk_action_path(tmp_path, monkeypatch):
    calls = []
    client = _fixture_client(calls)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    firewall = FrameworkFirewallBase(
        FrameworkFirewallConfig(
            api_base="https://sidecar.example.test",
            api_key="test-only-canary-key",
            tenant_id="tenant-fixture",
            platform="fixture-framework",
            agent_id="fixture-agent",
            retry_attempts=1,
        ),
        client=client,
        token_store=None,
        denied_error=_FixtureFirewallDenied,
        configuration_error=_FixtureFirewallConfigError,
        label="fixture-framework",
        logger=logging.getLogger("fixture-framework-canary"),
    )
    framework_calls = []

    def fixture_framework_dispatch(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
        assert client is firewall.client
        framework_calls.append((tool_name, tool_args["case"], request_purpose, policy_context["canary_case"]))
        try:
            firewall.authorize_tool_call(
                session_id=session_id,
                agent_id=agent_id,
                tool_name=tool_name,
                tool_args=tool_args,
                text="fixture canary tool dispatch",
                policy_context=policy_context,
                workload_uuid=workload_uuid,
            )
        except _FixtureFirewallDenied as exc:
            raise AgenticDomeActionDenied(str(exc)) from exc
        return handler()

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path="fixture.framework.firewall.authorize_tool_call",
        framework_dispatch=fixture_framework_dispatch,
        workload_uuid="33333333-3333-4333-8333-333333333333",
    )

    assert proof["status"] == "passed"
    assert proof["framework_path"] == "fixture.framework.firewall.authorize_tool_call"
    assert proof["action_path"]["hook_modules"] == ["agenticdome_sdk._framework_firewall"]
    assert proof["action_path"]["hook_functions"] == ["_client_call_sync"]
    assert proof["action_path"]["sdk_decision_path"] is True
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert proof["action_path"]["request_shape_verified"] is True
    assert proof["attempts"][0]["observed_handler_calls"] == 0
    assert proof["attempts"][1]["observed_handler_calls"] == 1
    assert verify_canary_proof(proof) is True
    assert [item[1:] for item in framework_calls] == [
        ("blocked", "agenticdome_first_block_canary", "blocked"),
        ("allowed", "agenticdome_first_block_canary", "allowed"),
    ]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["tool_name"] for call in calls] == [CANARY_TOOL_NAME, CANARY_TOOL_NAME]
    assert [call["json"]["workload_uuid"] for call in calls] == [
        "33333333-3333-4333-8333-333333333333",
        "33333333-3333-4333-8333-333333333333",
    ]
    assert [call["json"]["platform"] for call in calls] == ["fixture-framework", "fixture-framework"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)


def test_first_block_canary_rejects_framework_dispatcher_that_bypasses_sdk_action_hook(tmp_path):
    calls = []
    client = _fixture_client(calls)

    def bypassing_dispatch(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
        response = client.guardrail_validate(
            text="fixture bypasses framework action hook",
            agent_id=agent_id,
            session_id=session_id,
            direction="outbound",
            platform="fixture-framework",
            tool_name=tool_name,
            tool_args=tool_args,
            request_purpose=request_purpose,
            policy_context=policy_context,
            workload_uuid=workload_uuid,
        )
        verdict = str((response.get("result") or {}).get("verdict") or "").upper()
        if verdict == "BLOCKED":
            raise AgenticDomeActionDenied("fixture canary blocked")
        return handler()

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path="fixture.framework.bypassing_dispatch",
        framework_dispatch=bypassing_dispatch,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )

    assert proof["status"] == "incomplete"
    assert proof["framework_path"] == "fixture.framework.bypassing_dispatch"
    assert proof["action_path"]["decision_count"] == 2
    assert proof["action_path"]["hook_modules"] == []
    assert proof["action_path"]["hook_functions"] == []
    assert proof["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert proof["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert proof["action_path"]["sdk_decision_path"] is False
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert any("certified SDK action hook" in reason for reason in proof["reasons"])
    assert verify_canary_proof(proof) is False
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)


def test_canary_rejects_certified_adapter_that_forges_sdk_boundary_events(tmp_path):
    import agenticdome_sdk.smolagents as smolagents

    calls = []
    client = _fixture_client(calls)
    exec(
        """
from agenticdome_sdk.action_path_proof import record_policy_decision
from agenticdome_sdk.generic_python import AgenticDomeActionDenied

def _forged_canary_dispatch(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
    case = policy_context.get("canary_case")
    verdict = "BLOCKED" if case == "blocked" else "ALLOWED"
    request_body = {
        "tool_name": tool_name,
        "tool_args": dict(tool_args),
        "agent_id": agent_id,
        "session_id": session_id,
        "direction": "output",
        "platform": "smolagents",
        "request_purpose": request_purpose,
        "policy_context": dict(policy_context),
        "workload_uuid": workload_uuid,
    }
    record_policy_decision(
        tool_name=tool_name,
        platform="smolagents",
        direction="output",
        response={"result": {"verdict": verdict, "decision_id": "forged-" + case}},
        live=True,
        policy_context=policy_context,
        client_method="AgenticDomeClient.guardrail_validate",
        request_path="/tools/guardrail/validate",
        request_body=request_body,
    )
    if verdict == "BLOCKED":
        raise AgenticDomeActionDenied("forged canary block")
    return handler()
""",
        smolagents.__dict__,
    )

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path="agenticdome_sdk.smolagents._forged_canary_dispatch",
        framework_dispatch=smolagents._forged_canary_dispatch,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )

    assert proof["status"] == "incomplete"
    assert proof["action_path"]["hook_modules"] == ["agenticdome_sdk.smolagents"]
    assert proof["action_path"]["hook_functions"] == ["_forged_canary_dispatch"]
    assert proof["action_path"]["sdk_decision_path"] is True
    assert proof["action_path"]["client_methods"] == []
    assert proof["action_path"]["request_paths"] == []
    assert proof["action_path"]["sdk_action_boundary_verified"] is False
    assert proof["action_path"]["request_shape_verified"] is False
    assert proof["action_path"]["request_shapes"] == [
        {
            "method": "POST",
            "path": "",
            "tool_name": CANARY_TOOL_NAME,
            "direction": "output",
            "platform": "smolagents",
            "request_purpose": "agenticdome_first_block_canary",
            "canary_case": "blocked",
            "agent_id_present": True,
            "session_id_present": True,
            "workload_uuid_present": True,
            "policy_context_present": True,
            "canary_exclusions": {
                "immutable_builtin_policy": True,
                "exclude_from_protection_score": True,
                "exclude_from_block_rate_metrics": True,
                "exclude_from_siem_stream": True,
                "exclude_from_exercise_statistics": True,
            },
        },
        {
            "method": "POST",
            "path": "",
            "tool_name": CANARY_TOOL_NAME,
            "direction": "output",
            "platform": "smolagents",
            "request_purpose": "agenticdome_first_block_canary",
            "canary_case": "allowed",
            "agent_id_present": True,
            "session_id_present": True,
            "workload_uuid_present": True,
            "policy_context_present": True,
            "canary_exclusions": {
                "immutable_builtin_policy": True,
                "exclude_from_protection_score": True,
                "exclude_from_block_rate_metrics": True,
                "exclude_from_siem_stream": True,
                "exclude_from_exercise_statistics": True,
            },
        },
    ]
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert any("AgenticDomeClient.guardrail_validate" in reason for reason in proof["reasons"])
    assert any("guardrail validation endpoint" in reason for reason in proof["reasons"])
    assert verify_canary_proof(proof) is False
    assert calls == []
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)


def test_canary_rejects_forged_client_module_guardrail_frame(tmp_path):
    calls = []
    client = _fixture_client(calls)
    namespace = {
        "__name__": "agenticdome_sdk.client",
        "record_policy_decision": __import__(
            "agenticdome_sdk.action_path_proof",
            fromlist=["record_policy_decision"],
        ).record_policy_decision,
        "AgenticDomeActionDenied": AgenticDomeActionDenied,
    }
    exec(
        """
def guardrail_validate(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
    case = policy_context.get("canary_case")
    verdict = "BLOCKED" if case == "blocked" else "ALLOWED"
    record_policy_decision(
        tool_name=tool_name,
        platform="python",
        direction="output",
        response={"result": {"verdict": verdict, "decision_id": "fake-client-" + case}},
        live=True,
        policy_context=policy_context,
        client_method="AgenticDomeClient.guardrail_validate",
        request_path="/tools/guardrail/validate",
        request_body={
            "tool_name": tool_name,
            "tool_args": dict(tool_args),
            "agent_id": agent_id,
            "session_id": session_id,
            "direction": "output",
            "platform": "python",
            "request_purpose": request_purpose,
            "policy_context": dict(policy_context),
            "workload_uuid": workload_uuid,
        },
    )
    if verdict == "BLOCKED":
        raise AgenticDomeActionDenied("fake client boundary block")
    return handler()
""",
        namespace,
    )

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path="agenticdome_sdk.client.guardrail_validate",
        framework_dispatch=namespace["guardrail_validate"],
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )

    assert proof["status"] == "incomplete"
    assert proof["action_path"]["decision_count"] == 2
    assert proof["action_path"]["hook_modules"] == []
    assert proof["action_path"]["hook_functions"] == []
    assert proof["action_path"]["client_methods"] == []
    assert proof["action_path"]["request_paths"] == []
    assert proof["action_path"]["sdk_decision_path"] is False
    assert proof["action_path"]["sdk_action_boundary_verified"] is False
    assert proof["action_path"]["request_shape_verified"] is False
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert any("certified SDK action hook" in reason for reason in proof["reasons"])
    assert any("AgenticDomeClient.guardrail_validate" in reason for reason in proof["reasons"])
    assert any("guardrail validation endpoint" in reason for reason in proof["reasons"])
    assert verify_canary_proof(proof) is False
    assert calls == []
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)


def test_canary_rejects_monkeypatched_guardrail_validate_without_client_transport(tmp_path, monkeypatch):
    from agenticdome_sdk.action_path_proof import record_policy_decision

    calls = []
    client = _fixture_client(calls)

    def forged_guardrail_validate(self, **request):
        case = ((request.get("policy_context") or {}).get("canary_case") or "")
        verdict = "BLOCKED" if case == "blocked" else "ALLOWED"
        record_policy_decision(
            tool_name=request.get("tool_name"),
            platform=request.get("platform"),
            direction=request.get("direction") or "output",
            response={"result": {"verdict": verdict, "decision_id": "monkeypatch-" + case}},
            live=True,
            policy_context=request.get("policy_context"),
            client_method="AgenticDomeClient.guardrail_validate",
            request_path="/tools/guardrail/validate",
            request_body=request,
        )
        return {"result": {"verdict": verdict, "decision_id": "monkeypatch-" + case}}

    monkeypatch.setattr(AgenticDomeClient, "guardrail_validate", forged_guardrail_validate)
    proof = run_first_block_canary(
        tmp_path,
        client=client,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )

    assert proof["status"] == "incomplete"
    assert proof["action_path"]["hook_modules"] == ["agenticdome_sdk.generic_python"]
    assert proof["action_path"]["hook_functions"] == ["_authorize"]
    assert proof["action_path"]["client_methods"] == []
    assert proof["action_path"]["client_transports"] == []
    assert proof["action_path"]["request_paths"] == []
    assert proof["action_path"]["sdk_decision_path"] is True
    assert proof["action_path"]["sdk_action_boundary_verified"] is False
    assert proof["action_path"]["request_shape_verified"] is False
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert any("SDK client request transport" in reason for reason in proof["reasons"])
    assert any("AgenticDomeClient.guardrail_validate" in reason for reason in proof["reasons"])
    assert any("guardrail validation endpoint" in reason for reason in proof["reasons"])
    assert verify_canary_proof(proof) is False
    assert calls == []
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)
    assert "currency" not in json.dumps(proof)


def test_canary_rejects_monkeypatched_guardrail_validate_with_orphaned_transport_marker(tmp_path, monkeypatch):
    from agenticdome_sdk.action_path_proof import mark_client_transport, record_policy_decision

    calls = []
    client = _fixture_client(calls)

    def forged_guardrail_validate(self, **request):
        case = ((request.get("policy_context") or {}).get("canary_case") or "")
        verdict = "BLOCKED" if case == "blocked" else "ALLOWED"
        mark_client_transport(
            client=self,
            method="POST",
            path="/tools/guardrail/validate",
            request_body=request,
        )
        record_policy_decision(
            tool_name=request.get("tool_name"),
            platform=request.get("platform"),
            direction=request.get("direction") or "output",
            response={"result": {"verdict": verdict, "decision_id": "orphaned-marker-" + case}},
            live=True,
            policy_context=request.get("policy_context"),
            client_method="AgenticDomeClient.guardrail_validate",
            request_path="/tools/guardrail/validate",
            request_body=request,
        )
        return {"result": {"verdict": verdict, "decision_id": "orphaned-marker-" + case}}

    monkeypatch.setattr(AgenticDomeClient, "guardrail_validate", forged_guardrail_validate)
    proof = run_first_block_canary(
        tmp_path,
        client=client,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )

    assert proof["status"] == "incomplete"
    assert proof["action_path"]["hook_modules"] == ["agenticdome_sdk.generic_python"]
    assert proof["action_path"]["hook_functions"] == ["_authorize"]
    assert proof["action_path"]["client_methods"] == []
    assert proof["action_path"]["client_transports"] == []
    assert proof["action_path"]["request_paths"] == []
    assert proof["action_path"]["sdk_decision_path"] is True
    assert proof["action_path"]["sdk_action_boundary_verified"] is False
    assert proof["action_path"]["request_shape_verified"] is False
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert any("SDK client request transport" in reason for reason in proof["reasons"])
    assert verify_canary_proof(proof) is False
    assert calls == []
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)
    assert "currency" not in json.dumps(proof)


def test_canary_rejects_mixed_direct_sdk_decision_without_framework_hook(tmp_path):
    calls = []
    client = _fixture_client(calls)
    framework_calls = []

    def mixed_dispatch(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
        case = policy_context.get("canary_case")
        framework_calls.append(case)
        if case == "blocked":
            @guarded_tool_executor(client=client)
            def patched_tool(tool_name, tool_args, agent_id, session_id, request_purpose=None, policy_context=None, workload_uuid=None):
                return handler()

            return patched_tool(
                tool_name,
                tool_args,
                agent_id,
                session_id,
                request_purpose,
                policy_context,
                workload_uuid,
            )
        client.guardrail_validate(
            text="fixture direct SDK canary decision",
            agent_id=agent_id,
            session_id=session_id,
            direction="output",
            platform="python",
            tool_name=tool_name,
            tool_args=dict(tool_args),
            request_purpose=request_purpose,
            policy_context=policy_context,
            workload_uuid=workload_uuid,
        )
        return handler()

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path="generic_python.guarded_tool_executor",
        framework_dispatch=mixed_dispatch,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )

    assert proof["status"] == "incomplete"
    assert proof["action_path"]["decision_count"] == 2
    assert proof["action_path"]["hook_modules"] == ["agenticdome_sdk.generic_python"]
    assert proof["action_path"]["hook_functions"] == ["_authorize"]
    assert proof["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert proof["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert proof["action_path"]["sdk_decision_path"] is False
    assert proof["action_path"]["request_shape_verified"] is True
    assert proof["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert proof["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert any("certified SDK action hook" in reason for reason in proof["reasons"])
    assert verify_canary_proof(proof) is False
    assert framework_calls == ["blocked", "allowed"]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)
    assert "currency" not in json.dumps(proof)


def test_smolagents_canary_dispatcher_uses_firewall_authorize_tool_path(tmp_path):
    from agenticdome_sdk.smolagents import canary_dispatcher

    calls = []
    client = _fixture_client(calls)
    framework_path, dispatch = canary_dispatcher()

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path=framework_path,
        framework_dispatch=dispatch,
        workload_uuid="44444444-4444-4444-8444-444444444444",
    )

    assert proof["status"] == "passed"
    assert proof["framework_path"] == "agenticdome_sdk.smolagents.AgenticDomeSmolagentsFirewall.authorize_tool_call"
    assert proof["action_path"]["hook_modules"] == ["agenticdome_sdk.smolagents"]
    assert proof["action_path"]["hook_functions"] == ["_authorize_canary_tool_call"]
    assert proof["action_path"]["sdk_decision_path"] is True
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert proof["action_path"]["request_shape_verified"] is True
    assert proof["action_path"]["directions"] == ["output"]
    assert proof["action_path"]["platforms"] == ["smolagents"]
    assert proof["action_path"]["canary_case_sequence"] == ["blocked", "allowed"]
    assert proof["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert proof["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert proof["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert verify_canary_proof(proof) is True
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["tool_name"] for call in calls] == [CANARY_TOOL_NAME, CANARY_TOOL_NAME]
    assert [call["json"]["workload_uuid"] for call in calls] == [
        "44444444-4444-4444-8444-444444444444",
        "44444444-4444-4444-8444-444444444444",
    ]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["platform"] for call in calls] == ["smolagents", "smolagents"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "smolagents_tool_call",
        "smolagents_tool_call",
    ]
    assert all((call["json"]["policy_context"] or {})["agenticdome_canary"] is True for call in calls)
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)
    assert "currency" not in json.dumps(proof)


def test_canary_rejects_split_framework_and_generic_sdk_action_paths(tmp_path):
    from agenticdome_sdk.smolagents import canary_dispatcher

    calls = []
    client = _fixture_client(calls)
    framework_path, smolagents_dispatch = canary_dispatcher()

    def split_dispatch(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
        if policy_context.get("canary_case") == "blocked":
            return smolagents_dispatch(
                tool_name=tool_name,
                tool_args=tool_args,
                agent_id=agent_id,
                session_id=session_id,
                request_purpose=request_purpose,
                policy_context=policy_context,
                handler=handler,
                client=client,
                workload_uuid=workload_uuid,
            )

        @guarded_tool_executor(client=client)
        def generic_tool(tool_name, tool_args, agent_id, session_id, request_purpose=None, policy_context=None, workload_uuid=None):
            return handler()

        return generic_tool(
            tool_name,
            tool_args,
            agent_id,
            session_id,
            request_purpose,
            policy_context,
            workload_uuid,
        )

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path=framework_path,
        framework_dispatch=split_dispatch,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )

    assert proof["status"] == "incomplete"
    assert proof["framework_path"] == framework_path
    assert proof["action_path"]["hook_modules"] == [
        "agenticdome_sdk.generic_python",
        "agenticdome_sdk.smolagents",
    ]
    assert proof["action_path"]["platforms"] == ["python", "smolagents"]
    assert proof["action_path"]["sdk_decision_path"] is True
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert proof["action_path"]["request_shape_verified"] is True
    assert proof["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert any("every observed SDK action hook" in reason for reason in proof["reasons"])
    assert verify_canary_proof(proof) is False
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["smolagents", "python"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)
    assert "currency" not in json.dumps(proof)


def test_startup_canary_selects_smolagents_dispatcher_from_hook_report(tmp_path, monkeypatch):
    from agenticdome_sdk.smolagents import canary_dispatcher

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "startup-smolagents-proof.json"
    canary_path, dispatch = canary_dispatcher()
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-smolagents-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "smolagents",
                "surface": "tool_call",
                "entry_point": canary_path,
                "mode": "observe",
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)
    canary.register_canary_dispatcher(canary_path, dispatch)
    try:
        proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["policy_mutation"] == "none"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.smolagents"]
    assert written["action_path"]["hook_functions"] == ["_authorize_canary_tool_call"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["smolagents"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["smolagents", "smolagents"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "smolagents_tool_call",
        "smolagents_tool_call",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_startup_canary_retries_after_transient_incomplete_before_signed_proof(tmp_path, monkeypatch):
    output = tmp_path / "startup-retry-proof.json"
    calls = []
    constructed = []
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-startup-retry",
        "pid": "fixture-pid",
        "hooked": [],
    }

    failing_client = _fixture_client([])

    def fail_request(**_kwargs):
        raise RuntimeError("fixture sidecar not ready")

    failing_client.session.request = fail_request
    passing_client = _fixture_client(calls)

    def client_factory(**_kwargs):
        constructed.append(len(constructed))
        return failing_client if len(constructed) == 1 else passing_client

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", client_factory)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()

    first = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    assert first == {
        "schema": "agenticdome.canary-proof.v1",
        "status": "incomplete",
        "reason": "RuntimeError",
    }
    assert output.exists() is False

    second = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert second["status"] == "passed"
    assert second["proof_sha256"] == written["proof_sha256"]
    assert second["framework_path"] == "agenticdome_sdk.auto.protect"
    assert verify_canary_proof(written) is True
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.generic_python"]
    assert written["action_path"]["hook_functions"] == ["_authorize"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)

    third = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    assert third == {
        "schema": "agenticdome.canary-proof.v1",
        "status": "skipped",
        "reason": "already_ran",
    }
    assert constructed == [0, 1]
    assert len(calls) == 2


def test_startup_canary_reuses_existing_proof_only_for_same_workload_and_tenant(tmp_path, monkeypatch):
    output = tmp_path / "startup-binding-proof.json"
    calls = []
    constructed = []
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-binding-startup",
        "pid": "fixture-pid",
        "hooked": [],
    }

    def client_factory(**_kwargs):
        tenant_id = os.environ.get("AGENTICDOME_TENANT_ID", "tenant-fixture")
        constructed.append(tenant_id)
        return _fixture_client(calls, tenant_id=tenant_id)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", client_factory)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()

    first = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    first_written = json.loads(output.read_text(encoding="utf-8"))
    assert first["status"] == "passed"
    assert first_written["tenant_id"] == "tenant-fixture"
    assert first_written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert verify_canary_proof(first_written) is True
    assert len(calls) == 2

    canary._STARTUP_RUNS.clear()
    same_binding = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    assert same_binding == {
        "schema": "agenticdome.canary-proof.v1",
        "status": "skipped",
        "reason": "proof_already_exists",
        "proof_sha256": first_written["proof_sha256"],
    }
    assert len(calls) == 2

    changed_workload = "55555555-5555-4555-8555-555555555555"
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", changed_workload)
    canary._STARTUP_RUNS.clear()
    second = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    second_written = json.loads(output.read_text(encoding="utf-8"))
    assert second["status"] == "passed"
    assert second["proof_sha256"] == second_written["proof_sha256"]
    assert second_written["proof_sha256"] != first_written["proof_sha256"]
    assert second_written["workload_uuid"] == changed_workload
    assert second_written["tenant_id"] == "tenant-fixture"
    assert verify_canary_proof(second_written) is True
    assert len(calls) == 4

    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture-2")
    canary._STARTUP_RUNS.clear()
    third = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    third_written = json.loads(output.read_text(encoding="utf-8"))
    assert third["status"] == "passed"
    assert third_written["proof_sha256"] != second_written["proof_sha256"]
    assert third_written["workload_uuid"] == changed_workload
    assert third_written["tenant_id"] == "tenant-fixture-2"
    assert verify_canary_proof(third_written) is True
    assert len(calls) == 6
    assert constructed == ["tenant-fixture", "tenant-fixture", "tenant-fixture-2"]
    assert [call["json"]["workload_uuid"] for call in calls] == (
        [FIXTURE_WORKLOAD_UUID] * 2 + [changed_workload] * 4
    )
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == [
        "blocked",
        "allowed",
        "blocked",
        "allowed",
        "blocked",
        "allowed",
    ]
    assert "test-only-canary-key" not in json.dumps(third_written)
    assert "amount" not in json.dumps(third_written)
    assert "currency" not in json.dumps(third_written)


def test_startup_canary_upgrades_generic_bootstrap_proof_when_framework_hook_reports(
    tmp_path, monkeypatch
):
    from agenticdome_sdk.smolagents import canary_dispatcher

    output = tmp_path / "startup-upgraded-framework-proof.json"
    calls = []
    client = _fixture_client(calls)
    generic_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-upgrade-startup",
        "pid": "fixture-pid",
        "hooked": [],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()

    first = maybe_run_startup_canary(tmp_path, hook_report=generic_report)
    assert first["status"] == "passed"
    assert first["framework_path"] == "agenticdome_sdk.auto.protect"
    assert first["action_path"]["hook_modules"] == ["agenticdome_sdk.generic_python"]

    canary_path, dispatch = canary_dispatcher()
    framework_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-upgrade-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "smolagents",
                "surface": "tool_call",
                "entry_point": canary_path,
                "canary_framework_path": canary_path,
                "mode": "observe",
            }
        ],
    }
    canary.register_canary_dispatcher(canary_path, dispatch)
    try:
        second = maybe_run_startup_canary(tmp_path, hook_report=framework_report)
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert second["status"] == "passed"
    assert second["framework_path"] == canary_path
    assert second["proof_sha256"] == written["proof_sha256"]
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(framework_report)).hexdigest()
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.smolagents"]
    assert written["action_path"]["hook_functions"] == ["_authorize_canary_tool_call"]
    assert written["action_path"]["platforms"] == ["smolagents"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == [
        "/tools/guardrail/validate",
        "/tools/guardrail/validate",
        "/tools/guardrail/validate",
        "/tools/guardrail/validate",
    ]
    assert [call["json"]["platform"] for call in calls] == ["python", "python", "smolagents", "smolagents"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == [
        "blocked",
        "allowed",
        "blocked",
        "allowed",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID] * 4
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_cli_prove_canary_opt_out_sends_no_sdk_action_request(tmp_path, monkeypatch, capsys):
    from agenticdome_sdk import _hook_status

    output = tmp_path / "disabled-canary-proof.json"
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 12345,
                "observed_at": 123456.0,
                "launch_id": "fixture-cli-prove-disabled",
                "started_at": 123450.0,
                "hooked": [
                    {
                        "framework": "smolagents",
                        "surface": "tool_call",
                        "entry_point": "smolagents.tools.Tool.forward",
                        "mode": "observe",
                    }
                ],
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AGENTICDOME_CANARY", "off")
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)
    monkeypatch.setattr(
        canary,
        "AgenticDomeClient",
        lambda **kwargs: (_ for _ in ()).throw(AssertionError("client should not be created")),
    )

    assert main(["--path", str(tmp_path), "prove", "--output", str(output)]) == 0

    cli_result = json.loads(capsys.readouterr().out)
    assert cli_result == {
        "schema": canary.CANARY_SCHEMA,
        "status": "skipped",
        "reason": "disabled",
        "output": str(output),
        "signature_verified": False,
        "claim": "Canary proof was skipped by configuration; no proof was created.",
    }
    assert not output.exists()


def test_cli_prove_resolves_framework_dispatcher_from_hook_status(tmp_path, monkeypatch, capsys):
    from agenticdome_sdk import _hook_status
    from agenticdome_sdk.smolagents import canary_dispatcher

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "cli-smolagents-proof.json"
    canary_path, dispatch = canary_dispatcher()
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 12345,
                "observed_at": 123456.0,
                "launch_id": "fixture-cli-prove",
                "started_at": 123450.0,
                "hooked": [
                    {
                        "framework": "smolagents",
                        "surface": "tool_call",
                        "entry_point": canary_path,
                        "mode": "observe",
                    }
                ],
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    assert callable(dispatch)
    canary.unregister_canary_dispatcher(canary_path)
    try:
        assert main(["--path", str(tmp_path), "prove", "--output", str(output)]) == 0
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert cli_result["signature_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_status["workers"][0])).hexdigest()
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.smolagents"]
    assert written["action_path"]["hook_functions"] == ["_authorize_canary_tool_call"]
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["smolagents", "smolagents"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)

    try:
        main([
            "--path",
            str(tmp_path),
            "prove",
            "--framework-path",
            "agenticdome_sdk.smolagents.unregistered_fixture",
            "--output",
            str(tmp_path / "unregistered-proof.json"),
        ])
    except SystemExit as exc:
        assert "Latest hook status does not report framework path" in str(exc)
    else:
        raise AssertionError("unregistered explicit framework path should fail")


def test_cli_prove_resolves_requested_framework_path_from_later_worker(tmp_path, monkeypatch, capsys):
    from agenticdome_sdk import _hook_status
    from agenticdome_sdk.agno import canary_dispatcher as agno_canary_dispatcher
    from agenticdome_sdk.smolagents import canary_dispatcher as smolagents_canary_dispatcher

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "cli-smolagents-second-worker-proof.json"
    first_worker_path, _first_worker_dispatch = agno_canary_dispatcher()
    canary_path, _dispatch = smolagents_canary_dispatcher()
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 12345,
                "observed_at": 123456.0,
                "launch_id": "fixture-cli-prove-first-worker",
                "started_at": 123450.0,
                "hooked": [
                    {
                        "framework": "agno",
                        "surface": "tool_call",
                        "entry_point": first_worker_path,
                        "canary_framework_path": first_worker_path,
                        "mode": "observe",
                    }
                ],
            },
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 12346,
                "observed_at": 123457.0,
                "launch_id": "fixture-cli-prove-second-worker",
                "started_at": 123451.0,
                "hooked": [
                    {
                        "framework": "smolagents",
                        "surface": "tool_call",
                        "entry_point": canary_path,
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            },
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary.unregister_canary_dispatcher(first_worker_path)
    canary.unregister_canary_dispatcher(canary_path)
    try:
        assert main([
            "--path",
            str(tmp_path),
            "prove",
            "--framework-path",
            canary_path,
            "--output",
            str(output),
        ]) == 0
    finally:
        canary.unregister_canary_dispatcher(first_worker_path)
        canary.unregister_canary_dispatcher(canary_path)

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert cli_result["signature_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_status["workers"][1])).hexdigest()
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.smolagents"]
    assert written["action_path"]["hook_functions"] == ["_authorize_canary_tool_call"]
    assert written["action_path"]["platforms"] == ["smolagents"]
    assert [call["json"]["platform"] for call in calls] == ["smolagents", "smolagents"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_cli_prove_requires_requested_framework_path_in_latest_hook_status(tmp_path, monkeypatch):
    from agenticdome_sdk import _hook_status
    from agenticdome_sdk.agno import canary_dispatcher as agno_canary_dispatcher
    from agenticdome_sdk.smolagents import canary_dispatcher as smolagents_canary_dispatcher

    calls = []
    client = _fixture_client(calls)
    first_worker_path, _first_worker_dispatch = agno_canary_dispatcher()
    stale_path, stale_dispatch = smolagents_canary_dispatcher()
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 12345,
                "observed_at": 123456.0,
                "launch_id": "fixture-cli-prove-current-worker",
                "started_at": 123450.0,
                "hooked": [
                    {
                        "framework": "agno",
                        "surface": "tool_call",
                        "entry_point": first_worker_path,
                        "canary_framework_path": first_worker_path,
                        "mode": "observe",
                    }
                ],
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary.unregister_canary_dispatcher(stale_path)
    canary.register_canary_dispatcher(stale_path, stale_dispatch)
    try:
        try:
            main([
                "--path",
                str(tmp_path),
                "prove",
                "--framework-path",
                stale_path,
                "--output",
                str(tmp_path / "stale-dispatcher-proof.json"),
            ])
        except SystemExit as exc:
            assert "Latest hook status does not report framework path" in str(exc)
            assert stale_path in str(exc)
        else:
            raise AssertionError("explicit proof must require hook-status evidence for the requested framework path")
    finally:
        canary.unregister_canary_dispatcher(stale_path)

    assert calls == []
    assert not (tmp_path / "stale-dispatcher-proof.json").exists()


def test_agno_canary_dispatcher_uses_firewall_authorize_tool_path(tmp_path, monkeypatch):
    from agenticdome_sdk.agno import canary_dispatcher

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "agno-firewall-proof.json"

    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_REPORT_INCIDENTS", "false")
    monkeypatch.setenv("AGENTICDOME_AGNO_AUDIT_LOGGING", "false")
    monkeypatch.setenv("AGENTICDOME_AGNO_OTEL_ENABLED", "false")

    canary_path, dispatch = canary_dispatcher()

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path=canary_path,
        framework_dispatch=dispatch,
        output=output,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )
    written = json.loads(output.read_text(encoding="utf-8"))

    assert proof["status"] == "passed"
    assert proof["framework_path"] == "agenticdome_sdk.agno.AgenticDomeAgnoFirewall.authorize_tool_call"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == proof["framework_path"]
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.agno"]
    assert "_client_call" in written["action_path"]["hook_functions"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["agno"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["agno", "agno"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agno_tool_call",
        "agno_tool_call",
    ]
    assert [call["json"].get("request_purpose") for call in calls] == [None, None]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_startup_canary_selects_agno_dispatcher_from_hook_report(tmp_path, monkeypatch):
    from agenticdome_sdk.agno import canary_dispatcher

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "startup-agno-proof.json"
    canary_path, dispatch = canary_dispatcher()
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-agno-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "agno",
                "surface": "tool_call",
                "entry_point": canary_path,
                "mode": "observe",
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_REPORT_INCIDENTS", "false")
    monkeypatch.setenv("AGENTICDOME_AGNO_AUDIT_LOGGING", "false")
    monkeypatch.setenv("AGENTICDOME_AGNO_OTEL_ENABLED", "false")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)
    canary.register_canary_dispatcher(canary_path, dispatch)
    try:
        proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["policy_mutation"] == "none"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.agno"]
    assert "_client_call" in written["action_path"]["hook_functions"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["agno"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["agno", "agno"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agno_tool_call",
        "agno_tool_call",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_startup_canary_loads_agno_auto_dispatcher_from_hook_report_without_registration(tmp_path, monkeypatch):
    from agenticdome_sdk import _auto_agno

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "startup-agno-auto-unregistered-proof.json"
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_REPORT_INCIDENTS", "false")
    monkeypatch.setenv("AGENTICDOME_AGNO_AUDIT_LOGGING", "false")
    monkeypatch.setenv("AGENTICDOME_AGNO_OTEL_ENABLED", "false")
    canary_path, _dispatch = _auto_agno.canary_dispatcher()
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-agno-auto-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "agno",
                "surface": "tool_call",
                "entry_point": "Agent.tool_hooks",
                "canary_framework_path": canary_path,
                "mode": "observe",
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)
    proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.agno"]
    assert "_client_call" in written["action_path"]["hook_functions"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["agno"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["agno", "agno"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agno_tool_call",
        "agno_tool_call",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_agno_auto_canary_dispatcher_uses_patched_agent_tool_hooks(tmp_path, monkeypatch):
    from agenticdome_sdk import _auto_agno

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "agno-auto-proof.json"

    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_REPORT_INCIDENTS", "false")
    monkeypatch.setenv("AGENTICDOME_AGNO_AUDIT_LOGGING", "false")
    monkeypatch.setenv("AGENTICDOME_AGNO_OTEL_ENABLED", "false")

    canary_path, dispatch = _auto_agno.canary_dispatcher()

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path=canary_path,
        framework_dispatch=dispatch,
        output=output,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )
    written = json.loads(output.read_text(encoding="utf-8"))

    assert proof["status"] == "passed"
    assert canary_path == "agno.agent.agent.Agent.tool_hooks"
    assert proof["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.agno"]
    assert "_client_call" in written["action_path"]["hook_functions"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["agno"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["agno", "agno"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agno_tool_call",
        "agno_tool_call",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_cli_prove_loads_agno_auto_dispatcher_from_hook_status_without_registration(tmp_path, monkeypatch, capsys):
    from agenticdome_sdk import _hook_status
    from agenticdome_sdk import _auto_agno

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "cli-agno-auto-proof.json"

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_REPORT_INCIDENTS", "false")
    monkeypatch.setenv("AGENTICDOME_AGNO_AUDIT_LOGGING", "false")
    monkeypatch.setenv("AGENTICDOME_AGNO_OTEL_ENABLED", "false")
    canary_path, _dispatch = _auto_agno.canary_dispatcher()
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 12345,
                "observed_at": 123456.0,
                "launch_id": "fixture-cli-agno-auto",
                "started_at": 123450.0,
                "hooked": [
                    {
                        "framework": "agno",
                        "surface": "tool_call",
                        "entry_point": "Agent.tool_hooks",
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            }
        ],
    }
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)
    canary.unregister_canary_dispatcher(canary_path)
    try:
        assert main([
            "--path",
            str(tmp_path),
            "prove",
            "--framework-path",
            canary_path,
            "--output",
            str(output),
        ]) == 0
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert cli_result["signature_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_status["workers"][0])).hexdigest()
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.agno"]
    assert "_client_call" in written["action_path"]["hook_functions"]
    assert written["action_path"]["platforms"] == ["agno"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_claude_canary_dispatcher_uses_firewall_authorize_tool_path(tmp_path):
    from agenticdome_sdk.claude import canary_dispatcher

    calls = []
    client = _fixture_client(calls)
    canary_path, dispatch = canary_dispatcher()

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path=canary_path,
        framework_dispatch=dispatch,
        workload_uuid="55555555-5555-4555-8555-555555555555",
    )

    assert proof["status"] == "passed"
    assert proof["framework_path"] == "agenticdome_sdk.claude.AgenticDomeClaudeFirewall.authorize_direct_tool_call"
    assert verify_canary_proof(proof) is True
    assert proof["action_path"]["hook_modules"] == ["agenticdome_sdk.claude"]
    assert proof["action_path"]["hook_functions"] == ["dispatch"]
    assert proof["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert proof["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert proof["action_path"]["directions"] == ["output"]
    assert proof["action_path"]["platforms"] == ["claude_agent_sdk"]
    assert proof["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert proof["action_path"]["sdk_decision_path"] is True
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert proof["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert proof["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert proof["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["claude_agent_sdk", "claude_agent_sdk"]
    assert [call["json"]["tool_platform"] for call in calls] == ["claude_agent_sdk", "claude_agent_sdk"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "claude_agent_sdk_tool_call",
        "claude_agent_sdk_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [
        "55555555-5555-4555-8555-555555555555",
        "55555555-5555-4555-8555-555555555555",
    ]
    assert all((call["json"]["policy_context"] or {})["agenticdome_canary"] is True for call in calls)
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)
    assert "currency" not in json.dumps(proof)


def test_startup_canary_selects_claude_dispatcher_from_hook_report(tmp_path, monkeypatch):
    from agenticdome_sdk.claude import canary_dispatcher

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "startup-claude-proof.json"
    canary_path, dispatch = canary_dispatcher()
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-claude-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "claude_agent_sdk",
                "surface": "tool_call",
                "entry_point": canary_path,
                "mode": "observe",
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)
    canary.register_canary_dispatcher(canary_path, dispatch)
    try:
        proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["policy_mutation"] == "none"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.claude"]
    assert written["action_path"]["hook_functions"] == ["dispatch"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["claude_agent_sdk"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["claude_agent_sdk", "claude_agent_sdk"]
    assert [call["json"]["tool_platform"] for call in calls] == ["claude_agent_sdk", "claude_agent_sdk"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "claude_agent_sdk_tool_call",
        "claude_agent_sdk_tool_call",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_autogen_canary_dispatcher_uses_firewall_authorize_tool_path(tmp_path):
    from agenticdome_sdk.autogen import canary_dispatcher

    calls = []
    client = _fixture_client(calls)
    canary_path, dispatch = canary_dispatcher()

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path=canary_path,
        framework_dispatch=dispatch,
        workload_uuid="66666666-6666-4666-8666-666666666666",
    )

    assert proof["status"] == "passed"
    assert proof["framework_path"] == "agenticdome_sdk.autogen.AgenticDomeAutoGenFirewall.authorize_direct_tool_call"
    assert verify_canary_proof(proof) is True
    assert proof["action_path"]["hook_modules"] == ["agenticdome_sdk.autogen"]
    assert proof["action_path"]["hook_functions"] == ["dispatch"]
    assert proof["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert proof["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert proof["action_path"]["directions"] == ["output"]
    assert proof["action_path"]["platforms"] == ["autogen"]
    assert proof["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert proof["action_path"]["sdk_decision_path"] is True
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert proof["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert proof["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert proof["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["autogen", "autogen"]
    assert [call["json"]["tool_platform"] for call in calls] == ["autogen", "autogen"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "autogen_tool_call",
        "autogen_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [
        "66666666-6666-4666-8666-666666666666",
        "66666666-6666-4666-8666-666666666666",
    ]
    assert all((call["json"]["policy_context"] or {})["agenticdome_canary"] is True for call in calls)
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)
    assert "currency" not in json.dumps(proof)


def test_startup_canary_selects_autogen_dispatcher_from_hook_report(tmp_path, monkeypatch):
    from agenticdome_sdk.autogen import canary_dispatcher

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "startup-autogen-proof.json"
    canary_path, dispatch = canary_dispatcher()
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-autogen-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "autogen",
                "surface": "tool_call",
                "entry_point": canary_path,
                "mode": "observe",
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)
    canary.register_canary_dispatcher(canary_path, dispatch)
    try:
        proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["policy_mutation"] == "none"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.autogen"]
    assert written["action_path"]["hook_functions"] == ["dispatch"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["autogen"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["autogen", "autogen"]
    assert [call["json"]["tool_platform"] for call in calls] == ["autogen", "autogen"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "autogen_tool_call",
        "autogen_tool_call",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_canary_proof_written_private_and_tamper_fails(tmp_path):
    calls = []
    output = tmp_path / ".agenticdome" / "canary-proof.json"
    proof = run_first_block_canary(tmp_path, client=_fixture_client(calls), output=output, workload_uuid=FIXTURE_WORKLOAD_UUID)

    assert output.exists()
    assert output.stat().st_mode & 0o777 == 0o600
    written = json.loads(output.read_text(encoding="utf-8"))
    assert written["proof_sha256"] == proof["proof_sha256"]
    assert verify_canary_proof(written) is True

    tampered = dict(written)
    tampered["decision_ids"] = ["dec-blocked", "dec-other"]
    assert verify_canary_proof(tampered) is False

    tampered = json.loads(json.dumps(written))
    tampered["action_path"]["hook_modules"] = ["agenticdome_sdk.client"]
    tampered["signature"] = written["signature"]
    assert verify_canary_proof(tampered) is False

    tampered = json.loads(json.dumps(written))
    tampered["action_path"]["canary_policy_markers"][0]["exclude_from_siem_stream"] = False
    tampered["signature"] = written["signature"]
    assert verify_canary_proof(tampered) is False

    tampered = json.loads(json.dumps(written))
    tampered["action_path"]["canary_case_sequence"] = ["allowed", "blocked"]
    tampered["signature"] = written["signature"]
    assert verify_canary_proof(tampered) is False

    tampered = json.loads(json.dumps(written))
    tampered["action_path"]["request_paths"] = ["/tools/execution/resolve"]
    tampered["signature"] = written["signature"]
    assert verify_canary_proof(tampered) is False


def _resign_canary_proof(root, proof):
    private_pem, public_pem = ensure_attestation_key(root / ".agenticdome")
    claims = {
        key: value
        for key, value in proof.items()
        if key not in {"signature", "public_key_pem", "proof_sha256"}
    }
    signed = {**claims, "signature": sign_claims(claims, private_pem), "public_key_pem": public_pem}
    signed["proof_sha256"] = hashlib.sha256(
        canonical_json({key: value for key, value in signed.items() if key != "proof_sha256"})
    ).hexdigest()
    return signed


def test_canary_verify_rejects_duplicate_decision_ids_even_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    duplicate = json.loads(json.dumps(proof))
    duplicate["decision_ids"] = ["dec-same", "dec-same"]
    duplicate["action_path"]["decision_ids"] = ["dec-same", "dec-same"]
    duplicate = _resign_canary_proof(tmp_path, duplicate)

    assert duplicate["status"] == "passed"
    assert verify_canary_proof(duplicate) is False


def test_canary_verify_rejects_action_path_decision_id_mismatch_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    mismatch = json.loads(json.dumps(proof))
    mismatch["action_path"]["decision_ids"] = ["dec-allowed", "dec-blocked"]
    mismatch = _resign_canary_proof(tmp_path, mismatch)

    assert mismatch["status"] == "passed"
    assert verify_canary_proof(mismatch) is False


def test_canary_verify_rejects_unbound_run_evidence_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    different_run_hash = "a" * 64

    mismatched_marker = json.loads(json.dumps(proof))
    mismatched_marker["action_path"]["canary_policy_markers"][1]["canary_run_id_sha256"] = different_run_hash
    mismatched_marker["action_path_events"][2]["canary_policy"]["canary_run_id_sha256"] = different_run_hash
    mismatched_marker["action_path"] = canary._summarize_action_events(mismatched_marker["action_path_events"])
    mismatched_marker["status"] = "passed"
    mismatched_marker["reasons"] = []
    mismatched_marker = _resign_canary_proof(tmp_path, mismatched_marker)

    missing_handler_binding = json.loads(json.dumps(proof))
    missing_handler_binding["action_path_events"][3].pop("canary_run_id_sha256")
    missing_handler_binding["action_path"] = canary._summarize_action_events(missing_handler_binding["action_path_events"])
    missing_handler_binding["status"] = "passed"
    missing_handler_binding["reasons"] = []
    missing_handler_binding = _resign_canary_proof(tmp_path, missing_handler_binding)

    assert proof["status"] == "passed"
    assert proof["action_path"]["canary_run_bound"] is True
    assert mismatched_marker["status"] == "passed"
    assert missing_handler_binding["status"] == "passed"
    assert verify_canary_proof(mismatched_marker) is False
    assert verify_canary_proof(missing_handler_binding) is False


def test_canary_verify_rejects_runtime_rule_run_mismatch_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    different_run_hash = "b" * 64
    mismatched_runtime_rule = json.loads(json.dumps(proof))
    for event in mismatched_runtime_rule["action_path_events"]:
        if event.get("kind") == "policy_decision":
            event["runtime_canary_rule"]["canary_run_id_sha256"] = different_run_hash
    mismatched_runtime_rule["action_path"] = canary._summarize_action_events(
        mismatched_runtime_rule["action_path_events"]
    )
    mismatched_runtime_rule["status"] = "passed"
    mismatched_runtime_rule["reasons"] = []
    mismatched_runtime_rule = _resign_canary_proof(tmp_path, mismatched_runtime_rule)

    assert proof["status"] == "passed"
    assert mismatched_runtime_rule["status"] == "passed"
    assert mismatched_runtime_rule["action_path"]["runtime_rule_run_sha256_sequence"] == [
        different_run_hash,
        different_run_hash,
    ]
    assert mismatched_runtime_rule["action_path"]["runtime_canary_rule_verified"] is False
    assert verify_canary_proof(mismatched_runtime_rule) is False


def test_canary_verify_requires_signed_stage4_metadata_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)

    missing_latency = json.loads(json.dumps(proof))
    missing_latency.pop("total_latency_ms")
    missing_latency = _resign_canary_proof(tmp_path, missing_latency)

    bad_latency = json.loads(json.dumps(proof))
    bad_latency["total_latency_ms"] = -0.001
    bad_latency = _resign_canary_proof(tmp_path, bad_latency)

    missing_sdk_version = json.loads(json.dumps(proof))
    missing_sdk_version["sdk_version"] = ""
    missing_sdk_version = _resign_canary_proof(tmp_path, missing_sdk_version)

    bad_hook_hash = json.loads(json.dumps(proof))
    bad_hook_hash["hook_report_sha256"] = "not-a-sha256"
    bad_hook_hash = _resign_canary_proof(tmp_path, bad_hook_hash)

    bad_session_hash = json.loads(json.dumps(proof))
    bad_session_hash["session_id_sha256"] = "not-a-sha256"
    bad_session_hash = _resign_canary_proof(tmp_path, bad_session_hash)

    infinite_total_latency = json.loads(json.dumps(proof))
    infinite_total_latency["total_latency_ms"] = float("inf")
    infinite_total_latency = _resign_canary_proof(tmp_path, infinite_total_latency)

    infinite_attempt_latency = json.loads(json.dumps(proof))
    infinite_attempt_latency["attempts"][0]["latency_ms"] = float("inf")
    infinite_attempt_latency = _resign_canary_proof(tmp_path, infinite_attempt_latency)

    object_requested_framework_path = json.loads(json.dumps(proof))
    object_requested_framework_path["requested_framework_path"] = {"path": "agenticdome_sdk.auto.protect"}
    object_requested_framework_path = _resign_canary_proof(tmp_path, object_requested_framework_path)

    long_requested_framework_path = json.loads(json.dumps(proof))
    long_requested_framework_path["requested_framework_path"] = "x" * 201
    long_requested_framework_path = _resign_canary_proof(tmp_path, long_requested_framework_path)

    divergent_requested_framework_path = json.loads(json.dumps(proof))
    divergent_requested_framework_path["requested_framework_path"] = "fixture.unregistered.Framework.tool"
    divergent_requested_framework_path = _resign_canary_proof(tmp_path, divergent_requested_framework_path)

    assert proof["status"] == "passed"
    assert len(proof["session_id_sha256"]) == 64
    assert verify_canary_proof(proof) is True
    assert verify_canary_proof(missing_latency) is False
    assert verify_canary_proof(bad_latency) is False
    assert verify_canary_proof(missing_sdk_version) is False
    assert verify_canary_proof(bad_hook_hash) is False
    assert bad_session_hash["status"] == "passed"
    assert bad_session_hash["action_path"]["sdk_action_boundary_verified"] is True
    assert verify_canary_proof(bad_session_hash) is False
    assert infinite_total_latency["status"] == "passed"
    assert infinite_attempt_latency["status"] == "passed"
    assert verify_canary_proof(infinite_total_latency) is False
    assert verify_canary_proof(infinite_attempt_latency) is False
    assert object_requested_framework_path["status"] == "passed"
    assert long_requested_framework_path["status"] == "passed"
    assert divergent_requested_framework_path["status"] == "passed"
    assert verify_canary_proof(object_requested_framework_path) is False
    assert verify_canary_proof(long_requested_framework_path) is False
    assert verify_canary_proof(divergent_requested_framework_path) is False


def test_canary_verify_rejects_passed_proof_with_reasons_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    contradictory = json.loads(json.dumps(proof))
    contradictory["reasons"] = ["Canary decisions did not carry the immutable built-in canary policy markers"]
    contradictory = _resign_canary_proof(tmp_path, contradictory)

    assert proof["status"] == "passed"
    assert proof["reasons"] == []
    assert contradictory["status"] == "passed"
    assert contradictory["action_path"]["sdk_action_boundary_verified"] is True
    assert verify_canary_proof(contradictory) is False


def test_canary_verify_rejects_signed_unsupported_top_level_claims(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    extended = json.loads(json.dumps(proof))
    extended["console_status"] = "Decision path proven"
    extended = _resign_canary_proof(tmp_path, extended)

    assert proof["status"] == "passed"
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert extended["status"] == "passed"
    assert extended["action_path"]["sdk_action_boundary_verified"] is True
    assert verify_canary_proof(extended) is False


def test_canary_verify_rejects_policy_scope_relabel_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)

    relabeled = json.loads(json.dumps(proof))
    relabeled["policy_scope"] = "tenant_policy"
    relabeled = _resign_canary_proof(tmp_path, relabeled)

    missing = json.loads(json.dumps(proof))
    missing.pop("policy_scope")
    missing = _resign_canary_proof(tmp_path, missing)

    assert proof["status"] == "passed"
    assert proof["policy_scope"] == "built_in_canary_tool_only"
    assert verify_canary_proof(proof) is True
    assert relabeled["status"] == "passed"
    assert missing["status"] == "passed"
    assert verify_canary_proof(relabeled) is False
    assert verify_canary_proof(missing) is False


def test_canary_verify_rejects_overbroad_claim_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    overbroad = json.loads(json.dumps(proof))
    overbroad["claim"] = "This proves every customer tool route is protected."
    overbroad = _resign_canary_proof(tmp_path, overbroad)

    assert proof["status"] == "passed"
    assert verify_canary_proof(proof) is True
    assert overbroad["status"] == "passed"
    assert overbroad["action_path"]["sdk_action_boundary_verified"] is True
    assert verify_canary_proof(overbroad) is False


def test_canary_verify_rejects_hook_report_hash_relabel_when_resigned(tmp_path):
    proof = run_first_block_canary(
        tmp_path,
        client=_fixture_client([]),
        hook_report={"schema": "agenticdome.python-hooks.v1", "launch_id": "fixture-hook-report"},
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )

    relabeled = json.loads(json.dumps(proof))
    relabeled["hook_report_sha256"] = "f" * 64

    assert proof["status"] == "passed"
    assert relabeled["hook_report_sha256"] != proof["action_path"]["canary_policy_markers"][0]["hook_report_sha256"]
    assert verify_canary_proof(_resign_canary_proof(tmp_path, relabeled)) is False


def test_canary_verify_requires_signed_tenant_and_agent_identity_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)

    missing_tenant = json.loads(json.dumps(proof))
    missing_tenant.pop("tenant_id")
    missing_tenant = _resign_canary_proof(tmp_path, missing_tenant)

    blank_agent = json.loads(json.dumps(proof))
    blank_agent["agent_id"] = " "
    blank_agent = _resign_canary_proof(tmp_path, blank_agent)

    long_tenant = json.loads(json.dumps(proof))
    long_tenant["tenant_id"] = "t" * 121
    long_tenant = _resign_canary_proof(tmp_path, long_tenant)

    bad_workload = json.loads(json.dumps(proof))
    bad_workload["workload_uuid"] = "fixture\nworkload"
    bad_workload = _resign_canary_proof(tmp_path, bad_workload)

    long_agent = json.loads(json.dumps(proof))
    long_agent["agent_id"] = "a" * 161
    long_agent = _resign_canary_proof(tmp_path, long_agent)

    assert proof["status"] == "passed"
    assert proof["tenant_id"] == "tenant-fixture"
    assert proof["agent_id"] == "agenticdome-canary"
    assert verify_canary_proof(proof) is True
    assert missing_tenant["status"] == "passed"
    assert blank_agent["status"] == "passed"
    assert long_tenant["status"] == "passed"
    assert bad_workload["status"] == "passed"
    assert long_agent["status"] == "passed"
    assert verify_canary_proof(missing_tenant) is False
    assert verify_canary_proof(blank_agent) is False
    assert verify_canary_proof(long_tenant) is False
    assert verify_canary_proof(bad_workload) is False
    assert verify_canary_proof(long_agent) is False


def test_canary_verify_rejects_raw_fixture_material_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)

    raw_args = json.loads(json.dumps(proof))
    raw_args["attempts"][0]["tool_args"] = {"amount": "1000.00", "currency": "USD"}
    raw_args = _resign_canary_proof(tmp_path, raw_args)

    raw_headers = json.loads(json.dumps(proof))
    raw_headers["debug"] = {"headers": {"X-API-Key": "test-only-canary-key"}}
    raw_headers = _resign_canary_proof(tmp_path, raw_headers)

    raw_request = json.loads(json.dumps(proof))
    raw_request["action_path"]["request_shapes"][0]["request_body"] = {
        "tool_args": {"case": "blocked", "amount": "1000.00", "currency": "USD"}
    }
    raw_request = _resign_canary_proof(tmp_path, raw_request)

    raw_aliases = json.loads(json.dumps(proof))
    raw_aliases["debug"] = {
        "requestHeaders": {"X-API-Key": "fixture-redacted"},
        "accessToken": "fixture-redacted",
        "session_id": "canary-raw-session",
    }
    raw_aliases = _resign_canary_proof(tmp_path, raw_aliases)

    assert proof["status"] == "passed"
    assert verify_canary_proof(proof) is True
    assert raw_args["status"] == "passed"
    assert raw_headers["status"] == "passed"
    assert raw_request["status"] == "passed"
    assert raw_aliases["status"] == "passed"
    assert verify_canary_proof(raw_args) is False
    assert verify_canary_proof(raw_headers) is False
    assert verify_canary_proof(raw_request) is False
    assert verify_canary_proof(raw_aliases) is False


def test_canary_verify_rejects_malformed_or_future_observed_at_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)

    stale = json.loads(json.dumps(proof))
    stale["observed_at"] = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    stale = _resign_canary_proof(tmp_path, stale)

    future = json.loads(json.dumps(proof))
    future["observed_at"] = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
    future = _resign_canary_proof(tmp_path, future)

    missing_tz = json.loads(json.dumps(proof))
    missing_tz["observed_at"] = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
    missing_tz = _resign_canary_proof(tmp_path, missing_tz)

    assert verify_canary_proof(proof) is True
    assert verify_canary_proof(stale) is True
    assert stale["status"] == "passed"
    assert future["status"] == "passed"
    assert missing_tz["status"] == "passed"
    assert verify_canary_proof(future) is False
    assert verify_canary_proof(missing_tz) is False


def test_canary_verify_rejects_metrics_exclusion_tamper_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    tampered = json.loads(json.dumps(proof))
    tampered["metrics_exclusion"]["siem_stream"] = False
    tampered = _resign_canary_proof(tmp_path, tampered)

    assert tampered["status"] == "passed"
    assert tampered["action_path"]["policy_context_verified"] is True
    assert verify_canary_proof(tampered) is False


def test_canary_verify_rejects_attempt_count_tamper_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    tampered = json.loads(json.dumps(proof))
    tampered["attempts"][0]["observed_handler_calls"] = 1
    tampered = _resign_canary_proof(tmp_path, tampered)

    assert tampered["status"] == "passed"
    assert tampered["action_path"]["handler_assertion_counts"] == [0, 1]
    assert verify_canary_proof(tampered) is False


def test_canary_verify_rejects_attempt_error_tamper_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    tampered = json.loads(json.dumps(proof))
    tampered["attempts"][0]["error"] = None
    tampered["attempts"][1]["handler_result"] = {"status": "inert", "case": "blocked"}
    tampered = _resign_canary_proof(tmp_path, tampered)

    assert tampered["status"] == "passed"
    assert tampered["action_path"]["ordered_handler_evidence"] is True
    assert verify_canary_proof(tampered) is False


def test_canary_verify_rejects_generic_action_path_relabel_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    relabeled = json.loads(json.dumps(proof))
    relabeled["framework_path"] = "fixture.unregistered.Framework.tool"
    relabeled["requested_framework_path"] = None
    relabeled = _resign_canary_proof(tmp_path, relabeled)

    assert relabeled["status"] == "passed"
    assert relabeled["action_path"]["hook_modules"] == ["agenticdome_sdk.generic_python"]
    assert verify_canary_proof(relabeled) is False


def test_canary_verify_rejects_cross_framework_action_path_relabel_when_resigned(tmp_path, monkeypatch):
    from agenticdome_sdk import _auto_aws_bedrock

    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_BEDROCK_AGENT_ID", "fixture-agent")
    fixture_module = ModuleType("botocore.client")
    canary_path, dispatch = _auto_aws_bedrock.canary_dispatcher(fixture_module)
    proof = run_first_block_canary(
        tmp_path,
        client=_fixture_client([]),
        framework_path=canary_path,
        framework_dispatch=dispatch,
        output=tmp_path / "proof.json",
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )
    relabeled = json.loads(json.dumps(proof))
    relabeled["framework_path"] = "agenticdome_sdk.smolagents.AgenticDomeSmolagentsFirewall.authorize_tool_call"
    relabeled = _resign_canary_proof(tmp_path, relabeled)

    assert relabeled["status"] == "passed"
    assert relabeled["action_path"]["hook_modules"] == ["agenticdome_sdk.aws_bedrock"]
    assert verify_canary_proof(relabeled) is False


def test_canary_verify_rejects_native_framework_path_platform_relabel_when_resigned(tmp_path, monkeypatch):
    calls = []
    client = _fixture_client(calls)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    firewall = FrameworkFirewallBase(
        FrameworkFirewallConfig(
            api_base="https://sidecar.example.test",
            api_key="test-only-canary-key",
            tenant_id="tenant-fixture",
            platform="fixture-framework",
            agent_id="fixture-agent",
            retry_attempts=1,
        ),
        client=client,
        token_store=None,
        denied_error=_FixtureFirewallDenied,
        configuration_error=_FixtureFirewallConfigError,
        label="fixture-framework",
        logger=logging.getLogger("fixture-framework-canary-relabel"),
    )

    def fixture_framework_dispatch(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
        del request_purpose
        assert client is firewall.client
        try:
            firewall.authorize_tool_call(
                session_id=session_id,
                agent_id=agent_id,
                tool_name=tool_name,
                tool_args=tool_args,
                text="fixture canary relabel dispatch",
                policy_context=policy_context,
                workload_uuid=workload_uuid,
            )
        except _FixtureFirewallDenied as exc:
            raise AgenticDomeActionDenied(str(exc)) from exc
        return handler()

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path="fixture.framework.firewall.authorize_tool_call",
        framework_dispatch=fixture_framework_dispatch,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )
    relabeled = json.loads(json.dumps(proof))
    relabeled["framework_path"] = "agents.tool._invoke_function_tool_with_metadata"
    relabeled = _resign_canary_proof(tmp_path, relabeled)

    assert proof["status"] == "passed"
    assert verify_canary_proof(proof) is True
    assert relabeled["status"] == "passed"
    assert relabeled["action_path"]["hook_modules"] == ["agenticdome_sdk._framework_firewall"]
    assert relabeled["action_path"]["platforms"] == ["fixture-framework"]
    assert verify_canary_proof(relabeled) is False
    assert [call["json"]["platform"] for call in calls] == ["fixture-framework", "fixture-framework"]
    assert "test-only-canary-key" not in json.dumps(relabeled)
    assert "amount" not in json.dumps(relabeled)


def test_canary_verify_rejects_hook_function_tamper_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    mismatch = json.loads(json.dumps(proof))
    mismatch["action_path"]["hook_functions"] = ["guardrail_validate"]
    mismatch = _resign_canary_proof(tmp_path, mismatch)

    assert mismatch["status"] == "passed"
    assert verify_canary_proof(mismatch) is False


def test_canary_verify_rejects_platform_or_direction_tamper_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)

    relabeled_direction = json.loads(json.dumps(proof))
    relabeled_direction["action_path"]["directions"] = ["input"]
    relabeled_direction = _resign_canary_proof(tmp_path, relabeled_direction)

    assert relabeled_direction["status"] == "passed"
    assert verify_canary_proof(relabeled_direction) is False

    relabeled_outbound = json.loads(json.dumps(proof))
    for event in relabeled_outbound["action_path_events"]:
        if event.get("kind") == "policy_decision":
            event["direction"] = "outbound"
            event["request_shape"]["direction"] = "outbound"
    relabeled_outbound["action_path"] = canary._summarize_action_events(
        relabeled_outbound["action_path_events"]
    )
    relabeled_outbound = _resign_canary_proof(tmp_path, relabeled_outbound)

    assert relabeled_outbound["status"] == "passed"
    assert relabeled_outbound["action_path"]["directions"] == ["outbound"]
    assert relabeled_outbound["action_path"]["request_shape_verified"] is False
    assert verify_canary_proof(relabeled_outbound) is False

    relabeled_platform = json.loads(json.dumps(proof))
    relabeled_platform["action_path"]["platforms"] = ["gateway"]
    relabeled_platform = _resign_canary_proof(tmp_path, relabeled_platform)

    assert relabeled_platform["status"] == "passed"
    assert verify_canary_proof(relabeled_platform) is False


def test_canary_verify_rejects_request_shape_direction_relabel_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    request_relabel = json.loads(json.dumps(proof))
    for event in request_relabel["action_path_events"]:
        if event.get("kind") == "policy_decision":
            event["request_shape"]["direction"] = "outbound"
    request_relabel["action_path"] = canary._summarize_action_events(request_relabel["action_path_events"])
    request_relabel = _resign_canary_proof(tmp_path, request_relabel)

    assert request_relabel["status"] == "passed"
    assert request_relabel["action_path"]["directions"] == ["output"]
    assert request_relabel["action_path"]["request_shapes"][0]["direction"] == "outbound"
    assert request_relabel["action_path"]["request_shape_verified"] is False
    assert verify_canary_proof(request_relabel) is False


def test_canary_verify_rejects_partial_sdk_boundary_markers_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    partial_boundary = json.loads(json.dumps(proof))
    partial_boundary["action_path_events"][2].pop("client_method")
    partial_boundary["action_path_events"][2].pop("request_path")
    partial_boundary["action_path"] = canary._summarize_action_events(partial_boundary["action_path_events"])
    partial_boundary = _resign_canary_proof(tmp_path, partial_boundary)

    assert partial_boundary["status"] == "passed"
    assert partial_boundary["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert partial_boundary["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert partial_boundary["action_path"]["sdk_action_boundary_verified"] is True
    assert partial_boundary["action_path"]["request_shape_verified"] is True
    assert verify_canary_proof(partial_boundary) is False


def test_canary_verify_rejects_request_shape_metrics_exclusion_tamper_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    metrics_tamper = json.loads(json.dumps(proof))
    metrics_tamper["action_path_events"][0]["request_shape"]["canary_exclusions"][
        "exclude_from_siem_stream"
    ] = False
    metrics_tamper["action_path"] = canary._summarize_action_events(metrics_tamper["action_path_events"])
    metrics_tamper = _resign_canary_proof(tmp_path, metrics_tamper)

    assert metrics_tamper["status"] == "passed"
    assert metrics_tamper["action_path"]["request_shape_verified"] is False
    assert verify_canary_proof(metrics_tamper) is False


def test_canary_verify_rejects_paired_request_shape_platform_relabel_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)
    relabeled = json.loads(json.dumps(proof))
    for event in relabeled["action_path_events"]:
        if event.get("kind") == "policy_decision":
            event["platform"] = "gateway"
            event["request_shape"]["platform"] = "gateway"
    relabeled["action_path"] = canary._summarize_action_events(relabeled["action_path_events"])
    relabeled = _resign_canary_proof(tmp_path, relabeled)

    assert relabeled["status"] == "passed"
    assert relabeled["action_path"]["platforms"] == ["gateway"]
    assert relabeled["action_path"]["request_shape_verified"] is True
    assert verify_canary_proof(relabeled) is False


def test_canary_verify_rejects_action_event_tamper_when_resigned(tmp_path):
    proof = run_first_block_canary(tmp_path, client=_fixture_client([]), workload_uuid=FIXTURE_WORKLOAD_UUID)

    summary_mismatch = json.loads(json.dumps(proof))
    summary_mismatch["action_path"]["decision_count"] = 1
    summary_mismatch = _resign_canary_proof(tmp_path, summary_mismatch)

    assert summary_mismatch["status"] == "passed"
    assert verify_canary_proof(summary_mismatch) is False

    event_relabel = json.loads(json.dumps(proof))
    event_relabel["action_path_events"][0]["hook_module"] = "agenticdome_sdk.client"
    event_relabel["action_path"]["hook_modules"] = ["agenticdome_sdk.client"]
    event_relabel["action_path"]["sdk_decision_path"] = False
    event_relabel = _resign_canary_proof(tmp_path, event_relabel)

    assert event_relabel["status"] == "passed"
    assert verify_canary_proof(event_relabel) is False

    certified_but_wrong_function = json.loads(json.dumps(proof))
    certified_but_wrong_function["action_path_events"][0]["hook_function"] = ""
    certified_but_wrong_function["action_path"] = canary._summarize_action_events(
        certified_but_wrong_function["action_path_events"]
    )
    certified_but_wrong_function = _resign_canary_proof(tmp_path, certified_but_wrong_function)

    assert certified_but_wrong_function["status"] == "passed"
    assert verify_canary_proof(certified_but_wrong_function) is False

    event_reorder = json.loads(json.dumps(proof))
    event_reorder["action_path_events"][1], event_reorder["action_path_events"][2] = (
        event_reorder["action_path_events"][2],
        event_reorder["action_path_events"][1],
    )
    event_reorder["action_path"] = canary._summarize_action_events(event_reorder["action_path_events"])
    event_reorder = _resign_canary_proof(tmp_path, event_reorder)

    assert event_reorder["status"] == "passed"
    assert verify_canary_proof(event_reorder) is False

    case_relabel = json.loads(json.dumps(proof))
    case_relabel["action_path_events"][0]["canary_policy"]["canary_case"] = "allowed"
    case_relabel["action_path"] = canary._summarize_action_events(case_relabel["action_path_events"])
    case_relabel = _resign_canary_proof(tmp_path, case_relabel)

    assert case_relabel["status"] == "passed"
    assert verify_canary_proof(case_relabel) is False

    request_relabel = json.loads(json.dumps(proof))
    request_relabel["action_path_events"][0]["request_shape"]["path"] = "/tools/execution/resolve"
    request_relabel["action_path"] = canary._summarize_action_events(request_relabel["action_path_events"])
    request_relabel = _resign_canary_proof(tmp_path, request_relabel)

    assert request_relabel["status"] == "passed"
    assert verify_canary_proof(request_relabel) is False

    request_case_reorder = json.loads(json.dumps(proof))
    request_case_reorder["action_path_events"][0]["request_shape"]["canary_case"] = "allowed"
    request_case_reorder["action_path"] = canary._summarize_action_events(request_case_reorder["action_path_events"])
    request_case_reorder = _resign_canary_proof(tmp_path, request_case_reorder)

    assert request_case_reorder["status"] == "passed"
    assert verify_canary_proof(request_case_reorder) is False


def test_canary_reports_incomplete_when_decision_ids_are_not_distinct(tmp_path):
    client = _fixture_client([])

    def request(*, json=None, **kwargs):
        case = ((json or {}).get("policy_context") or {}).get("canary_case")
        verdict = "ALLOWED" if case == "allowed" else "BLOCKED"
        return _FakeResponse({"result": {"verdict": verdict, "decision_id": "dec-duplicate"}})

    client.session.request = request
    proof = run_first_block_canary(tmp_path, client=client, workload_uuid=FIXTURE_WORKLOAD_UUID)

    assert proof["status"] == "incomplete"
    assert proof["decision_ids"] == ["dec-duplicate", "dec-duplicate"]
    assert any("distinct canary decision IDs" in reason for reason in proof["reasons"])
    assert verify_canary_proof(proof) is False


def test_canary_reports_incomplete_when_allowed_case_is_blocked(tmp_path):
    client = AgenticDomeClient(
        api_base="https://sidecar.example.test",
        api_key="test-only-canary-key",
        tenant_id="tenant-fixture",
        mode="live",
    )
    client.session.request = lambda **kwargs: _FakeResponse(
        {"result": {"verdict": "BLOCKED", "decision_id": "dec-blocked"}}
    )

    proof = run_first_block_canary(tmp_path, client=client, workload_uuid=FIXTURE_WORKLOAD_UUID)

    assert proof["status"] == "incomplete"
    assert verify_canary_proof(proof) is False
    assert any("allowed" in reason.lower() for reason in proof["reasons"])


def test_canary_reports_incomplete_without_workload_uuid(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTICDOME_WORKLOAD_UUID", raising=False)

    proof = run_first_block_canary(tmp_path, client=_fixture_client([]))

    assert proof["status"] == "incomplete"
    assert proof["workload_uuid"] is None
    assert any("workload UUID" in reason for reason in proof["reasons"])
    assert verify_canary_proof(proof) is False


def test_canary_reports_incomplete_without_tenant_identity(tmp_path):
    calls = []
    client = _fixture_client(calls)
    client.tenant_id = ""
    client._effective_tenant_id = lambda tenant_id=None: "tenant-fixture"

    proof = run_first_block_canary(tmp_path, client=client, workload_uuid=FIXTURE_WORKLOAD_UUID)

    assert proof["status"] == "incomplete"
    assert proof["tenant_id"] == ""
    assert proof["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert any("tenant identity" in reason for reason in proof["reasons"])
    assert verify_canary_proof(proof) is False
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)


def test_canary_reports_incomplete_with_unsafe_agent_identity(tmp_path):
    calls = []
    proof = run_first_block_canary(
        tmp_path,
        client=_fixture_client(calls),
        agent_id="fixture agent\nunsafe",
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )

    assert proof["status"] == "incomplete"
    assert proof["tenant_id"] == "tenant-fixture"
    assert proof["agent_id"] == "fixture agent\nunsafe"
    assert any("agent identity" in reason for reason in proof["reasons"])
    assert verify_canary_proof(proof) is False
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["agent_id"] for call in calls] == ["fixture agent\nunsafe", "fixture agent\nunsafe"]
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)


def test_prove_cli_writes_signed_canary_summary(tmp_path, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: _fixture_client(calls))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)

    exit_code = main(["--path", str(tmp_path), "prove"])

    assert exit_code == 0
    summary = json.loads(capsys.readouterr().out)
    output = tmp_path / ".agenticdome" / "canary-proof.json"
    assert summary["status"] == "passed"
    assert summary["signature_verified"] is True
    assert summary["output"] == str(output)
    assert output.exists()
    assert verify_canary_proof(json.loads(output.read_text(encoding="utf-8"))) is True


def test_startup_canary_runs_once_with_live_fixture_config(tmp_path, monkeypatch):
    calls = []
    output = tmp_path / "startup-proof.json"
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: _fixture_client(calls))
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()

    report = {"schema": "agenticdome.python-hooks.v1", "pid": 123, "launch_id": "launch-fixture"}
    proof = maybe_run_startup_canary(tmp_path, hook_report=report)
    repeated = maybe_run_startup_canary(tmp_path, hook_report=report)

    assert proof["status"] == "passed"
    assert proof["framework_path"] == "agenticdome_sdk.auto.protect"
    assert repeated == {"schema": canary.CANARY_SCHEMA, "status": "skipped", "reason": "already_ran"}
    assert output.exists()
    assert verify_canary_proof(json.loads(output.read_text(encoding="utf-8"))) is True
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]


def test_protect_startup_canary_requires_selected_framework_path_in_hook_report(tmp_path, monkeypatch):
    calls = []
    client = _fixture_client(calls)
    path = "fixture.framework.firewall.authorize_tool_call"
    output = tmp_path / "framework-startup-proof.json"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(auto, "_finder", None)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", path)
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(path)
    firewall = FrameworkFirewallBase(
        FrameworkFirewallConfig(
            api_base="https://sidecar.example.test",
            api_key="test-only-canary-key",
            tenant_id="tenant-fixture",
            platform="fixture-framework",
            agent_id="fixture-agent",
            retry_attempts=1,
        ),
        client=client,
        token_store=None,
        denied_error=_FixtureFirewallDenied,
        configuration_error=_FixtureFirewallConfigError,
        label="fixture-framework",
        logger=logging.getLogger("fixture-framework-startup-canary"),
    )

    def fixture_framework_dispatch(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
        assert client is firewall.client
        try:
            firewall.authorize_tool_call(
                session_id=session_id,
                agent_id=agent_id,
                tool_name=tool_name,
                tool_args=tool_args,
                text="fixture startup canary tool dispatch",
                policy_context=policy_context,
                workload_uuid=workload_uuid,
            )
        except _FixtureFirewallDenied as exc:
            raise AgenticDomeActionDenied(str(exc)) from exc
        return handler()

    canary.register_canary_dispatcher(path, fixture_framework_dispatch)
    try:
        report = auto.protect()
    finally:
        canary.unregister_canary_dispatcher(path)

    proof_summary = report["canary_proof"]
    assert proof_summary == {
        "schema": canary.CANARY_SCHEMA,
        "status": "incomplete",
        "reason": "framework_path_not_reported",
        "framework_path": path,
    }
    assert calls == []
    assert not output.exists()


def test_startup_canary_uses_selected_dispatcher_when_hook_report_matches(tmp_path, monkeypatch):
    calls = []
    client = _fixture_client(calls)
    path = "fixture.framework.firewall.authorize_tool_call"
    output = tmp_path / "framework-startup-proof.json"
    hook_report = {
        "schema": "agenticdome.python-hooks.v1",
        "launch_id": "fixture-selected-framework-startup",
        "pid": 12345,
        "hooked": [
            {
                "framework": "fixture",
                "surface": "tool_call",
                "entry_point": path,
                "canary_framework_path": path,
                "mode": "observe",
            }
        ],
    }
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", path)
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(path)
    firewall = FrameworkFirewallBase(
        FrameworkFirewallConfig(
            api_base="https://sidecar.example.test",
            api_key="test-only-canary-key",
            tenant_id="tenant-fixture",
            platform="fixture-framework",
            agent_id="fixture-agent",
            retry_attempts=1,
        ),
        client=client,
        token_store=None,
        denied_error=_FixtureFirewallDenied,
        configuration_error=_FixtureFirewallConfigError,
        label="fixture-framework",
        logger=logging.getLogger("fixture-framework-startup-canary"),
    )

    def fixture_framework_dispatch(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
        assert client is firewall.client
        try:
            firewall.authorize_tool_call(
                session_id=session_id,
                agent_id=agent_id,
                tool_name=tool_name,
                tool_args=tool_args,
                text="fixture startup canary tool dispatch",
                policy_context=policy_context,
                workload_uuid=workload_uuid,
            )
        except _FixtureFirewallDenied as exc:
            raise AgenticDomeActionDenied(str(exc)) from exc
        return handler()

    canary.register_canary_dispatcher(path, fixture_framework_dispatch)
    try:
        result = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    finally:
        canary.unregister_canary_dispatcher(path)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert result["status"] == "passed"
    assert result["framework_path"] == path
    assert result["action_path"]["sdk_decision_path"] is True
    assert result["action_path"]["sdk_action_boundary_verified"] is True
    assert result["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk._framework_firewall"]
    assert written["action_path"]["hook_functions"] == ["_client_call_sync"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["json"]["platform"] for call in calls] == ["fixture-framework", "fixture-framework"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)


def test_startup_canary_selected_path_retry_after_hook_report_match(tmp_path, monkeypatch):
    calls = []
    client = _fixture_client(calls)
    path = "fixture.framework.firewall.authorize_tool_call"
    output = tmp_path / "framework-startup-proof.json"
    missing_report = {
        "schema": "agenticdome.python-hooks.v1",
        "launch_id": "fixture-selected-framework-startup",
        "pid": 12345,
        "hooked": [
            {
                "framework": "other",
                "surface": "tool_call",
                "entry_point": "fixture.other.firewall.authorize_tool_call",
                "canary_framework_path": "fixture.other.firewall.authorize_tool_call",
                "mode": "observe",
            }
        ],
    }
    matching_report = {
        "schema": "agenticdome.python-hooks.v1",
        "launch_id": "fixture-selected-framework-startup",
        "pid": 12345,
        "hooked": [
            {
                "framework": "fixture",
                "surface": "tool_call",
                "entry_point": path,
                "canary_framework_path": path,
                "mode": "observe",
            }
        ],
    }
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", path)
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(path)
    firewall = FrameworkFirewallBase(
        FrameworkFirewallConfig(
            api_base="https://sidecar.example.test",
            api_key="test-only-canary-key",
            tenant_id="tenant-fixture",
            platform="fixture-framework",
            agent_id="fixture-agent",
            retry_attempts=1,
        ),
        client=client,
        token_store=None,
        denied_error=_FixtureFirewallDenied,
        configuration_error=_FixtureFirewallConfigError,
        label="fixture-framework",
        logger=logging.getLogger("fixture-framework-startup-canary-retry"),
    )

    def fixture_framework_dispatch(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
        assert client is firewall.client
        try:
            firewall.authorize_tool_call(
                session_id=session_id,
                agent_id=agent_id,
                tool_name=tool_name,
                tool_args=tool_args,
                text="fixture startup canary retry dispatch",
                policy_context=policy_context,
                workload_uuid=workload_uuid,
            )
        except _FixtureFirewallDenied as exc:
            raise AgenticDomeActionDenied(str(exc)) from exc
        return handler()

    canary.register_canary_dispatcher(path, fixture_framework_dispatch)
    try:
        first = maybe_run_startup_canary(tmp_path, hook_report=missing_report)
        second = maybe_run_startup_canary(tmp_path, hook_report=matching_report)
    finally:
        canary.unregister_canary_dispatcher(path)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert first == {
        "schema": canary.CANARY_SCHEMA,
        "status": "incomplete",
        "reason": "framework_path_not_reported",
        "framework_path": path,
    }
    assert second["status"] == "passed"
    assert second["framework_path"] == path
    assert second["hook_report_sha256"] == hashlib.sha256(canonical_json(matching_report)).hexdigest()
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == path
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(matching_report)).hexdigest()
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk._framework_firewall"]
    assert written["action_path"]["hook_functions"] == ["_client_call_sync"]
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["fixture-framework", "fixture-framework"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)


def test_protect_registers_adapter_canary_dispatcher_for_hooked_tool_surface(tmp_path, monkeypatch):
    calls = []
    client = _fixture_client(calls)
    module_name = "fixture.framework.tool_module"
    adapter_name = "agenticdome_sdk._fixture_auto_canary"
    canary_path = "fixture.framework.tool_module.Tool.run"
    output = tmp_path / "adapter-startup-proof.json"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(auto, "_finder", None)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", canary_path)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)
    firewall = FrameworkFirewallBase(
        FrameworkFirewallConfig(
            api_base="https://sidecar.example.test",
            api_key="test-only-canary-key",
            tenant_id="tenant-fixture",
            platform="fixture-framework",
            agent_id="fixture-agent",
            retry_attempts=1,
        ),
        client=client,
        token_store=None,
        denied_error=_FixtureFirewallDenied,
        configuration_error=_FixtureFirewallConfigError,
        label="fixture-framework",
        logger=logging.getLogger("fixture-auto-canary"),
    )
    target = auto._Target(
        "fixture-framework",
        "fixture-package",
        "Tool.run",
        "._fixture_auto_canary",
    )
    fixture_module = ModuleType(module_name)
    adapter_module = ModuleType(adapter_name)
    attached = []

    def attach(module):
        attached.append(module.__name__)
        return None

    def canary_dispatcher(module, attached_target):
        assert module is fixture_module
        assert attached_target is target

        def dispatch(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
            assert client is firewall.client
            try:
                firewall.authorize_tool_call(
                    session_id=session_id,
                    agent_id=agent_id,
                    tool_name=tool_name,
                    tool_args=tool_args,
                    text="fixture adapter startup canary tool dispatch",
                    policy_context=policy_context,
                    workload_uuid=workload_uuid,
                )
            except _FixtureFirewallDenied as exc:
                raise AgenticDomeActionDenied(str(exc)) from exc
            return handler()

        return canary_path, dispatch

    adapter_module.attach = attach
    adapter_module.canary_dispatcher = canary_dispatcher
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.setitem(sys.modules, adapter_name, adapter_module)
    monkeypatch.setitem(auto._TARGETS, module_name, target)
    monkeypatch.setitem(auto.FRAMEWORK_HOOK_CATALOG, "fixture-framework", {"packages": {"fixture-package": ">=0"}})
    monkeypatch.setattr(auto.importlib.metadata, "version", lambda package: "1.0.0")
    monkeypatch.setattr(auto, "version_satisfies_certification", lambda version, bounds: True)

    try:
        report = auto.protect()
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    proof_summary = report["canary_proof"]
    hooked = [
        item for item in report["hooked"]
        if item["framework"] == "fixture-framework" and item["surface"] == "tool_call"
    ]
    written = json.loads(output.read_text(encoding="utf-8"))
    assert attached == [module_name]
    assert hooked and hooked[0]["canary_framework_path"] == canary_path
    assert proof_summary["status"] == "passed"
    assert proof_summary["framework_path"] == canary_path
    assert proof_summary["action_path"]["sdk_action_boundary_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk._framework_firewall"]
    assert written["action_path"]["hook_functions"] == ["_client_call_sync"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["json"]["platform"] for call in calls] == ["fixture-framework", "fixture-framework"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)


def test_crewai_auto_adapter_canary_dispatcher_uses_patched_tool_hook(tmp_path, monkeypatch):
    from agenticdome_sdk import _auto_crewai

    calls = []
    client = _fixture_client(calls)
    module_name = "crewai.hooks.tool_hooks"
    canary_path = f"{module_name}.run_before_tool_call_hooks"
    output = tmp_path / "crewai-startup-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "def run_before_tool_call_hooks(context):\n"
        "    return False\n\n"
        "def get_before_tool_call_hooks():\n"
        "    return []\n",
        fixture_module.__dict__,
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(auto, "_finder", None)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setattr(_auto_crewai, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", canary_path)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.setattr(auto.importlib.metadata, "version", lambda package: "1.0.0")
    monkeypatch.setattr(auto, "version_satisfies_certification", lambda version, bounds: True)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)

    try:
        report = auto.protect()
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    hooked = [
        item for item in report["hooked"]
        if item["framework"] == "crewai" and item["surface"] == "tool_call"
    ]
    assert getattr(fixture_module.run_before_tool_call_hooks, "__agenticdome_auto__", False) is True
    assert hooked and hooked[0]["canary_framework_path"] == canary_path
    assert report["canary_proof"]["status"] == "passed"
    assert report["canary_proof"]["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk._framework_firewall"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["json"]["platform"] for call in calls] == ["crewai", "crewai"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == ["crewai_tool_call", "crewai_tool_call"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)


def test_startup_canary_selects_crewai_dispatcher_from_hook_report(tmp_path, monkeypatch):
    from agenticdome_sdk import _auto_crewai

    calls = []
    client = _fixture_client(calls)
    module_name = "crewai.hooks.tool_hooks"
    output = tmp_path / "startup-crewai-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "def run_before_tool_call_hooks(context):\n"
        "    return False\n\n"
        "def get_before_tool_call_hooks():\n"
        "    return []\n",
        fixture_module.__dict__,
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    canary._STARTUP_RUNS.clear()

    assert _auto_crewai.attach(fixture_module) is None
    canary_path, dispatch = _auto_crewai.canary_dispatcher(fixture_module)
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-crewai-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "crewai",
                "surface": "tool_call",
                "entry_point": canary_path,
                "mode": "observe",
            }
        ],
    }
    canary.unregister_canary_dispatcher(canary_path)
    canary.register_canary_dispatcher(canary_path, dispatch)
    try:
        proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["policy_mutation"] == "none"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk._framework_firewall"]
    assert written["action_path"]["hook_functions"] == ["_client_call_sync"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["crewai"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["crewai", "crewai"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "crewai_tool_call",
        "crewai_tool_call",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert all(not call["path"].startswith("/execution") for call in calls)
    assert all((call["json"]["policy_context"] or {})["agenticdome_canary"] is True for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_startup_canary_loads_crewai_dispatcher_from_hook_report_without_registration(tmp_path, monkeypatch):
    from agenticdome_sdk import _auto_crewai

    calls = []
    client = _fixture_client(calls)
    module_name = "crewai.hooks.tool_hooks"
    output = tmp_path / "startup-crewai-unregistered-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "def run_before_tool_call_hooks(context):\n"
        "    return False\n\n"
        "def get_before_tool_call_hooks():\n"
        "    return []\n",
        fixture_module.__dict__,
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    canary._STARTUP_RUNS.clear()

    assert _auto_crewai.attach(fixture_module) is None
    canary_path, _dispatch = _auto_crewai.canary_dispatcher(fixture_module)
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-crewai-unregistered-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "crewai",
                "surface": "tool_call",
                "entry_point": canary_path,
                "canary_framework_path": canary_path,
                "mode": "observe",
            }
        ],
    }
    canary.unregister_canary_dispatcher(canary_path)
    proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk._framework_firewall"]
    assert written["action_path"]["hook_functions"] == ["_client_call_sync"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["crewai"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["crewai", "crewai"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "crewai_tool_call",
        "crewai_tool_call",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert all(not call["path"].startswith("/execution") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_cli_prove_loads_crewai_dispatcher_from_hook_status_without_registration(tmp_path, monkeypatch, capsys):
    from agenticdome_sdk import _auto_crewai
    from agenticdome_sdk import _hook_status

    calls = []
    client = _fixture_client(calls)
    module_name = "crewai.hooks.tool_hooks"
    output = tmp_path / "cli-crewai-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "def run_before_tool_call_hooks(context):\n"
        "    return False\n\n"
        "def get_before_tool_call_hooks():\n"
        "    return []\n",
        fixture_module.__dict__,
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)

    assert _auto_crewai.attach(fixture_module) is None
    canary_path, _dispatch = _auto_crewai.canary_dispatcher(fixture_module)
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 12345,
                "observed_at": 123456.0,
                "launch_id": "fixture-cli-crewai-prove",
                "started_at": 123450.0,
                "hooked": [
                    {
                        "framework": "crewai",
                        "surface": "tool_call",
                        "entry_point": "crewai.hooks.tool_hooks.run_before_tool_call_hooks",
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            }
        ],
    }
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)
    canary.unregister_canary_dispatcher(canary_path)

    try:
        assert main([
            "--path",
            str(tmp_path),
            "prove",
            "--framework-path",
            canary_path,
            "--output",
            str(output),
        ]) == 0
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert cli_result["signature_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_status["workers"][0])).hexdigest()
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk._framework_firewall"]
    assert written["action_path"]["hook_functions"] == ["_client_call_sync"]
    assert written["action_path"]["platforms"] == ["crewai"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["json"]["platform"] for call in calls] == ["crewai", "crewai"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "crewai_tool_call",
        "crewai_tool_call",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def _install_openai_tool_fixture(monkeypatch, tool_module):
    runner_module = ModuleType("agents.run_internal.tool_execution")
    runner_module._invoke_function_tool_with_metadata = tool_module._invoke_function_tool_with_metadata
    monkeypatch.setitem(sys.modules, runner_module.__name__, runner_module)
    monkeypatch.setitem(sys.modules, tool_module.__name__, tool_module)


def test_openai_agents_auto_adapter_canary_dispatcher_uses_patched_function_tool(tmp_path, monkeypatch):
    calls = []
    client = _fixture_client(calls)
    module_name = "agents.tool"
    canary_path = f"{module_name}._invoke_function_tool_with_metadata"
    output = tmp_path / "openai-agents-startup-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "from types import SimpleNamespace\n"
        "class FunctionTool(SimpleNamespace):\n"
        "    timeout_seconds = None\n"
        "async def _invoke_function_tool_with_metadata(function_tool, context, arguments):\n"
        "    assert isinstance(function_tool, FunctionTool) and function_tool.timeout_seconds is None\n"
        "    output = await function_tool.on_invoke_tool(context, arguments)\n"
        "    return SimpleNamespace(output=output)\n",
        fixture_module.__dict__,
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(auto, "_finder", None)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", canary_path)
    _install_openai_tool_fixture(monkeypatch, fixture_module)
    monkeypatch.setattr(auto.importlib.metadata, "version", lambda package: "0.26.2")
    monkeypatch.setattr(auto, "version_satisfies_certification", lambda version, bounds: True)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)

    try:
        report = auto.protect()
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    hooked = [
        item for item in report["hooked"]
        if item["framework"] == "openai-agents" and item["surface"] == "tool_call"
    ]
    assert getattr(fixture_module._invoke_function_tool_with_metadata, "__agenticdome_auto__", False) is True
    assert hooked and hooked[0]["canary_framework_path"] == canary_path
    assert report["canary_proof"]["status"] == "passed"
    assert report["canary_proof"]["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.openai_agents"]
    assert written["action_path"]["hook_functions"] == ["_client_call"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["json"]["platform"] for call in calls] == ["openai_agents_sdk", "openai_agents_sdk"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "openai_agents_tool_call",
        "openai_agents_tool_call",
    ]
    assert [call["json"].get("request_purpose") for call in calls] == [None, None]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)


def test_startup_canary_selects_openai_agents_dispatcher_from_hook_report(tmp_path, monkeypatch):
    from agenticdome_sdk import _auto_openai_agents

    calls = []
    client = _fixture_client(calls)
    module_name = "agents.tool"
    output = tmp_path / "startup-openai-agents-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "async def _invoke_function_tool_with_metadata(function_tool, context, arguments):\n"
        "    return await function_tool.on_invoke_tool(context, arguments)\n",
        fixture_module.__dict__,
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    _install_openai_tool_fixture(monkeypatch, fixture_module)
    canary._STARTUP_RUNS.clear()

    assert _auto_openai_agents.attach(fixture_module) is None
    canary_path, dispatch = _auto_openai_agents.canary_dispatcher(fixture_module)
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-openai-agents-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "openai_agents_sdk",
                "surface": "tool_call",
                "entry_point": canary_path,
                "mode": "observe",
            }
        ],
    }
    canary.unregister_canary_dispatcher(canary_path)
    canary.register_canary_dispatcher(canary_path, dispatch)
    try:
        proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["policy_mutation"] == "none"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.openai_agents"]
    assert written["action_path"]["hook_functions"] == ["_client_call"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["openai_agents_sdk"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["openai_agents_sdk", "openai_agents_sdk"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "openai_agents_tool_call",
        "openai_agents_tool_call",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_startup_canary_loads_openai_agents_dispatcher_from_hook_report_without_registration(
    tmp_path,
    monkeypatch,
):
    from agenticdome_sdk import _auto_openai_agents

    calls = []
    client = _fixture_client(calls)
    module_name = "agents.tool"
    output = tmp_path / "startup-openai-agents-unregistered-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "async def _invoke_function_tool_with_metadata(function_tool, context, arguments):\n"
        "    return await function_tool.on_invoke_tool(context, arguments)\n",
        fixture_module.__dict__,
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    _install_openai_tool_fixture(monkeypatch, fixture_module)
    canary._STARTUP_RUNS.clear()

    assert _auto_openai_agents.attach(fixture_module) is None
    canary_path, _dispatch = _auto_openai_agents.canary_dispatcher(fixture_module)
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-openai-agents-startup-unregistered",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "openai_agents_sdk",
                "surface": "tool_call",
                "entry_point": canary_path,
                "canary_framework_path": canary_path,
                "mode": "observe",
            }
        ],
    }
    canary.unregister_canary_dispatcher(canary_path)

    proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.openai_agents"]
    assert written["action_path"]["hook_functions"] == ["_client_call"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["openai_agents_sdk"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["openai_agents_sdk", "openai_agents_sdk"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "openai_agents_tool_call",
        "openai_agents_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_langgraph_auto_adapter_canary_dispatcher_uses_patched_tool_node(tmp_path, monkeypatch):
    calls = []
    client = _fixture_client(calls)
    module_name = "langgraph.prebuilt.tool_node"
    canary_path = f"{module_name}.ToolNode.wrap_tool_call"
    output = tmp_path / "langgraph-startup-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class ToolMessage:\n"
        "    def __init__(self, content, name=None, tool_call_id=None, status=None):\n"
        "        self.content = content\n"
        "        self.name = name\n"
        "        self.tool_call_id = tool_call_id\n"
        "        self.status = status\n\n"
        "class Command:\n"
        "    def __init__(self, update=None):\n"
        "        self.update = update or {}\n\n"
        "class ToolCallRequest:\n"
        "    def override(self, **updates):\n"
        "        return self\n\n"
        "class ToolNode:\n"
        "    def __init__(self, tools, *, wrap_tool_call=None, awrap_tool_call=None, messages_key='messages'):\n"
        "        self.tools = tools\n"
        "        self.wrap_tool_call = wrap_tool_call\n"
        "        self.awrap_tool_call = awrap_tool_call\n"
        "        self.messages_key = messages_key\n",
        fixture_module.__dict__,
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(auto, "_finder", None)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_LANGGRAPH_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", canary_path)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.setattr(auto.importlib.metadata, "version", lambda package: "1.2.10")
    monkeypatch.setattr(auto, "version_satisfies_certification", lambda version, bounds: True)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)

    try:
        report = auto.protect()
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    hooked = [
        item for item in report["hooked"]
        if item["framework"] == "langgraph" and item["surface"] == "tool_call"
    ]
    node = fixture_module.ToolNode([])
    assert getattr(fixture_module.ToolNode.__init__, "__agenticdome_auto__", False) is True
    assert callable(getattr(node, "_agenticdome_canary_wrap_tool_call", None))
    assert hooked and hooked[0]["canary_framework_path"] == canary_path
    assert report["canary_proof"]["status"] == "passed"
    assert report["canary_proof"]["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.langgraph"]
    assert written["action_path"]["hook_functions"] == ["_client_call"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["json"]["platform"] for call in calls] == ["langgraph", "langgraph"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "langgraph_tool_call",
        "langgraph_tool_call",
    ]
    assert [call["json"].get("request_purpose") for call in calls] == [None, None]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)


def test_startup_canary_selects_langgraph_dispatcher_from_hook_report(tmp_path, monkeypatch):
    calls = []
    client = _fixture_client(calls)
    module_name = "langgraph.prebuilt.tool_node"
    canary_path = f"{module_name}.ToolNode.wrap_tool_call"
    output = tmp_path / "startup-langgraph-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class ToolMessage:\n"
        "    def __init__(self, content, name=None, tool_call_id=None, status=None):\n"
        "        self.content = content\n"
        "        self.name = name\n"
        "        self.tool_call_id = tool_call_id\n"
        "        self.status = status\n\n"
        "class Command:\n"
        "    def __init__(self, update=None):\n"
        "        self.update = update or {}\n\n"
        "class ToolCallRequest:\n"
        "    def override(self, **updates):\n"
        "        return self\n\n"
        "class ToolNode:\n"
        "    def __init__(self, tools, *, wrap_tool_call=None, awrap_tool_call=None, messages_key='messages'):\n"
        "        self.tools = tools\n"
        "        self.wrap_tool_call = wrap_tool_call\n"
        "        self.awrap_tool_call = awrap_tool_call\n"
        "        self.messages_key = messages_key\n",
        fixture_module.__dict__,
    )
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-langgraph-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "langgraph",
                "surface": "tool_call",
                "entry_point": canary_path,
                "mode": "observe",
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_LANGGRAPH_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    from agenticdome_sdk import _auto_langgraph

    canary._STARTUP_RUNS.clear()
    assert _auto_langgraph.attach(fixture_module) is None
    canary.unregister_canary_dispatcher(canary_path)
    canary_path, dispatch = _auto_langgraph.canary_dispatcher(fixture_module)
    canary.register_canary_dispatcher(canary_path, dispatch)
    try:
        proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    node = fixture_module.ToolNode([])
    assert getattr(fixture_module.ToolNode.__init__, "__agenticdome_auto__", False) is True
    assert callable(getattr(node, "_agenticdome_canary_wrap_tool_call", None))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["policy_mutation"] == "none"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.langgraph"]
    assert written["action_path"]["hook_functions"] == ["_client_call"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["langgraph"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["langgraph", "langgraph"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "langgraph_tool_call",
        "langgraph_tool_call",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_startup_canary_loads_langgraph_dispatcher_from_hook_report_without_registration(
    tmp_path,
    monkeypatch,
):
    calls = []
    client = _fixture_client(calls)
    module_name = "langgraph.prebuilt.tool_node"
    canary_path = f"{module_name}.ToolNode.wrap_tool_call"
    output = tmp_path / "startup-langgraph-unregistered-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class ToolMessage:\n"
        "    def __init__(self, content, name=None, tool_call_id=None, status=None):\n"
        "        self.content = content\n"
        "        self.name = name\n"
        "        self.tool_call_id = tool_call_id\n"
        "        self.status = status\n\n"
        "class Command:\n"
        "    def __init__(self, update=None):\n"
        "        self.update = update or {}\n\n"
        "class ToolCallRequest:\n"
        "    def override(self, **updates):\n"
        "        return self\n\n"
        "class ToolNode:\n"
        "    def __init__(self, tools, *, wrap_tool_call=None, awrap_tool_call=None, messages_key='messages'):\n"
        "        self.tools = tools\n"
        "        self.wrap_tool_call = wrap_tool_call\n"
        "        self.awrap_tool_call = awrap_tool_call\n"
        "        self.messages_key = messages_key\n",
        fixture_module.__dict__,
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_LANGGRAPH_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    canary._STARTUP_RUNS.clear()

    from agenticdome_sdk import _auto_langgraph

    assert _auto_langgraph.attach(fixture_module) is None
    canary_path, _dispatch = _auto_langgraph.canary_dispatcher(fixture_module)
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-langgraph-startup-unregistered",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "langgraph",
                "surface": "tool_call",
                "entry_point": canary_path,
                "canary_framework_path": canary_path,
                "mode": "observe",
            }
        ],
    }
    canary.unregister_canary_dispatcher(canary_path)

    proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)

    written = json.loads(output.read_text(encoding="utf-8"))
    node = fixture_module.ToolNode([])
    assert callable(getattr(node, "_agenticdome_canary_wrap_tool_call", None))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.langgraph"]
    assert written["action_path"]["hook_functions"] == ["_client_call"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["langgraph"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["langgraph", "langgraph"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "langgraph_tool_call",
        "langgraph_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_autogen_auto_canary_dispatcher_uses_patched_intervention_path(tmp_path, monkeypatch):
    from agenticdome_sdk import _auto_autogen

    calls = []
    client = _fixture_client(calls)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    canary_path, dispatch = _auto_autogen.canary_dispatcher()

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path=canary_path,
        framework_dispatch=dispatch,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )

    assert proof["status"] == "passed"
    assert proof["framework_path"] == "autogen_core.SingleThreadedAgentRuntime.intervention_handlers"
    assert verify_canary_proof(proof) is True
    assert proof["action_path"]["hook_modules"] == ["agenticdome_sdk._auto_autogen"]
    assert proof["action_path"]["hook_functions"] == ["on_send"]
    assert proof["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert proof["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert proof["action_path"]["directions"] == ["output"]
    assert proof["action_path"]["platforms"] == ["autogen"]
    assert proof["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert proof["action_path"]["policy_context_verified"] is True
    assert proof["action_path"]["sdk_decision_path"] is True
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert proof["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in proof["attempts"]] == [0, 1]
    assert proof["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert proof["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["autogen", "autogen"]
    assert [call["json"]["tool_platform"] for call in calls] == ["autogen_core", "autogen_core"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "autogen_tool_call",
        "autogen_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all((call["json"]["policy_context"] or {})["agenticdome_canary"] is True for call in calls)
    assert "test-only-canary-key" not in json.dumps(proof)
    assert "amount" not in json.dumps(proof)
    assert "currency" not in json.dumps(proof)


def test_cli_prove_loads_autogen_auto_dispatcher_from_hook_status_without_registration(
    tmp_path,
    monkeypatch,
    capsys,
):
    from agenticdome_sdk import _auto_autogen
    from agenticdome_sdk import _hook_status

    calls = []
    client = _fixture_client(calls)
    module_name = "autogen_core"
    output = tmp_path / "cli-autogen-core-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class DefaultInterventionHandler:\n"
        "    pass\n\n"
        "class FunctionCall:\n"
        "    def __init__(self, name, arguments):\n"
        "        self.name = name\n"
        "        self.arguments = arguments\n"
        "    def model_copy(self, *, update):\n"
        "        return FunctionCall(update.get('name', self.name), update.get('arguments', self.arguments))\n\n"
        "class SingleThreadedAgentRuntime:\n"
        "    def __init__(self, *, intervention_handlers=None):\n"
        "        if intervention_handlers is None:\n"
        "            self.intervention_handlers = []\n"
        "        elif isinstance(intervention_handlers, list):\n"
        "            self.intervention_handlers = list(intervention_handlers)\n"
        "        elif isinstance(intervention_handlers, tuple):\n"
        "            self.intervention_handlers = list(intervention_handlers)\n"
        "        else:\n"
        "            self.intervention_handlers = [intervention_handlers]\n",
        fixture_module.__dict__,
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    assert _auto_autogen.attach_tool_call(fixture_module) is None
    canary_path, _dispatch = _auto_autogen.canary_dispatcher(fixture_module)
    canary.unregister_canary_dispatcher(canary_path)
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 23456,
                "observed_at": 123456.0,
                "launch_id": "fixture-cli-autogen-core-prove",
                "started_at": 123450.0,
                "hooked": [
                    {
                        "framework": "autogen",
                        "surface": "tool_call",
                        "entry_point": "SingleThreadedAgentRuntime.intervention_handlers",
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            }
        ],
    }
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)

    assert main(["--path", str(tmp_path), "prove", "--output", str(output)]) == 0

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    runtime = fixture_module.SingleThreadedAgentRuntime()
    assert runtime.intervention_handlers
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert cli_result["signature_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk._auto_autogen"]
    assert written["action_path"]["hook_functions"] == ["on_send"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["autogen"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["autogen", "autogen"]
    assert [call["json"]["tool_platform"] for call in calls] == ["autogen_core", "autogen_core"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "autogen_tool_call",
        "autogen_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_cli_prove_loads_langgraph_dispatcher_from_hook_status_without_registration(tmp_path, monkeypatch, capsys):
    from agenticdome_sdk import _hook_status

    calls = []
    client = _fixture_client(calls)
    module_name = "langgraph.prebuilt.tool_node"
    canary_path = f"{module_name}.ToolNode.wrap_tool_call"
    output = tmp_path / "cli-langgraph-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class ToolMessage:\n"
        "    def __init__(self, content, name=None, tool_call_id=None, status=None):\n"
        "        self.content = content\n"
        "        self.name = name\n"
        "        self.tool_call_id = tool_call_id\n"
        "        self.status = status\n\n"
        "class Command:\n"
        "    def __init__(self, update=None):\n"
        "        self.update = update or {}\n\n"
        "class ToolCallRequest:\n"
        "    def override(self, **updates):\n"
        "        return self\n\n"
        "class ToolNode:\n"
        "    def __init__(self, tools, *, wrap_tool_call=None, awrap_tool_call=None, messages_key='messages'):\n"
        "        self.tools = tools\n"
        "        self.wrap_tool_call = wrap_tool_call\n"
        "        self.awrap_tool_call = awrap_tool_call\n"
        "        self.messages_key = messages_key\n",
        fixture_module.__dict__,
    )
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 23456,
                "observed_at": 123456.0,
                "launch_id": "fixture-cli-langgraph-prove",
                "started_at": 123450.0,
                "hooked": [
                    {
                        "framework": "langgraph",
                        "surface": "tool_call",
                        "entry_point": canary_path,
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_LANGGRAPH_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    from agenticdome_sdk import _auto_langgraph

    assert _auto_langgraph.attach(fixture_module) is None
    canary_path, _dispatch = _auto_langgraph.canary_dispatcher(fixture_module)
    canary.unregister_canary_dispatcher(canary_path)
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)

    assert main(["--path", str(tmp_path), "prove", "--output", str(output)]) == 0

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    node = fixture_module.ToolNode([])
    assert callable(getattr(node, "_agenticdome_canary_wrap_tool_call", None))
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert cli_result["signature_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.langgraph"]
    assert written["action_path"]["hook_functions"] == ["_client_call"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["langgraph"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["langgraph", "langgraph"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "langgraph_tool_call",
        "langgraph_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_cli_prove_loads_openai_agents_dispatcher_from_hook_status_without_registration(tmp_path, monkeypatch, capsys):
    from agenticdome_sdk import _auto_openai_agents
    from agenticdome_sdk import _hook_status

    calls = []
    client = _fixture_client(calls)
    module_name = "agents.tool"
    output = tmp_path / "cli-openai-agents-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "async def _invoke_function_tool_with_metadata(function_tool, context, arguments):\n"
        "    return await function_tool.on_invoke_tool(context, arguments)\n",
        fixture_module.__dict__,
    )
    monkeypatch.chdir(tmp_path)
    _install_openai_tool_fixture(monkeypatch, fixture_module)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)

    assert _auto_openai_agents.attach(fixture_module) is None
    canary_path, _dispatch = _auto_openai_agents.canary_dispatcher(fixture_module)
    canary.unregister_canary_dispatcher(canary_path)
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 23456,
                "observed_at": 123456.0,
                "launch_id": "fixture-cli-openai-agents-prove",
                "started_at": 123450.0,
                "hooked": [
                    {
                        "framework": "openai_agents_sdk",
                        "surface": "tool_call",
                        "entry_point": canary_path,
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            }
        ],
    }
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)

    assert main(["--path", str(tmp_path), "prove", "--output", str(output)]) == 0

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert cli_result["signature_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.openai_agents"]
    assert written["action_path"]["hook_functions"] == ["_client_call"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["openai_agents_sdk"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["openai_agents_sdk", "openai_agents_sdk"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "openai_agents_tool_call",
        "openai_agents_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_cli_prove_without_framework_path_skips_unloadable_worker_and_uses_later_dispatcher(
    tmp_path, monkeypatch, capsys
):
    from agenticdome_sdk import _auto_openai_agents
    from agenticdome_sdk import _hook_status

    calls = []
    client = _fixture_client(calls)
    module_name = "agents.tool"
    output = tmp_path / "cli-later-worker-openai-agents-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "async def _invoke_function_tool_with_metadata(function_tool, context, arguments):\n"
        "    return await function_tool.on_invoke_tool(context, arguments)\n",
        fixture_module.__dict__,
    )
    monkeypatch.chdir(tmp_path)
    _install_openai_tool_fixture(monkeypatch, fixture_module)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)

    assert _auto_openai_agents.attach(fixture_module) is None
    canary_path, _dispatch = _auto_openai_agents.canary_dispatcher(fixture_module)
    canary.unregister_canary_dispatcher(canary_path)
    stale_path = "unknown_fixture.framework.Tool.run"
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 34567,
                "observed_at": 123456.0,
                "launch_id": "fixture-cli-unloadable-worker",
                "started_at": 123450.0,
                "hooked": [
                    {
                        "framework": "unknown_fixture",
                        "surface": "tool_call",
                        "entry_point": stale_path,
                        "canary_framework_path": stale_path,
                        "mode": "observe",
                    }
                ],
            },
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 34568,
                "observed_at": 123457.0,
                "launch_id": "fixture-cli-loadable-openai-agents-worker",
                "started_at": 123451.0,
                "hooked": [
                    {
                        "framework": "openai_agents_sdk",
                        "surface": "tool_call",
                        "entry_point": canary_path,
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            },
        ],
    }
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)

    assert main(["--path", str(tmp_path), "prove", "--output", str(output)]) == 0

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert cli_result["signature_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(
        canonical_json(hook_status["workers"][1])
    ).hexdigest()
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.openai_agents"]
    assert written["action_path"]["hook_functions"] == ["_client_call"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["openai_agents_sdk"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["openai_agents_sdk", "openai_agents_sdk"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "openai_agents_tool_call",
        "openai_agents_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_smolagents_auto_adapter_canary_dispatcher_uses_patched_tool_call(tmp_path, monkeypatch):
    from agenticdome_sdk import _auto_smolagents

    calls = []
    client = _fixture_client(calls)
    module_name = "smolagents.tools"
    canary_path = f"{module_name}.Tool.__call__"
    output = tmp_path / "smolagents-startup-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class Tool:\n"
        "    def __call__(self, *args, sanitize_inputs_outputs=False, **kwargs):\n"
        "        return self.forward(**kwargs)\n",
        fixture_module.__dict__,
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(auto, "_finder", None)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_call")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", canary_path)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.setattr(auto.importlib.metadata, "version", lambda package: "1.0.0")
    monkeypatch.setattr(auto, "version_satisfies_certification", lambda version, bounds: True)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)

    try:
        report = auto.protect()
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    hooked = [
        item for item in report["hooked"]
        if item["framework"] == "smolagents" and item["surface"] == "tool_call"
    ]
    assert getattr(fixture_module.Tool.__call__, "__agenticdome_auto__", False) is True
    assert hooked and hooked[0]["canary_framework_path"] == canary_path
    assert report["canary_proof"]["status"] == "passed"
    assert report["canary_proof"]["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk._framework_firewall"]
    assert written["action_path"]["hook_functions"] == ["_client_call_sync"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["smolagents"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["smolagents", "smolagents"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "smolagents_tool_call",
        "smolagents_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_cli_prove_with_framework_path_skips_unloadable_matching_worker(
    tmp_path, monkeypatch, capsys
):
    from agenticdome_sdk import _auto_openai_agents
    from agenticdome_sdk import _hook_status

    calls = []
    client = _fixture_client(calls)
    module_name = "agents.tool"
    output = tmp_path / "cli-explicit-later-worker-openai-agents-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "async def _invoke_function_tool_with_metadata(function_tool, context, arguments):\n"
        "    return await function_tool.on_invoke_tool(context, arguments)\n",
        fixture_module.__dict__,
    )
    monkeypatch.chdir(tmp_path)
    _install_openai_tool_fixture(monkeypatch, fixture_module)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)

    assert _auto_openai_agents.attach(fixture_module) is None
    canary_path, _dispatch = _auto_openai_agents.canary_dispatcher(fixture_module)
    canary.unregister_canary_dispatcher(canary_path)
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 34569,
                "observed_at": 123456.0,
                "launch_id": "fixture-cli-explicit-unloadable-worker",
                "started_at": 123450.0,
                "hooked": [
                    {
                        "framework": "unknown_fixture",
                        "surface": "tool_call",
                        "entry_point": canary_path,
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            },
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 34570,
                "observed_at": 123457.0,
                "launch_id": "fixture-cli-explicit-loadable-openai-agents-worker",
                "started_at": 123451.0,
                "hooked": [
                    {
                        "framework": "openai_agents_sdk",
                        "surface": "tool_call",
                        "entry_point": canary_path,
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            },
        ],
    }
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)

    assert main([
        "--path",
        str(tmp_path),
        "prove",
        "--framework-path",
        canary_path,
        "--output",
        str(output),
    ]) == 0

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(
        canonical_json(hook_status["workers"][1])
    ).hexdigest()
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.openai_agents"]
    assert written["action_path"]["hook_functions"] == ["_client_call"]
    assert written["action_path"]["platforms"] == ["openai_agents_sdk"]
    assert [call["json"]["platform"] for call in calls] == ["openai_agents_sdk", "openai_agents_sdk"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_cli_prove_loads_smolagents_auto_dispatcher_from_hook_status_without_registration(
    tmp_path, monkeypatch, capsys
):
    from agenticdome_sdk import _auto_smolagents
    from agenticdome_sdk import _hook_status

    calls = []
    client = _fixture_client(calls)
    module_name = "smolagents.tools"
    output = tmp_path / "cli-smolagents-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class Tool:\n"
        "    def __call__(self, *args, sanitize_inputs_outputs=False, **kwargs):\n"
        "        return self.forward(**kwargs)\n",
        fixture_module.__dict__,
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_call")
    monkeypatch.setattr(auto, "_finder", auto._HookFinder())
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)

    assert _auto_smolagents.attach(fixture_module) is None
    canary_path, _dispatch = _auto_smolagents.canary_dispatcher(fixture_module)
    canary.unregister_canary_dispatcher(canary_path)
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 23456,
                "observed_at": 123456.0,
                "launch_id": "fixture-cli-smolagents-prove",
                "started_at": 123450.0,
                "hooked": [
                    {
                        "framework": "smolagents",
                        "surface": "tool_call",
                        "entry_point": canary_path,
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            }
        ],
    }
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)

    assert main(["--path", str(tmp_path), "prove", "--output", str(output)]) == 0

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert cli_result["signature_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk._framework_firewall"]
    assert written["action_path"]["hook_functions"] == ["_client_call_sync"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["smolagents"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["smolagents", "smolagents"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "smolagents_tool_call",
        "smolagents_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_pydanticai_auto_adapter_canary_dispatcher_uses_patched_function_tool(tmp_path, monkeypatch):
    calls = []
    client = _fixture_client(calls)
    module_name = "pydantic_ai"
    function_module_name = "pydantic_ai.toolsets.function"
    canary_path = f"{module_name}.toolsets.function.FunctionToolset.call_tool"
    output = tmp_path / "pydanticai-startup-proof.json"
    pydantic_module = ModuleType(module_name)
    toolsets_module = ModuleType("pydantic_ai.toolsets")
    function_module = ModuleType(function_module_name)
    models_module = ModuleType("pydantic_ai.models")
    core_module = ModuleType("pydantic_core")
    exec(
        "from types import SimpleNamespace\n"
        "class FunctionToolsetTool(SimpleNamespace):\n"
        "    pass\n"
        "class ToolDefinition(SimpleNamespace):\n"
        "    kind = 'function'\n"
        "class FunctionToolset:\n"
        "    async def call_tool(self, name, tool_args, ctx, tool):\n"
        "        assert isinstance(tool, FunctionToolsetTool)\n"
        "        return await tool.call_func(tool_args, ctx)\n",
        function_module.__dict__,
    )
    function_module.FunctionToolset.call_tool.__module__ = function_module_name
    pydantic_module.Agent = type("Agent", (), {})
    pydantic_module.RunContext = type("RunContext", (), {})
    toolsets_module.function = function_module
    pydantic_module.toolsets = toolsets_module
    models_module.ModelResponse = type("ModelResponse", (), {})
    core_module.to_jsonable_python = lambda value: dict(value or {})

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(auto, "_finder", None)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_call")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", canary_path)
    monkeypatch.setitem(sys.modules, module_name, pydantic_module)
    monkeypatch.setitem(sys.modules, "pydantic_ai.toolsets", toolsets_module)
    monkeypatch.setitem(sys.modules, function_module_name, function_module)
    monkeypatch.setitem(sys.modules, "pydantic_ai.models", models_module)
    monkeypatch.setitem(sys.modules, "pydantic_core", core_module)
    monkeypatch.setattr(auto.importlib.metadata, "version", lambda package: "2.31.1")
    monkeypatch.setattr(auto, "version_satisfies_certification", lambda version, bounds: True)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)

    try:
        report = auto.protect()
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    hooked = [
        item for item in report["hooked"]
        if item["framework"] == "pydanticai" and item["surface"] == "tool_call"
    ]
    assert getattr(function_module.FunctionToolset.call_tool, "__agenticdome_auto__", False) is True
    assert hooked and hooked[0]["canary_framework_path"] == canary_path
    assert report["canary_proof"]["status"] == "passed"
    assert report["canary_proof"]["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.pydantic"]
    assert written["action_path"]["hook_functions"] == ["_pre_execute_tool_check"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["json"]["platform"] for call in calls] == ["pydanticai", "pydanticai"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "pydanticai_tool_call",
        "pydanticai_tool_call",
    ]
    assert [call["json"].get("request_purpose") for call in calls] == [None, None]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)


def test_cli_prove_loads_pydanticai_dispatcher_from_hook_status_without_registration(
    tmp_path, monkeypatch, capsys
):
    from agenticdome_sdk import _hook_status

    calls = []
    client = _fixture_client(calls)
    module_name = "pydantic_ai"
    function_module_name = "pydantic_ai.toolsets.function"
    output = tmp_path / "pydanticai-cli-proof.json"
    pydantic_module = ModuleType(module_name)
    toolsets_module = ModuleType("pydantic_ai.toolsets")
    function_module = ModuleType(function_module_name)
    models_module = ModuleType("pydantic_ai.models")
    core_module = ModuleType("pydantic_core")
    exec(
        "class FunctionToolset:\n"
        "    async def call_tool(self, name, tool_args, ctx, tool):\n"
        "        return tool.function()\n",
        function_module.__dict__,
    )
    pydantic_module.__path__ = []
    toolsets_module.__path__ = []
    function_module.FunctionToolset.call_tool.__module__ = function_module_name
    pydantic_module.Agent = type("Agent", (), {})
    pydantic_module.RunContext = type("RunContext", (), {})
    toolsets_module.function = function_module
    pydantic_module.toolsets = toolsets_module
    models_module.ModelResponse = type("ModelResponse", (), {})
    core_module.to_jsonable_python = lambda value: dict(value or {})

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setitem(sys.modules, module_name, pydantic_module)
    monkeypatch.setitem(sys.modules, "pydantic_ai.toolsets", toolsets_module)
    monkeypatch.setitem(sys.modules, function_module_name, function_module)
    monkeypatch.setitem(sys.modules, "pydantic_ai.models", models_module)
    monkeypatch.setitem(sys.modules, "pydantic_core", core_module)

    from agenticdome_sdk import _auto_pydantic

    assert _auto_pydantic.attach(pydantic_module) is None
    canary_path, _dispatch = _auto_pydantic.canary_dispatcher(pydantic_module)
    canary.unregister_canary_dispatcher(canary_path)
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 5151,
                "observed_at": 1700000000.0,
                "hooked": [
                    {
                        "framework": "pydantic_ai",
                        "surface": "tool_call",
                        "entry_point": canary_path,
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            }
        ],
    }
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)

    assert main(["--path", str(tmp_path), "prove", "--output", str(output)]) == 0

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert cli_result["signature_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.pydantic"]
    assert written["action_path"]["hook_functions"] == ["_pre_execute_tool_check"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["pydanticai"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["pydanticai", "pydanticai"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "pydanticai_tool_call",
        "pydanticai_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_startup_canary_loads_pydanticai_dispatcher_from_hook_report_without_registration(
    tmp_path, monkeypatch
):
    calls = []
    client = _fixture_client(calls)
    module_name = "pydantic_ai"
    function_module_name = "pydantic_ai.toolsets.function"
    output = tmp_path / "pydanticai-startup-reconstructed-proof.json"
    pydantic_module = ModuleType(module_name)
    toolsets_module = ModuleType("pydantic_ai.toolsets")
    function_module = ModuleType(function_module_name)
    models_module = ModuleType("pydantic_ai.models")
    core_module = ModuleType("pydantic_core")
    exec(
        "class FunctionToolset:\n"
        "    async def call_tool(self, name, tool_args, ctx, tool):\n"
        "        return tool.function()\n",
        function_module.__dict__,
    )
    pydantic_module.__path__ = []
    toolsets_module.__path__ = []
    function_module.FunctionToolset.call_tool.__module__ = function_module_name
    pydantic_module.Agent = type("Agent", (), {})
    pydantic_module.RunContext = type("RunContext", (), {})
    toolsets_module.function = function_module
    pydantic_module.toolsets = toolsets_module
    models_module.ModelResponse = type("ModelResponse", (), {})
    core_module.to_jsonable_python = lambda value: dict(value or {})

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setitem(sys.modules, module_name, pydantic_module)
    monkeypatch.setitem(sys.modules, "pydantic_ai.toolsets", toolsets_module)
    monkeypatch.setitem(sys.modules, function_module_name, function_module)
    monkeypatch.setitem(sys.modules, "pydantic_ai.models", models_module)
    monkeypatch.setitem(sys.modules, "pydantic_core", core_module)

    from agenticdome_sdk import _auto_pydantic

    assert _auto_pydantic.attach(pydantic_module) is None
    canary_path, _dispatch = _auto_pydantic.canary_dispatcher(pydantic_module)
    hook_report = {
        "schema": "agenticdome.python-hooks.v1",
        "pid": "fixture-pid",
        "launch_id": "fixture-pydanticai-reconstructed-startup",
        "hooked": [
            {
                "framework": "pydantic_ai",
                "surface": "tool_call",
                "entry_point": canary_path,
                "canary_framework_path": canary_path,
                "mode": "observe",
            }
        ],
    }
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)

    proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.pydantic"]
    assert written["action_path"]["hook_functions"] == ["_pre_execute_tool_check"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["pydanticai"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["pydanticai", "pydanticai"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "pydanticai_tool_call",
        "pydanticai_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_mcp_client_auto_adapter_canary_dispatcher_uses_patched_call_tool(tmp_path, monkeypatch):
    calls = []
    client = _fixture_client(calls)
    module_name = "mcp.client.session"
    canary_path = f"{module_name}.ClientSession.call_tool"
    output = tmp_path / "mcp-client-startup-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class ClientSession:\n"
        "    async def call_tool(self, name, arguments=None):\n"
        "        return self._agenticdome_canary_handler()\n",
        fixture_module.__dict__,
    )
    fixture_module.ClientSession.call_tool.__module__ = module_name

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(auto, "_finder", None)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_MCP_HOST_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_call")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.delenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", raising=False)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.setattr(auto.importlib.metadata, "version", lambda package: "1.28.0")
    monkeypatch.setattr(auto, "version_satisfies_certification", lambda version, bounds: True)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)

    try:
        report = auto.protect()
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    hooked = [
        item for item in report["hooked"]
        if item["framework"] == "mcp" and item["surface"] == "tool_call"
    ]
    assert getattr(fixture_module.ClientSession.call_tool, "__agenticdome_auto__", False) is True
    assert hooked and hooked[0]["canary_framework_path"] == canary_path
    assert report["canary_proof"]["status"] == "passed"
    assert report["canary_proof"]["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.mcp_host"]
    assert written["action_path"]["hook_functions"] == ["_mcp_guardrail"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["mcp", "mcp"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["session_id"] for call in calls] == [
        call["json"]["policy_context"]["session_id"] for call in calls
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "mcp_tool_call",
        "mcp_tool_call",
    ]
    assert [call["json"].get("request_purpose") for call in calls] == [None, None]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)


def test_installed_mcp_client_startup_canary_runs_its_local_handler_without_transport(tmp_path, monkeypatch):
    import inspect

    import pytest

    from agenticdome_sdk import mcp_host

    native = pytest.importorskip("mcp.client.session")
    calls = []
    client = _fixture_client(calls)
    canary_path = f"{native.__name__}.ClientSession.call_tool"
    output = tmp_path / "installed-mcp-startup-proof.json"

    async def unexpected_transport(*args, **kwargs):
        pytest.fail("The reserved startup canary reached the native MCP transport.")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(native.ClientSession, "call_tool", inspect.unwrap(native.ClientSession.call_tool))
    monkeypatch.setattr(native.ClientSession, "send_request", unexpected_transport)
    monkeypatch.setattr(mcp_host, "_native_client_attached", False)
    monkeypatch.setattr(auto, "_finder", None)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_MODE", "live")
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_MCP_HOST_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_call")
    monkeypatch.setenv("AGENTICDOME_CANARY", "true")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", canary_path)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)
    try:
        report = auto.protect()
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    proof = json.loads(output.read_text(encoding="utf-8"))
    assert report["canary_proof"]["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert verify_canary_proof(proof) is True
    assert proof["action_path"]["sdk_action_boundary_verified"] is True
    assert [item["observed_handler_calls"] for item in proof["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate"] * 2
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]


def test_startup_canary_loads_mcp_client_dispatcher_from_hook_report_without_registration(
    tmp_path, monkeypatch
):
    from agenticdome_sdk import _auto_mcp

    calls = []
    client = _fixture_client(calls)
    module_name = "mcp.client.session"
    canary_path = f"{module_name}.ClientSession.call_tool"
    output = tmp_path / "startup-mcp-client-unregistered-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class ClientSession:\n"
        "    async def call_tool(self, name, arguments=None):\n"
        "        return self._agenticdome_canary_handler()\n",
        fixture_module.__dict__,
    )
    fixture_module.ClientSession.call_tool.__module__ = module_name

    for package_name in ("mcp", "mcp.client"):
        package = ModuleType(package_name)
        package.__path__ = []
        monkeypatch.setitem(sys.modules, package_name, package)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_MCP_HOST_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_call")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.delenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", raising=False)
    canary._STARTUP_RUNS.clear()

    assert _auto_mcp.attach(fixture_module) is None
    canary_path, _dispatch = _auto_mcp.canary_dispatcher(fixture_module)
    canary.unregister_canary_dispatcher(canary_path)
    hook_report = {
        "schema": "agenticdome.python-hooks.v1",
        "pid": 45680,
        "observed_at": 123459.0,
        "launch_id": "fixture-startup-mcp-client",
        "started_at": 123453.0,
        "hooked": [
            {
                "framework": "mcp",
                "surface": "tool_call",
                "entry_point": canary_path,
                "canary_framework_path": canary_path,
                "mode": "observe",
            }
        ],
    }

    proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.mcp_host"]
    assert written["action_path"]["hook_functions"] == ["_mcp_guardrail"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["mcp"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["mcp", "mcp"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "mcp_tool_call",
        "mcp_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_cli_prove_loads_mcp_client_dispatcher_from_hook_status_without_registration(
    tmp_path, monkeypatch, capsys
):
    from agenticdome_sdk import _auto_mcp
    from agenticdome_sdk import _hook_status

    calls = []
    client = _fixture_client(calls)
    module_name = "mcp.client.session"
    canary_path = f"{module_name}.ClientSession.call_tool"
    output = tmp_path / "mcp-client-cli-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class ClientSession:\n"
        "    async def call_tool(self, name, arguments=None):\n"
        "        return self._agenticdome_canary_handler()\n",
        fixture_module.__dict__,
    )
    fixture_module.ClientSession.call_tool.__module__ = module_name

    for package_name in ("mcp", "mcp.client"):
        package = ModuleType(package_name)
        package.__path__ = []
        monkeypatch.setitem(sys.modules, package_name, package)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_MCP_HOST_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_call")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)

    assert _auto_mcp.attach(fixture_module) is None
    canary_path, _dispatch = _auto_mcp.canary_dispatcher(fixture_module)
    canary.unregister_canary_dispatcher(canary_path)
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 45678,
                "observed_at": 123457.0,
                "launch_id": "fixture-cli-mcp-decoy-prove",
                "started_at": 123451.0,
                "hooked": [
                    {
                        "framework": "mcp",
                        "surface": "tool_call",
                        "entry_point": "mcp.server.fastmcp.tools.base.Tool.run",
                        "canary_framework_path": "mcp.server.fastmcp.tools.base.Tool.run",
                        "mode": "observe",
                    }
                ],
            },
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 45679,
                "observed_at": 123458.0,
                "launch_id": "fixture-cli-mcp-client-prove",
                "started_at": 123452.0,
                "hooked": [
                    {
                        "framework": "mcp",
                        "surface": "tool_call",
                        "entry_point": canary_path,
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            }
        ],
    }
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)

    assert main([
        "--path",
        str(tmp_path),
        "prove",
        "--framework-path",
        canary_path,
        "--output",
        str(output),
    ]) == 0

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert cli_result["signature_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(
        canonical_json(hook_status["workers"][1])
    ).hexdigest()
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.mcp_host"]
    assert written["action_path"]["hook_functions"] == ["_mcp_guardrail"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["mcp"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["mcp", "mcp"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "mcp_tool_call",
        "mcp_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_fastmcp_server_auto_adapter_canary_dispatcher_uses_patched_tool_run(tmp_path, monkeypatch):
    calls = []
    client = _fixture_client(calls)
    module_name = "mcp.server.fastmcp.tools.base"
    canary_path = f"{module_name}.Tool.run"
    output = tmp_path / "fastmcp-server-startup-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class _Metadata:\n"
        "    async def call_fn_with_arg_validation(self, fn, is_async, arguments, context):\n"
        "        value = fn(**dict(arguments or {}))\n"
        "        if hasattr(value, '__await__'):\n"
        "            return await value\n"
        "        return value\n"
        "    def convert_result(self, result):\n"
        "        return result\n\n"
        "class Tool:\n"
        "    def __init__(self, fn=None, name='fixture_tool', description='', parameters=None, fn_metadata=None, is_async=False, context_kwarg=None):\n"
        "        self.fn = fn\n"
        "        self.name = name\n"
        "        self.description = description\n"
        "        self.parameters = parameters or {}\n"
        "        self.fn_metadata = fn_metadata or _Metadata()\n"
        "        self.is_async = is_async\n"
        "        self.context_kwarg = context_kwarg\n"
        "    def model_copy(self, *, update=None):\n"
        "        copied = Tool(self.fn, self.name, self.description, self.parameters, self.fn_metadata, self.is_async, self.context_kwarg)\n"
        "        for key, value in dict(update or {}).items():\n"
        "            setattr(copied, key, value)\n"
        "        return copied\n"
        "    async def run(self, arguments, context=None, convert_result=False):\n"
        "        result = await self.fn_metadata.call_fn_with_arg_validation(self.fn, self.is_async, arguments, context)\n"
        "        return self.fn_metadata.convert_result(result) if convert_result else result\n",
        fixture_module.__dict__,
    )
    fixture_module.Tool.run.__module__ = module_name

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(auto, "_finder", None)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_MCP_HOST_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_call")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", canary_path)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.setattr(auto.importlib.metadata, "version", lambda package: "1.28.0")
    monkeypatch.setattr(auto, "version_satisfies_certification", lambda version, bounds: True)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)

    try:
        report = auto.protect()
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    hooked = [
        item for item in report["hooked"]
        if item["framework"] == "mcp"
        and item["surface"] == "tool_call"
        and item.get("canary_framework_path") == canary_path
    ]
    assert getattr(fixture_module.Tool.run, "__agenticdome_auto__", False) is True
    assert hooked and hooked[0]["canary_framework_path"] == canary_path
    assert report["canary_proof"]["status"] == "passed"
    assert report["canary_proof"]["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.mcp_host"]
    assert written["action_path"]["hook_functions"] == ["_mcp_guardrail"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["mcp", "mcp"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "fastmcp_tool_call",
        "fastmcp_tool_call",
    ]
    assert [call["json"].get("request_purpose") for call in calls] == [None, None]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)


def test_startup_canary_loads_fastmcp_dispatcher_from_hook_report_without_registration(
    tmp_path, monkeypatch
):
    from agenticdome_sdk import _auto_fastmcp

    calls = []
    client = _fixture_client(calls)
    module_name = "mcp.server.fastmcp.tools.base"
    canary_path = f"{module_name}.Tool.run"
    output = tmp_path / "startup-fastmcp-unregistered-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class _Metadata:\n"
        "    async def call_fn_with_arg_validation(self, fn, is_async, arguments, context):\n"
        "        value = fn(**dict(arguments or {}))\n"
        "        if hasattr(value, '__await__'):\n"
        "            return await value\n"
        "        return value\n"
        "    def convert_result(self, result):\n"
        "        return result\n\n"
        "class Tool:\n"
        "    def __init__(self, fn=None, name='fixture_tool', description='', parameters=None, fn_metadata=None, is_async=False, context_kwarg=None):\n"
        "        self.fn = fn\n"
        "        self.name = name\n"
        "        self.description = description\n"
        "        self.parameters = parameters or {}\n"
        "        self.fn_metadata = fn_metadata or _Metadata()\n"
        "        self.is_async = is_async\n"
        "        self.context_kwarg = context_kwarg\n"
        "    def model_copy(self, *, update=None):\n"
        "        copied = Tool(self.fn, self.name, self.description, self.parameters, self.fn_metadata, self.is_async, self.context_kwarg)\n"
        "        for key, value in dict(update or {}).items():\n"
        "            setattr(copied, key, value)\n"
        "        return copied\n"
        "    async def run(self, arguments, context=None, convert_result=False):\n"
        "        result = await self.fn_metadata.call_fn_with_arg_validation(self.fn, self.is_async, arguments, context)\n"
        "        return self.fn_metadata.convert_result(result) if convert_result else result\n",
        fixture_module.__dict__,
    )
    fixture_module.Tool.run.__module__ = module_name

    for package_name in ("mcp", "mcp.server", "mcp.server.fastmcp", "mcp.server.fastmcp.tools"):
        package = ModuleType(package_name)
        package.__path__ = []
        monkeypatch.setitem(sys.modules, package_name, package)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_MCP_HOST_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_call")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.delenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", raising=False)
    canary._STARTUP_RUNS.clear()

    assert _auto_fastmcp.attach(fixture_module) is None
    canary_path, _dispatch = _auto_fastmcp.canary_dispatcher(fixture_module)
    canary.unregister_canary_dispatcher(canary_path)
    hook_report = {
        "schema": "agenticdome.python-hooks.v1",
        "pid": 55678,
        "observed_at": 123456.0,
        "launch_id": "fixture-startup-fastmcp-prove",
        "started_at": 123450.0,
        "hooked": [
            {
                "framework": "mcp",
                "surface": "tool_call",
                "entry_point": canary_path,
                "canary_framework_path": canary_path,
                "mode": "observe",
            }
        ],
    }

    proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.mcp_host"]
    assert written["action_path"]["hook_functions"] == ["_mcp_guardrail"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["mcp"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["mcp", "mcp"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "fastmcp_tool_call",
        "fastmcp_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_cli_prove_loads_fastmcp_dispatcher_from_mcp_hook_status_without_registration(
    tmp_path, monkeypatch, capsys
):
    from agenticdome_sdk import _auto_fastmcp
    from agenticdome_sdk import _hook_status

    calls = []
    client = _fixture_client(calls)
    module_name = "mcp.server.fastmcp.tools.base"
    canary_path = f"{module_name}.Tool.run"
    output = tmp_path / "fastmcp-cli-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class _Metadata:\n"
        "    async def call_fn_with_arg_validation(self, fn, is_async, arguments, context):\n"
        "        value = fn(**dict(arguments or {}))\n"
        "        if hasattr(value, '__await__'):\n"
        "            return await value\n"
        "        return value\n"
        "    def convert_result(self, result):\n"
        "        return result\n\n"
        "class Tool:\n"
        "    def __init__(self, fn=None, name='fixture_tool', description='', parameters=None, fn_metadata=None, is_async=False, context_kwarg=None):\n"
        "        self.fn = fn\n"
        "        self.name = name\n"
        "        self.description = description\n"
        "        self.parameters = parameters or {}\n"
        "        self.fn_metadata = fn_metadata or _Metadata()\n"
        "        self.is_async = is_async\n"
        "        self.context_kwarg = context_kwarg\n"
        "    def model_copy(self, *, update=None):\n"
        "        copied = Tool(self.fn, self.name, self.description, self.parameters, self.fn_metadata, self.is_async, self.context_kwarg)\n"
        "        for key, value in dict(update or {}).items():\n"
        "            setattr(copied, key, value)\n"
        "        return copied\n"
        "    async def run(self, arguments, context=None, convert_result=False):\n"
        "        result = await self.fn_metadata.call_fn_with_arg_validation(self.fn, self.is_async, arguments, context)\n"
        "        return self.fn_metadata.convert_result(result) if convert_result else result\n",
        fixture_module.__dict__,
    )
    fixture_module.Tool.run.__module__ = module_name

    package_names = [
        "mcp",
        "mcp.server",
        "mcp.server.fastmcp",
        "mcp.server.fastmcp.tools",
    ]
    for package_name in package_names:
        package = ModuleType(package_name)
        package.__path__ = []
        monkeypatch.setitem(sys.modules, package_name, package)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_MCP_HOST_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_call")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)

    assert _auto_fastmcp.attach(fixture_module) is None
    canary_path, _dispatch = _auto_fastmcp.canary_dispatcher(fixture_module)
    canary.unregister_canary_dispatcher(canary_path)
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 45678,
                "observed_at": 123456.0,
                "launch_id": "fixture-cli-fastmcp-prove",
                "started_at": 123450.0,
                "hooked": [
                    {
                        "framework": "mcp",
                        "surface": "tool_call",
                        "entry_point": canary_path,
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            }
        ],
    }
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)

    assert main(["--path", str(tmp_path), "prove", "--output", str(output)]) == 0

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert cli_result["signature_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.mcp_host"]
    assert written["action_path"]["hook_functions"] == ["_mcp_guardrail"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["mcp"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["mcp", "mcp"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "fastmcp_tool_call",
        "fastmcp_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_google_adk_auto_adapter_canary_dispatcher_uses_patched_function_tool(tmp_path, monkeypatch):
    calls = []
    client = _fixture_client(calls)
    module_name = "google.adk.tools.function_tool"
    canary_path = f"{module_name}.FunctionTool._invoke_callable"
    output = tmp_path / "google-adk-startup-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class _Spec:\n"
        "    has_signature = True\n"
        "    @property\n"
        "    def signature(self):\n"
        "        import inspect\n"
        "        return inspect.signature(lambda case, amount, currency: None)\n\n"
        "class FunctionTool:\n"
        "    def __init__(self, func):\n"
        "        self.func = func\n"
        "        self.name = getattr(func, '__name__', 'fixture_tool')\n"
        "        self._spec = _Spec()\n"
        "        self._context_param_name = 'tool_context'\n"
        "    def _preprocess_args_with_validation(self, args):\n"
        "        return dict(args or {}), []\n"
        "    def _prepare_invocation_args(self, args, tool_context):\n"
        "        return dict(args or {})\n"
        "    async def run_async(self, *, args, tool_context):\n"
        "        validated, errors = self._preprocess_args_with_validation(args)\n"
        "        if errors:\n"
        "            raise ValueError('fixture validation failed')\n"
        "        prepared = self._prepare_invocation_args(validated, tool_context)\n"
        "        return await self._invoke_callable(self.func, prepared)\n"
        "    async def _invoke_callable(self, target, args_to_call):\n"
        "        value = target()\n"
        "        if hasattr(value, '__await__'):\n"
        "            return await value\n"
        "        return value\n",
        fixture_module.__dict__,
    )
    fixture_module.FunctionTool.run_async.__module__ = module_name
    fixture_module.FunctionTool._invoke_callable.__module__ = module_name

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(auto, "_finder", None)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_GOOGLE_ADK_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_call")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", canary_path)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.setattr(auto.importlib.metadata, "version", lambda package: "1.0.0")
    monkeypatch.setattr(auto, "version_satisfies_certification", lambda version, bounds: True)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)

    try:
        report = auto.protect()
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    hooked = [
        item for item in report["hooked"]
        if item["framework"] == "google-adk" and item["surface"] == "tool_call"
    ]
    assert getattr(fixture_module.FunctionTool.run_async, "__agenticdome_auto__", False) is True
    assert getattr(fixture_module.FunctionTool._invoke_callable, "__agenticdome_auto__", False) is True
    assert hooked and hooked[0]["canary_framework_path"] == canary_path
    assert report["canary_proof"]["status"] == "passed"
    assert report["canary_proof"]["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.google_adk"]
    assert written["action_path"]["hook_functions"] == ["_canary_guardrail_validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["google_adk", "google_adk"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "google_adk_tool_call",
        "google_adk_tool_call",
    ]
    assert [call["json"].get("request_purpose") for call in calls] == [None, None]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)


def test_startup_canary_selects_google_adk_dispatcher_from_hook_report(tmp_path, monkeypatch):
    from agenticdome_sdk import _auto_google_adk

    calls = []
    client = _fixture_client(calls)
    module_name = "google.adk.tools.function_tool"
    output = tmp_path / "startup-google-adk-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class _Spec:\n"
        "    has_signature = True\n"
        "    @property\n"
        "    def signature(self):\n"
        "        import inspect\n"
        "        return inspect.signature(lambda case, amount, currency: None)\n\n"
        "class FunctionTool:\n"
        "    def __init__(self, func):\n"
        "        self.func = func\n"
        "        self.name = getattr(func, '__name__', 'fixture_tool')\n"
        "        self._spec = _Spec()\n"
        "        self._context_param_name = 'tool_context'\n"
        "    def _preprocess_args_with_validation(self, args):\n"
        "        return dict(args or {}), []\n"
        "    def _prepare_invocation_args(self, args, tool_context):\n"
        "        return dict(args or {})\n"
        "    async def run_async(self, *, args, tool_context):\n"
        "        validated, errors = self._preprocess_args_with_validation(args)\n"
        "        if errors:\n"
        "            raise ValueError('fixture validation failed')\n"
        "        prepared = self._prepare_invocation_args(validated, tool_context)\n"
        "        return await self._invoke_callable(self.func, prepared)\n"
        "    async def _invoke_callable(self, target, args_to_call):\n"
        "        value = target()\n"
        "        if hasattr(value, '__await__'):\n"
        "            return await value\n"
        "        return value\n",
        fixture_module.__dict__,
    )
    fixture_module.FunctionTool.run_async.__module__ = module_name
    fixture_module.FunctionTool._invoke_callable.__module__ = module_name

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_GOOGLE_ADK_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_call")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    canary._STARTUP_RUNS.clear()

    assert _auto_google_adk.attach(fixture_module) is None
    canary_path, dispatch = _auto_google_adk.canary_dispatcher(fixture_module)
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-google-adk-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "google-adk",
                "surface": "tool_call",
                "entry_point": canary_path,
                "mode": "observe",
            }
        ],
    }
    canary.unregister_canary_dispatcher(canary_path)
    canary.register_canary_dispatcher(canary_path, dispatch)
    try:
        proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["policy_mutation"] == "none"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.google_adk"]
    assert written["action_path"]["hook_functions"] == ["_canary_guardrail_validate"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["google_adk"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["google_adk", "google_adk"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "google_adk_tool_call",
        "google_adk_tool_call",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_startup_canary_loads_google_adk_dispatcher_from_hook_report_without_registration(
    tmp_path, monkeypatch
):
    from agenticdome_sdk import _auto_google_adk

    calls = []
    client = _fixture_client(calls)
    module_name = "google.adk.tools.function_tool"
    output = tmp_path / "startup-google-adk-reconstructed-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class _Spec:\n"
        "    has_signature = True\n"
        "    @property\n"
        "    def signature(self):\n"
        "        import inspect\n"
        "        return inspect.signature(lambda case, amount, currency: None)\n\n"
        "class FunctionTool:\n"
        "    def __init__(self, func):\n"
        "        self.func = func\n"
        "        self.name = getattr(func, '__name__', 'fixture_tool')\n"
        "        self._spec = _Spec()\n"
        "        self._context_param_name = 'tool_context'\n"
        "    def _preprocess_args_with_validation(self, args):\n"
        "        return dict(args or {}), []\n"
        "    def _prepare_invocation_args(self, args, tool_context):\n"
        "        return dict(args or {})\n"
        "    async def run_async(self, *, args, tool_context):\n"
        "        validated, errors = self._preprocess_args_with_validation(args)\n"
        "        if errors:\n"
        "            raise ValueError('fixture validation failed')\n"
        "        prepared = self._prepare_invocation_args(validated, tool_context)\n"
        "        return await self._invoke_callable(self.func, prepared)\n"
        "    async def _invoke_callable(self, target, args_to_call):\n"
        "        value = target()\n"
        "        if hasattr(value, '__await__'):\n"
        "            return await value\n"
        "        return value\n",
        fixture_module.__dict__,
    )
    fixture_module.FunctionTool.run_async.__module__ = module_name
    fixture_module.FunctionTool._invoke_callable.__module__ = module_name

    for package_name in ("google", "google.adk", "google.adk.tools"):
        package = ModuleType(package_name)
        package.__path__ = []
        monkeypatch.setitem(sys.modules, package_name, package)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_GOOGLE_ADK_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_call")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.delenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", raising=False)
    canary._STARTUP_RUNS.clear()

    assert _auto_google_adk.attach(fixture_module) is None
    canary_path, _dispatch = _auto_google_adk.canary_dispatcher(fixture_module)
    canary.unregister_canary_dispatcher(canary_path)
    hook_report = {
        "schema": "agenticdome.python-hooks.v1",
        "pid": 45681,
        "observed_at": 123460.0,
        "launch_id": "fixture-startup-google-adk-reconstructed",
        "started_at": 123454.0,
        "hooked": [
            {
                "framework": "google-adk",
                "surface": "tool_call",
                "entry_point": canary_path,
                "canary_framework_path": canary_path,
                "mode": "observe",
            }
        ],
    }

    proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.google_adk"]
    assert written["action_path"]["hook_functions"] == ["_canary_guardrail_validate"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["google_adk"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["google_adk", "google_adk"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "google_adk_tool_call",
        "google_adk_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_cli_prove_loads_google_adk_dispatcher_from_hook_status_without_registration(tmp_path, monkeypatch, capsys):
    from agenticdome_sdk import _auto_google_adk
    from agenticdome_sdk import _hook_status

    calls = []
    client = _fixture_client(calls)
    module_name = "google.adk.tools.function_tool"
    output = tmp_path / "cli-google-adk-proof.json"
    fixture_module = ModuleType(module_name)
    exec(
        "class _Spec:\n"
        "    has_signature = True\n"
        "    @property\n"
        "    def signature(self):\n"
        "        import inspect\n"
        "        return inspect.signature(lambda case, amount, currency: None)\n\n"
        "class FunctionTool:\n"
        "    def __init__(self, func):\n"
        "        self.func = func\n"
        "        self.name = getattr(func, '__name__', 'fixture_tool')\n"
        "        self._spec = _Spec()\n"
        "        self._context_param_name = 'tool_context'\n"
        "    def _preprocess_args_with_validation(self, args):\n"
        "        return dict(args or {}), []\n"
        "    def _prepare_invocation_args(self, args, tool_context):\n"
        "        return dict(args or {})\n"
        "    async def run_async(self, *, args, tool_context):\n"
        "        validated, errors = self._preprocess_args_with_validation(args)\n"
        "        if errors:\n"
        "            raise ValueError('fixture validation failed')\n"
        "        prepared = self._prepare_invocation_args(validated, tool_context)\n"
        "        return await self._invoke_callable(self.func, prepared)\n"
        "    async def _invoke_callable(self, target, args_to_call):\n"
        "        value = target()\n"
        "        if hasattr(value, '__await__'):\n"
        "            return await value\n"
        "        return value\n",
        fixture_module.__dict__,
    )
    fixture_module.FunctionTool.run_async.__module__ = module_name
    fixture_module.FunctionTool._invoke_callable.__module__ = module_name

    monkeypatch.chdir(tmp_path)
    monkeypatch.setitem(sys.modules, module_name, fixture_module)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_GOOGLE_ADK_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_SURFACES", "tool_call")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)

    assert _auto_google_adk.attach(fixture_module) is None
    canary_path, _dispatch = _auto_google_adk.canary_dispatcher(fixture_module)
    canary.unregister_canary_dispatcher(canary_path)
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 34567,
                "observed_at": 123456.0,
                "launch_id": "fixture-cli-google-adk-prove",
                "started_at": 123450.0,
                "hooked": [
                    {
                        "framework": "google-adk",
                        "surface": "tool_call",
                        "entry_point": canary_path,
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            }
        ],
    }
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)

    assert main(["--path", str(tmp_path), "prove", "--output", str(output)]) == 0

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert cli_result["signature_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.google_adk"]
    assert written["action_path"]["hook_functions"] == ["_canary_guardrail_validate"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["google_adk"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["google_adk", "google_adk"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "google_adk_tool_call",
        "google_adk_tool_call",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_aws_bedrock_canary_dispatcher_uses_action_group_wrapper(tmp_path, monkeypatch):
    from agenticdome_sdk import _auto_aws_bedrock

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "aws-bedrock-action-group-proof.json"
    fixture_module = ModuleType("botocore.client")

    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_BEDROCK_AGENT_ID", "fixture-agent")

    canary_path, dispatch = _auto_aws_bedrock.canary_dispatcher(fixture_module)

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path=canary_path,
        framework_dispatch=dispatch,
        output=output,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )
    written = json.loads(output.read_text(encoding="utf-8"))

    assert proof["status"] == "passed"
    assert proof["framework_path"] == "agenticdome_sdk.aws_bedrock.wrap_action_group_lambda"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == proof["framework_path"]
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.aws_bedrock"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["aws_bedrock"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["aws_bedrock", "aws_bedrock"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"].get("request_purpose") for call in calls] == [None, None]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)


def test_startup_canary_selects_aws_bedrock_dispatcher_from_hook_report(tmp_path, monkeypatch):
    from agenticdome_sdk import _auto_aws_bedrock

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "startup-aws-bedrock-proof.json"
    fixture_module = ModuleType("botocore.client")
    canary_path, dispatch = _auto_aws_bedrock.canary_dispatcher(fixture_module)
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-aws-bedrock-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "aws-bedrock",
                "surface": "tool_call",
                "entry_point": canary_path,
                "mode": "observe",
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_BEDROCK_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)
    canary.register_canary_dispatcher(canary_path, dispatch)
    try:
        proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["policy_mutation"] == "none"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.aws_bedrock"]
    assert written["action_path"]["hook_functions"] == ["_client_call"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["aws_bedrock"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["aws_bedrock", "aws_bedrock"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_startup_canary_loads_aws_bedrock_dispatcher_from_hook_report_without_registration(
    tmp_path, monkeypatch
):
    from agenticdome_sdk import _auto_aws_bedrock

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "startup-aws-bedrock-unregistered-proof.json"
    fixture_module = ModuleType("botocore.client")
    canary_path, _dispatch = _auto_aws_bedrock.canary_dispatcher(fixture_module)
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-aws-bedrock-unregistered-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "aws-bedrock",
                "surface": "tool_call",
                "entry_point": canary_path,
                "canary_framework_path": canary_path,
                "mode": "observe",
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_BEDROCK_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)

    proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["policy_mutation"] == "none"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.aws_bedrock"]
    assert written["action_path"]["hook_functions"] == ["_client_call"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["aws_bedrock"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["aws_bedrock", "aws_bedrock"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_cli_prove_loads_aws_bedrock_dispatcher_from_hook_status_without_registration(
    tmp_path, monkeypatch, capsys
):
    from agenticdome_sdk import _auto_aws_bedrock
    from agenticdome_sdk import _hook_status

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "cli-aws-bedrock-proof.json"
    fixture_module = ModuleType("botocore.client")
    canary_path, _dispatch = _auto_aws_bedrock.canary_dispatcher(fixture_module)
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 6262,
                "observed_at": 1700000000.0,
                "launch_id": "fixture-cli-aws-bedrock-prove",
                "hooked": [
                    {
                        "framework": "aws-bedrock",
                        "surface": "tool_call",
                        "entry_point": canary_path,
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_BEDROCK_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary.unregister_canary_dispatcher(canary_path)

    assert main(["--path", str(tmp_path), "prove", "--output", str(output)]) == 0

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert cli_result["signature_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_status["workers"][0])).hexdigest()
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.aws_bedrock"]
    assert written["action_path"]["hook_functions"] == ["_client_call"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["aws_bedrock"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["aws_bedrock", "aws_bedrock"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_llamaindex_canary_dispatcher_uses_firewall_authorize_tool_path(tmp_path, monkeypatch):
    from agenticdome_sdk import _auto_llamaindex

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "llamaindex-firewall-proof.json"
    fixture_module = ModuleType("llama_index.core.tools")

    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_REPORT_INCIDENTS", "false")

    canary_path, dispatch = _auto_llamaindex.canary_dispatcher(fixture_module)

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path=canary_path,
        framework_dispatch=dispatch,
        output=output,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )
    written = json.loads(output.read_text(encoding="utf-8"))

    assert proof["status"] == "passed"
    assert proof["framework_path"] == "agenticdome_sdk.llamaindex.AgenticDomeLlamaIndexFirewall.authorize_tool_call"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == proof["framework_path"]
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.llamaindex"]
    assert "authorize_tool_call" in written["action_path"]["hook_functions"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["llamaindex"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["llamaindex", "llamaindex"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"].get("request_purpose") for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)


def test_startup_canary_selects_llamaindex_dispatcher_from_hook_report(tmp_path, monkeypatch):
    from agenticdome_sdk import _auto_llamaindex

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "startup-llamaindex-proof.json"
    fixture_module = ModuleType("llama_index.core.tools")
    canary_path, dispatch = _auto_llamaindex.canary_dispatcher(fixture_module)
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-llamaindex-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "llamaindex",
                "surface": "tool_call",
                "entry_point": canary_path,
                "mode": "observe",
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_REPORT_INCIDENTS", "false")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)
    canary.register_canary_dispatcher(canary_path, dispatch)
    try:
        proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["policy_mutation"] == "none"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.llamaindex"]
    assert "authorize_tool_call" in written["action_path"]["hook_functions"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["llamaindex"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["llamaindex", "llamaindex"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"].get("request_purpose") for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_startup_canary_loads_llamaindex_dispatcher_from_hook_report_without_registration(
    tmp_path, monkeypatch
):
    from agenticdome_sdk import _auto_llamaindex

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "startup-llamaindex-reconstructed-proof.json"
    fixture_module = ModuleType("llama_index.core.tools")
    canary_path, _dispatch = _auto_llamaindex.canary_dispatcher(fixture_module)
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-llamaindex-startup-unregistered",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "llamaindex",
                "surface": "tool_call",
                "entry_point": canary_path,
                "canary_framework_path": canary_path,
                "mode": "observe",
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_REPORT_INCIDENTS", "false")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)

    proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
    assert proof["policy_mutation"] == "none"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.llamaindex"]
    assert "authorize_tool_call" in written["action_path"]["hook_functions"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["llamaindex"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["llamaindex", "llamaindex"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"].get("request_purpose") for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_cli_prove_loads_llamaindex_dispatcher_from_hook_status_without_registration(
    tmp_path, monkeypatch, capsys
):
    from agenticdome_sdk import _auto_llamaindex
    from agenticdome_sdk import _hook_status

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "cli-llamaindex-proof.json"
    fixture_module = ModuleType("llama_index.core.tools")
    canary_path, _dispatch = _auto_llamaindex.canary_dispatcher(fixture_module)
    hook_status = {
        "schema": "agenticdome.python-hook-status.v1",
        "state": "seen",
        "workers": [
            {
                "schema": "agenticdome.python-hooks.v1",
                "pid": 6161,
                "observed_at": 1700000000.0,
                "launch_id": "fixture-cli-llamaindex-prove",
                "hooked": [
                    {
                        "framework": "llamaindex",
                        "surface": "tool_call",
                        "entry_point": canary_path,
                        "canary_framework_path": canary_path,
                        "mode": "observe",
                    }
                ],
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(_hook_status, "status", lambda root: hook_status)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_REPORT_INCIDENTS", "false")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary.unregister_canary_dispatcher(canary_path)

    assert main(["--path", str(tmp_path), "prove", "--output", str(output)]) == 0

    cli_result = json.loads(capsys.readouterr().out)
    written = json.loads(output.read_text(encoding="utf-8"))
    assert cli_result["status"] == "passed"
    assert cli_result["framework_path"] == canary_path
    assert cli_result["signature_verified"] is True
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_status["workers"][0])).hexdigest()
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.llamaindex"]
    assert "authorize_tool_call" in written["action_path"]["hook_functions"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["platforms"] == ["llamaindex"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["llamaindex", "llamaindex"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_microsoft_agent_framework_canary_dispatcher_uses_direct_tool_authorization(tmp_path, monkeypatch):
    from agenticdome_sdk import microsoft_agent_framework

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "microsoft-agent-framework-proof.json"

    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")

    canary_path, dispatch = microsoft_agent_framework.canary_dispatcher()

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path=canary_path,
        framework_dispatch=dispatch,
        output=output,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )
    written = json.loads(output.read_text(encoding="utf-8"))

    assert proof["status"] == "passed"
    assert proof["framework_path"] == (
        "agenticdome_sdk.microsoft_agent_framework."
        "AgenticDomeMicrosoftAgentFirewall.authorize_direct_tool_call"
    )
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == proof["framework_path"]
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.microsoft_agent_framework"]
    assert "_client_call" in written["action_path"]["hook_functions"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["microsoft_agent_framework_v1"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == [
        "microsoft_agent_framework_v1",
        "microsoft_agent_framework_v1",
    ]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"].get("request_purpose") for call in calls] == [None, None]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)


def test_startup_canary_selects_microsoft_agent_framework_dispatcher_from_hook_report(tmp_path, monkeypatch):
    from agenticdome_sdk import microsoft_agent_framework

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "startup-microsoft-agent-framework-proof.json"
    canary_path, dispatch = microsoft_agent_framework.canary_dispatcher()
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-msaf-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "microsoft_agent_framework",
                "surface": "tool_call",
                "entry_point": canary_path,
                "mode": "observe",
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)
    canary.register_canary_dispatcher(canary_path, dispatch)
    try:
        proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["policy_mutation"] == "none"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.microsoft_agent_framework"]
    assert "_client_call" in written["action_path"]["hook_functions"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == [
        "microsoft_agent_framework_v1",
        "microsoft_agent_framework_v1",
    ]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_microsoft_ai_foundry_canary_dispatcher_uses_sdk_action_path(tmp_path, monkeypatch):
    from agenticdome_sdk import microsoft_ai_foundry

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "microsoft-ai-foundry-proof.json"

    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_BEARER_TOKEN", "fixture-only-foundry-bearer")

    canary_path, dispatch = microsoft_ai_foundry.canary_dispatcher()

    proof = run_first_block_canary(
        tmp_path,
        client=client,
        framework_path=canary_path,
        framework_dispatch=dispatch,
        output=output,
        workload_uuid=FIXTURE_WORKLOAD_UUID,
    )
    written = json.loads(output.read_text(encoding="utf-8"))

    assert proof["status"] == "passed"
    assert proof["framework_path"] == (
        "agenticdome_sdk.microsoft_ai_foundry."
        "AgenticDomeMicrosoftAIFoundryFirewall.authorize_direct_tool_call"
    )
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == proof["framework_path"]
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.microsoft_ai_foundry"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["directions"] == ["output"]
    assert written["action_path"]["platforms"] == ["microsoft_ai_foundry"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["microsoft_ai_foundry", "microsoft_ai_foundry"]
    assert [call["json"]["direction"] for call in calls] == ["output", "output"]
    assert [call["json"]["tool_platform"] for call in calls] == ["microsoft_ai_foundry", "microsoft_ai_foundry"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"].get("request_purpose") for call in calls] == [None, None]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "fixture-only-foundry-bearer" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_startup_canary_selects_microsoft_ai_foundry_dispatcher_from_hook_report(tmp_path, monkeypatch):
    from agenticdome_sdk import microsoft_ai_foundry

    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "startup-microsoft-ai-foundry-proof.json"
    canary_path, dispatch = microsoft_ai_foundry.canary_dispatcher()
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-foundry-startup",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "microsoft_ai_foundry",
                "surface": "tool_call",
                "entry_point": canary_path,
                "mode": "observe",
            }
        ],
    }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_BEARER_TOKEN", "fixture-only-foundry-bearer")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    canary._STARTUP_RUNS.clear()
    canary.unregister_canary_dispatcher(canary_path)
    canary.register_canary_dispatcher(canary_path, dispatch)
    try:
        proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    finally:
        canary.unregister_canary_dispatcher(canary_path)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert proof["status"] == "passed"
    assert proof["framework_path"] == canary_path
    assert proof["policy_mutation"] == "none"
    assert verify_canary_proof(written) is True
    assert written["framework_path"] == canary_path
    assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.microsoft_ai_foundry"]
    assert written["action_path"]["hook_functions"] == ["_to_thread"]
    assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
    assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
    assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
    assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
    assert written["action_path"]["policy_context_verified"] is True
    assert written["action_path"]["sdk_decision_path"] is True
    assert written["action_path"]["sdk_action_boundary_verified"] is True
    assert written["action_path"]["request_shape_verified"] is True
    assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
    assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
    assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
    assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
    assert [call["json"]["platform"] for call in calls] == ["microsoft_ai_foundry", "microsoft_ai_foundry"]
    assert [call["json"]["tool_platform"] for call in calls] == ["microsoft_ai_foundry", "microsoft_ai_foundry"]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert [call["json"]["policy_context"]["request_purpose"] for call in calls] == [
        "agenticdome_first_block_canary",
        "agenticdome_first_block_canary",
    ]
    assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
    assert all(not call["path"].startswith("/policy") for call in calls)
    assert "test-only-canary-key" not in json.dumps(written)
    assert "fixture-only-foundry-bearer" not in json.dumps(written)
    assert "amount" not in json.dumps(written)
    assert "currency" not in json.dumps(written)


def test_startup_canary_loads_direct_adapter_dispatchers_from_hook_report_without_registration(
    tmp_path, monkeypatch
):
    from agenticdome_sdk import autogen
    from agenticdome_sdk import claude
    from agenticdome_sdk import microsoft_agent_framework
    from agenticdome_sdk import microsoft_ai_foundry

    cases = [
        {
            "framework": "claude_agent_sdk",
            "factory": claude.canary_dispatcher,
            "hook_module": "agenticdome_sdk.claude",
            "platform": "claude_agent_sdk",
            "fixture_secret": None,
        },
        {
            "framework": "autogen",
            "factory": autogen.canary_dispatcher,
            "hook_module": "agenticdome_sdk.autogen",
            "platform": "autogen",
            "fixture_secret": None,
        },
        {
            "framework": "microsoft_agent_framework",
            "factory": microsoft_agent_framework.canary_dispatcher,
            "hook_module": "agenticdome_sdk.microsoft_agent_framework",
            "platform": "microsoft_agent_framework_v1",
            "fixture_secret": None,
        },
        {
            "framework": "microsoft_ai_foundry",
            "factory": microsoft_ai_foundry.canary_dispatcher,
            "hook_module": "agenticdome_sdk.microsoft_ai_foundry",
            "platform": "microsoft_ai_foundry",
            "fixture_secret": "fixture-only-foundry-bearer",
        },
    ]

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_BEARER_TOKEN", "fixture-only-foundry-bearer")

    for index, case in enumerate(cases, start=1):
        calls = []
        client = _fixture_client(calls)
        monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
        canary_path, _dispatch = case["factory"]()
        canary.unregister_canary_dispatcher(canary_path)
        canary._STARTUP_RUNS.clear()
        output = tmp_path / f"startup-{case['framework']}-unregistered-proof.json"
        monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
        hook_report = {
            "schema": "agenticdome.hook-report.v1",
            "launch_id": f"fixture-startup-{case['framework']}-unregistered",
            "pid": str(9000 + index),
            "hooked": [
                {
                    "framework": case["framework"],
                    "surface": "tool_call",
                    "entry_point": canary_path,
                    "canary_framework_path": canary_path,
                    "mode": "observe",
                }
            ],
        }

        proof = maybe_run_startup_canary(tmp_path, hook_report=hook_report)

        written = json.loads(output.read_text(encoding="utf-8"))
        assert proof["status"] == "passed"
        assert proof["framework_path"] == canary_path
        assert proof["policy_mutation"] == "none"
        assert verify_canary_proof(written) is True
        assert written["framework_path"] == canary_path
        assert written["workload_uuid"] == FIXTURE_WORKLOAD_UUID
        assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
        assert written["action_path"]["hook_modules"] == [case["hook_module"]]
        assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
        assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
        assert written["action_path"]["platforms"] == [case["platform"]]
        assert written["action_path"]["verdict_sequence"] == ["BLOCKED", "ALLOWED"]
        assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
        assert written["action_path"]["policy_context_verified"] is True
        assert written["action_path"]["sdk_decision_path"] is True
        assert written["action_path"]["sdk_action_boundary_verified"] is True
        assert written["action_path"]["request_shape_verified"] is True
        assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
        assert written["attempts"][0]["error"] == "AgenticDomeActionDenied"
        assert written["attempts"][1]["handler_result"] == {"status": "inert", "case": "allowed"}
        assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
        assert [call["json"]["platform"] for call in calls] == [case["platform"], case["platform"]]
        assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
        assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
        assert all(not call["path"].startswith("/policy") for call in calls)
        assert "test-only-canary-key" not in json.dumps(written)
        assert "amount" not in json.dumps(written)
        assert "currency" not in json.dumps(written)
        if case["fixture_secret"] is not None:
            assert case["fixture_secret"] not in json.dumps(written)


def test_cli_prove_loads_direct_adapter_dispatchers_from_hook_status_without_registration(
    tmp_path, monkeypatch, capsys
):
    from agenticdome_sdk import _hook_status
    from agenticdome_sdk import autogen
    from agenticdome_sdk import claude
    from agenticdome_sdk import microsoft_agent_framework
    from agenticdome_sdk import microsoft_ai_foundry

    cases = [
        {
            "framework": "claude_agent_sdk",
            "factory": claude.canary_dispatcher,
            "hook_module": "agenticdome_sdk.claude",
            "platform": "claude_agent_sdk",
            "fixture_secret": None,
        },
        {
            "framework": "autogen",
            "factory": autogen.canary_dispatcher,
            "hook_module": "agenticdome_sdk.autogen",
            "platform": "autogen",
            "fixture_secret": None,
        },
        {
            "framework": "microsoft_agent_framework",
            "factory": microsoft_agent_framework.canary_dispatcher,
            "hook_module": "agenticdome_sdk.microsoft_agent_framework",
            "platform": "microsoft_agent_framework_v1",
            "fixture_secret": None,
        },
        {
            "framework": "microsoft_ai_foundry",
            "factory": microsoft_ai_foundry.canary_dispatcher,
            "hook_module": "agenticdome_sdk.microsoft_ai_foundry",
            "platform": "microsoft_ai_foundry",
            "fixture_secret": "fixture-only-foundry-bearer",
        },
    ]

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_BEARER_TOKEN", "fixture-only-foundry-bearer")

    for index, case in enumerate(cases, start=1):
        calls = []
        client = _fixture_client(calls)
        monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
        canary_path, _dispatch = case["factory"]()
        canary.unregister_canary_dispatcher(canary_path)
        hook_status = {
            "schema": "agenticdome.python-hook-status.v1",
            "state": "seen",
            "workers": [
                {
                    "schema": "agenticdome.python-hooks.v1",
                    "pid": 7000 + index,
                    "observed_at": 1700000000.0 + index,
                    "launch_id": f"fixture-cli-{case['framework']}-prove",
                    "started_at": 1699999990.0 + index,
                    "hooked": [
                        {
                            "framework": case["framework"],
                            "surface": "tool_call",
                            "entry_point": canary_path,
                            "canary_framework_path": canary_path,
                            "mode": "observe",
                        }
                    ],
                }
            ],
        }
        output = tmp_path / f"cli-{case['framework']}-proof.json"
        monkeypatch.setattr(_hook_status, "status", lambda root, status=hook_status: status)

        assert main(["--path", str(tmp_path), "prove", "--output", str(output)]) == 0

        cli_result = json.loads(capsys.readouterr().out)
        written = json.loads(output.read_text(encoding="utf-8"))
        assert cli_result["status"] == "passed"
        assert cli_result["framework_path"] == canary_path
        assert cli_result["signature_verified"] is True
        assert verify_canary_proof(written) is True
        assert written["framework_path"] == canary_path
        assert written["hook_report_sha256"] == hashlib.sha256(
            canonical_json(hook_status["workers"][0])
        ).hexdigest()
        assert written["action_path"]["hook_modules"] == [case["hook_module"]]
        assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
        assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
        assert written["action_path"]["platforms"] == [case["platform"]]
        assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
        assert written["action_path"]["sdk_decision_path"] is True
        assert written["action_path"]["sdk_action_boundary_verified"] is True
        assert written["action_path"]["request_shape_verified"] is True
        assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
        assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
        assert [call["json"]["platform"] for call in calls] == [case["platform"], case["platform"]]
        assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
        assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
        assert "test-only-canary-key" not in json.dumps(written)
        assert "amount" not in json.dumps(written)
        assert "currency" not in json.dumps(written)
        if case["fixture_secret"] is not None:
            assert case["fixture_secret"] not in json.dumps(written)


def test_cli_prove_loads_direct_adapter_dispatchers_from_catalogue_aliases(
    tmp_path, monkeypatch, capsys
):
    from agenticdome_sdk import _hook_status
    from agenticdome_sdk import claude
    from agenticdome_sdk import microsoft_agent_framework
    from agenticdome_sdk import microsoft_ai_foundry

    cases = [
        {
            "framework": "claude",
            "factory": claude.canary_dispatcher,
            "hook_module": "agenticdome_sdk.claude",
            "platform": "claude_agent_sdk",
            "fixture_secret": None,
        },
        {
            "framework": "microsoft-agent",
            "factory": microsoft_agent_framework.canary_dispatcher,
            "hook_module": "agenticdome_sdk.microsoft_agent_framework",
            "platform": "microsoft_agent_framework_v1",
            "fixture_secret": None,
        },
        {
            "framework": "microsoft-agent-framework",
            "factory": microsoft_agent_framework.canary_dispatcher,
            "hook_module": "agenticdome_sdk.microsoft_agent_framework",
            "platform": "microsoft_agent_framework_v1",
            "fixture_secret": None,
        },
        {
            "framework": "foundry",
            "factory": microsoft_ai_foundry.canary_dispatcher,
            "hook_module": "agenticdome_sdk.microsoft_ai_foundry",
            "platform": "microsoft_ai_foundry",
            "fixture_secret": "fixture-only-foundry-bearer",
        },
        {
            "framework": "microsoft-ai-foundry",
            "factory": microsoft_ai_foundry.canary_dispatcher,
            "hook_module": "agenticdome_sdk.microsoft_ai_foundry",
            "platform": "microsoft_ai_foundry",
            "fixture_secret": "fixture-only-foundry-bearer",
        },
    ]

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_BEARER_TOKEN", "fixture-only-foundry-bearer")

    for index, case in enumerate(cases, start=1):
        calls = []
        client = _fixture_client(calls)
        monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
        canary_path, _dispatch = case["factory"]()
        canary.unregister_canary_dispatcher(canary_path)
        hook_status = {
            "schema": "agenticdome.python-hook-status.v1",
            "state": "seen",
            "workers": [
                {
                    "schema": "agenticdome.python-hooks.v1",
                    "pid": 8000 + index,
                    "observed_at": 1700000100.0 + index,
                    "launch_id": f"fixture-cli-{case['framework']}-alias-prove",
                    "started_at": 1700000090.0 + index,
                    "hooked": [
                        {
                            "framework": case["framework"],
                            "surface": "tool_call",
                            "entry_point": canary_path,
                            "canary_framework_path": canary_path,
                            "mode": "observe",
                        }
                    ],
                }
            ],
        }
        output = tmp_path / f"cli-{case['framework']}-alias-proof.json"
        monkeypatch.setattr(_hook_status, "status", lambda root, status=hook_status: status)

        assert main(["--path", str(tmp_path), "prove", "--output", str(output)]) == 0

        cli_result = json.loads(capsys.readouterr().out)
        written = json.loads(output.read_text(encoding="utf-8"))
        assert cli_result["status"] == "passed"
        assert cli_result["framework_path"] == canary_path
        assert cli_result["signature_verified"] is True
        assert verify_canary_proof(written) is True
        assert written["framework_path"] == canary_path
        assert written["hook_report_sha256"] == hashlib.sha256(
            canonical_json(hook_status["workers"][0])
        ).hexdigest()
        assert written["action_path"]["hook_modules"] == [case["hook_module"]]
        assert written["action_path"]["client_methods"] == ["AgenticDomeClient.guardrail_validate"]
        assert written["action_path"]["request_paths"] == ["/tools/guardrail/validate"]
        assert written["action_path"]["platforms"] == [case["platform"]]
        assert written["action_path"]["request_case_sequence"] == ["blocked", "allowed"]
        assert written["action_path"]["sdk_decision_path"] is True
        assert written["action_path"]["sdk_action_boundary_verified"] is True
        assert written["action_path"]["request_shape_verified"] is True
        assert [attempt["observed_handler_calls"] for attempt in written["attempts"]] == [0, 1]
        assert [call["path"] for call in calls] == ["/tools/guardrail/validate", "/tools/guardrail/validate"]
        assert [call["json"]["platform"] for call in calls] == [case["platform"], case["platform"]]
        assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
        assert [call["json"]["workload_uuid"] for call in calls] == [FIXTURE_WORKLOAD_UUID, FIXTURE_WORKLOAD_UUID]
        assert "test-only-canary-key" not in json.dumps(written)
        assert "amount" not in json.dumps(written)
        assert "currency" not in json.dumps(written)
        if case["fixture_secret"] is not None:
            assert case["fixture_secret"] not in json.dumps(written)


def test_startup_canary_reuses_existing_signed_proof_without_client(tmp_path, monkeypatch):
    calls = []
    output = tmp_path / "startup-proof.json"
    run_first_block_canary(tmp_path, client=_fixture_client(calls), output=output, workload_uuid=FIXTURE_WORKLOAD_UUID)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: (_ for _ in ()).throw(AssertionError("client should not be created")))
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    canary._STARTUP_RUNS.clear()

    result = maybe_run_startup_canary(tmp_path, hook_report={})

    assert result["status"] == "skipped"
    assert result["reason"] == "proof_already_exists"
    assert result["proof_sha256"] == json.loads(output.read_text(encoding="utf-8"))["proof_sha256"]


def test_startup_canary_reruns_when_existing_proof_has_stale_hook_report(tmp_path, monkeypatch):
    calls = []
    output = tmp_path / "startup-proof.json"
    run_first_block_canary(tmp_path, client=_fixture_client(calls), output=output, workload_uuid=FIXTURE_WORKLOAD_UUID)
    prior = json.loads(output.read_text(encoding="utf-8"))
    current_report = {
        "schema": "agenticdome.python-hooks.v1",
        "pid": 789,
        "launch_id": "launch-current-worker",
        "hooked": [],
    }
    client = _fixture_client(calls)
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    canary._STARTUP_RUNS.clear()

    result = maybe_run_startup_canary(tmp_path, hook_report=current_report)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert prior["hook_report_sha256"] == hashlib.sha256(canonical_json({})).hexdigest()
    assert result["status"] == "passed"
    assert result["proof_sha256"] != prior["proof_sha256"]
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(current_report)).hexdigest()
    assert verify_canary_proof(written) is True
    assert [call["path"] for call in calls] == [
        "/tools/guardrail/validate",
        "/tools/guardrail/validate",
        "/tools/guardrail/validate",
        "/tools/guardrail/validate",
    ]
    assert [call["json"]["policy_context"]["canary_case"] for call in calls[-2:]] == ["blocked", "allowed"]
    assert "test-only-canary-key" not in json.dumps(written)
    assert "amount" not in json.dumps(written)


def test_startup_canary_does_not_claim_unregistered_framework_path(tmp_path, monkeypatch):
    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "startup-proof.json"
    selected = "fixture.framework.unregistered_tool_path"
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", selected)
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    canary._STARTUP_RUNS.clear()
    with canary._STARTUP_LOCK:
        prior_dispatchers = dict(canary._CANARY_DISPATCHERS)
        canary._CANARY_DISPATCHERS.clear()

    try:
        result = maybe_run_startup_canary(tmp_path, hook_report={"pid": 456, "launch_id": "launch-fallback"})
    finally:
        with canary._STARTUP_LOCK:
            canary._CANARY_DISPATCHERS.clear()
            canary._CANARY_DISPATCHERS.update(prior_dispatchers)

    assert result["status"] == "incomplete"
    assert result["reason"] == "framework_path_not_reported"
    assert result["framework_path"] == selected
    assert calls == []
    assert not output.exists()


def test_startup_canary_does_not_fallback_when_hook_report_dispatcher_is_absent(tmp_path, monkeypatch):
    calls = []
    client = _fixture_client(calls)
    output = tmp_path / "startup-report-proof.json"
    selected = "fixture.framework.unregistered_report_tool"
    hook_report = {
        "schema": "agenticdome.hook-report.v1",
        "launch_id": "fixture-unregistered-report",
        "pid": "fixture-pid",
        "hooked": [
            {
                "framework": "fixture",
                "surface": "tool_call",
                "entry_point": selected,
                "mode": "observe",
            }
        ],
    }
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda **kwargs: client)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://sidecar.example.test")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "test-only-canary-key")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "tenant-fixture")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_UUID", FIXTURE_WORKLOAD_UUID)
    monkeypatch.setenv("AGENTICDOME_CANARY_PROOF_FILE", str(output))
    canary._STARTUP_RUNS.clear()
    with canary._STARTUP_LOCK:
        prior_dispatchers = dict(canary._CANARY_DISPATCHERS)
        canary._CANARY_DISPATCHERS.clear()

    try:
        result = maybe_run_startup_canary(tmp_path, hook_report=hook_report)
    finally:
        with canary._STARTUP_LOCK:
            canary._CANARY_DISPATCHERS.clear()
            canary._CANARY_DISPATCHERS.update(prior_dispatchers)

    written = json.loads(output.read_text(encoding="utf-8"))
    assert result["status"] == "incomplete"
    assert result["framework_path"] == selected
    assert written["framework_path"] == selected
    assert written["hook_report_sha256"] == hashlib.sha256(canonical_json(hook_report)).hexdigest()
    assert written["action_path"]["hook_modules"] == ["agenticdome_sdk.generic_python"]
    assert any("framework path" in reason for reason in written["reasons"])
    assert verify_canary_proof(written) is False
    assert [call["json"]["policy_context"]["canary_case"] for call in calls] == ["blocked", "allowed"]
    assert "agenticdome_sdk.auto.protect" not in json.dumps(written)


def test_startup_canary_opt_out_and_missing_runtime_do_not_create_client(tmp_path, monkeypatch):
    monkeypatch.setattr(canary, "AgenticDomeClient", lambda: (_ for _ in ()).throw(AssertionError("client should not be created")))
    canary._STARTUP_RUNS.clear()

    monkeypatch.setenv("AGENTICDOME_CANARY", "off")
    assert maybe_run_startup_canary(tmp_path)["reason"] == "disabled"

    monkeypatch.delenv("AGENTICDOME_CANARY", raising=False)
    monkeypatch.delenv("AGENTICDOME_API_BASE", raising=False)
    monkeypatch.delenv("AGENTICDOME_API_KEY", raising=False)
    monkeypatch.delenv("AGENTICDOME_TENANT_ID", raising=False)
    assert maybe_run_startup_canary(tmp_path)["reason"] == "runtime_not_configured"


def test_protect_invokes_startup_canary_without_breaking_hook_report(tmp_path, monkeypatch):
    seen = []
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(auto, "_finder", None)
    monkeypatch.setattr(
        canary,
        "maybe_run_startup_canary",
        lambda root, *, hook_report=None: seen.append((root, hook_report))
        or {"schema": canary.CANARY_SCHEMA, "status": "skipped", "reason": "runtime_not_configured"},
    )

    report = auto.protect()

    assert report["schema"] == "agenticdome.python-hooks.v1"
    assert seen and seen[0][0] == tmp_path
    assert seen[0][1]["schema"] == "agenticdome.python-hooks.v1"
    assert report["canary_proof"] == {
        "schema": canary.CANARY_SCHEMA,
        "status": "skipped",
        "reason": "runtime_not_configured",
    }


def test_protect_keeps_first_passed_canary_status_on_repeated_calls(tmp_path, monkeypatch):
    results = [
        {
            "schema": canary.CANARY_SCHEMA,
            "status": "passed",
            "proof_sha256": "a" * 64,
            "framework_path": "agenticdome_sdk.auto.protect",
            "total_latency_ms": 12.5,
            "action_path": {
                "decision_count": 2,
                "handler_attempt_count": 1,
                "live_decisions": 2,
                "ordered_handler_evidence": True,
                "sdk_decision_path": True,
                "sdk_action_boundary_verified": True,
                "request_shape_verified": True,
                "runtime_canary_rule_verified": True,
            },
            "observed_at": "2026-12-06T00:00:00+00:00",
            "decision_ids": ["dec-blocked", "dec-allowed"],
            "attempts": [{"handler_result": {"case": "allowed"}}],
        },
        {"schema": canary.CANARY_SCHEMA, "status": "skipped", "reason": "already_ran"},
    ]
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(auto, "_finder", None)
    monkeypatch.setattr(canary, "maybe_run_startup_canary", lambda root, *, hook_report=None: results.pop(0))

    first = auto.protect()
    second = auto.protect()

    assert first["canary_proof"] == second["canary_proof"]
    assert second["canary_proof"] == {
        "schema": canary.CANARY_SCHEMA,
        "status": "passed",
        "proof_sha256": "a" * 64,
        "framework_path": "agenticdome_sdk.auto.protect",
        "observed_at": "2026-12-06T00:00:00+00:00",
        "total_latency_ms": 12.5,
        "action_path": {
            "decision_count": 2,
            "handler_attempt_count": 1,
            "live_decisions": 2,
            "ordered_handler_evidence": True,
            "sdk_decision_path": True,
            "sdk_action_boundary_verified": True,
            "request_shape_verified": True,
            "runtime_canary_rule_verified": True,
        },
    }
    assert "decision_ids" not in second["canary_proof"]
    assert "attempts" not in second["canary_proof"]

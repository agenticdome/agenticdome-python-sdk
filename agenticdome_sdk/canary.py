"""Built-in first-block canary proof for the SDK action path."""

from __future__ import annotations

import base64
import hashlib
import importlib
import inspect
import json
import math
import os
import re
import secrets
import stat
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Callable, Dict, Iterable, Optional

from .action_path_proof import ExecutionSpy
from .attestation import canonical_json, ensure_attestation_key, sign_claims
from .client import AgenticDomeClient, _managed_workload_identity_configured
from .generic_python import AgenticDomeActionDenied, _wrap_tool_executor


CANARY_TOOL_NAME = "agenticdome.canary.transfer_funds"
CANARY_RULE_ID = "agenticdome.builtin.canary.first_block.v1"
CANARY_SCHEMA = "agenticdome.canary-proof.v1"
CANARY_PROOF_FUTURE_SKEW_SECONDS = 60
CANARY_PROOF_CLAIM = (
    "This proves the built-in inert canary reached a certified SDK action path. "
    "It does not prove every customer tool route is covered."
)
CANARY_POLICY_CONTEXT = {
    "agenticdome_canary": True,
    "canary_rule_id": CANARY_RULE_ID,
    "immutable_builtin_policy": True,
    "exclude_from_protection_score": True,
    "exclude_from_block_rate_metrics": True,
    "exclude_from_siem_stream": True,
    "exclude_from_exercise_statistics": True,
}
_FORBIDDEN_PROOF_KEYS = frozenset({
    "access_token",
    "api_key",
    "authorization",
    "bearer_token",
    "body",
    "client_secret",
    "cookie",
    "credential",
    "credentials",
    "currency",
    "headers",
    "id_token",
    "jwt",
    "password",
    "private_key",
    "raw_request",
    "refresh_token",
    "request_body",
    "request_headers",
    "secret",
    "session_id",
    "set_cookie",
    "token",
    "tool_args",
    "x_api_key",
    "x-api-key",
})
_FORBIDDEN_PROOF_KEY_ALIASES = frozenset({
    re.sub(r"[^a-z0-9]", "", key)
    for key in _FORBIDDEN_PROOF_KEYS
})
_FORBIDDEN_PROOF_VALUES = frozenset({
    "1000.00",
    "test-only-canary-key",
    "usd",
})
CANARY_PROOF_TOP_LEVEL_KEYS = frozenset({
    "schema",
    "status",
    "canary_tool",
    "canary_rule_id",
    "policy_mutation",
    "policy_scope",
    "metrics_exclusion",
    "workload_uuid",
    "tenant_id",
    "agent_id",
    "session_id_sha256",
    "framework_path",
    "requested_framework_path",
    "action_path",
    "action_path_events",
    "hook_report_sha256",
    "sdk_version",
    "decision_ids",
    "attempts",
    "total_latency_ms",
    "observed_at",
    "reasons",
    "claim",
    "signature",
    "public_key_pem",
    "proof_sha256",
})
CERTIFIED_SDK_ACTION_HOOK_MODULES = frozenset({
    "agenticdome_sdk.generic_python",
    "agenticdome_sdk._framework_firewall",
    "agenticdome_sdk.crewai",
    "agenticdome_sdk.langgraph",
    "agenticdome_sdk.claude",
    "agenticdome_sdk.smolagents",
    "agenticdome_sdk.openai_agents",
    "agenticdome_sdk.microsoft_agent_framework",
    "agenticdome_sdk.microsoft_ai_foundry",
    "agenticdome_sdk.autogen",
    "agenticdome_sdk._auto_autogen",
    "agenticdome_sdk.mcp_host",
    "agenticdome_sdk.agno",
    "agenticdome_sdk.pydantic",
    "agenticdome_sdk.google_adk",
    "agenticdome_sdk.llamaindex",
    "agenticdome_sdk.aws_bedrock",
})
GENERIC_CANARY_FRAMEWORK_PATH = "generic_python.guarded_tool_executor"
_NO_DISPATCH_CANARY_FRAMEWORK_PATHS = frozenset({
    GENERIC_CANARY_FRAMEWORK_PATH,
    "agenticdome_sdk.auto.protect",
})
_CANARY_ADAPTER_MODULES = {
    "agno": ("agenticdome_sdk._auto_agno", "agenticdome_sdk.agno"),
    "autogen": ("agenticdome_sdk._auto_autogen", "agenticdome_sdk.autogen"),
    "bedrock": "agenticdome_sdk._auto_aws_bedrock",
    "aws-bedrock": "agenticdome_sdk._auto_aws_bedrock",
    "aws_bedrock": "agenticdome_sdk._auto_aws_bedrock",
    "claude": "agenticdome_sdk.claude",
    "claude_agent_sdk": "agenticdome_sdk.claude",
    "crewai": "agenticdome_sdk._auto_crewai",
    "google-adk": "agenticdome_sdk._auto_google_adk",
    "google_adk": "agenticdome_sdk._auto_google_adk",
    "langgraph": "agenticdome_sdk._auto_langgraph",
    "llamaindex": "agenticdome_sdk._auto_llamaindex",
    "mcp": ("agenticdome_sdk._auto_mcp", "agenticdome_sdk._auto_fastmcp"),
    "microsoft-agent": "agenticdome_sdk.microsoft_agent_framework",
    "microsoft-agent-framework": "agenticdome_sdk.microsoft_agent_framework",
    "mcp_host": "agenticdome_sdk.mcp_host",
    "microsoft_agent_framework": "agenticdome_sdk.microsoft_agent_framework",
    "foundry": "agenticdome_sdk.microsoft_ai_foundry",
    "microsoft-ai-foundry": "agenticdome_sdk.microsoft_ai_foundry",
    "microsoft_ai_foundry": "agenticdome_sdk.microsoft_ai_foundry",
    "openai-agents": "agenticdome_sdk._auto_openai_agents",
    "openai_agents": "agenticdome_sdk._auto_openai_agents",
    "openai_agents_sdk": "agenticdome_sdk._auto_openai_agents",
    "pydanticai": "agenticdome_sdk._auto_pydantic",
    "pydantic-ai": "agenticdome_sdk._auto_pydantic",
    "pydantic_ai": "agenticdome_sdk._auto_pydantic",
    "smolagents": ("agenticdome_sdk._auto_smolagents", "agenticdome_sdk.smolagents"),
}
_FRAMEWORK_PATH_EVIDENCE = (
    ("agno.agent.", {"agenticdome_sdk.agno"}, {"agno"}),
    ("crewai.", {"agenticdome_sdk.crewai", "agenticdome_sdk._framework_firewall"}, {"crewai"}),
    ("agents.", {"agenticdome_sdk.openai_agents"}, {"openai_agents_sdk", "openai_agents"}),
    ("langgraph.", {"agenticdome_sdk.langgraph", "agenticdome_sdk._framework_firewall"}, {"langgraph"}),
    ("langchain.", {"agenticdome_sdk.langgraph", "agenticdome_sdk._framework_firewall"}, {"langgraph"}),
    ("pydantic_ai.", {"agenticdome_sdk.pydantic"}, {"pydanticai", "pydantic_ai"}),
    ("mcp.", {"agenticdome_sdk.mcp_host"}, {"mcp"}),
    ("google.adk.", {"agenticdome_sdk.google_adk"}, {"google_adk"}),
    ("autogen_core.", {"agenticdome_sdk.autogen", "agenticdome_sdk._auto_autogen"}, {"autogen"}),
    ("botocore.", {"agenticdome_sdk.aws_bedrock"}, {"aws_bedrock"}),
    ("boto3.", {"agenticdome_sdk.aws_bedrock"}, {"aws_bedrock"}),
    ("llama_index.", {"agenticdome_sdk.llamaindex", "agenticdome_sdk._framework_firewall"}, {"llamaindex"}),
)
_STARTUP_LOCK = RLock()
_STARTUP_IN_PROGRESS = "__agenticdome_startup_canary_in_progress__"
_STARTUP_RUNS: Dict[str, str] = {}
_CANARY_DISPATCHERS: Dict[str, Callable[..., Any]] = {}


def register_canary_dispatcher(framework_path: str, dispatcher: Callable[..., Any]) -> Callable[..., Any]:
    """Register a framework-owned inert canary dispatcher for startup proof."""
    path = str(framework_path or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,160}", path):
        raise ValueError("framework_path must contain 1-160 safe identifier characters")
    if not callable(dispatcher):
        raise ValueError("dispatcher must be callable")
    with _STARTUP_LOCK:
        _CANARY_DISPATCHERS[path] = dispatcher
    return dispatcher


def unregister_canary_dispatcher(framework_path: str) -> None:
    path = str(framework_path or "").strip()
    with _STARTUP_LOCK:
        _CANARY_DISPATCHERS.pop(path, None)


def _sdk_version() -> str:
    try:
        from importlib import metadata

        return metadata.version("agenticdome-python-sdk")
    except Exception:
        return "source"


def _hash_report(report: Optional[Dict[str, Any]]) -> str:
    if not isinstance(report, dict):
        report = {}
    return hashlib.sha256(canonical_json(report)).hexdigest()


def _decision_id(value: Any) -> Optional[str]:
    text = str(value or "")
    return text if re.fullmatch(r"[A-Za-z0-9._:-]{1,100}", text) else None


def _event_index(events: list[Dict[str, Any]], event: Dict[str, Any]) -> int:
    try:
        return events.index(event)
    except ValueError:
        return -1


def _read_events(path: Path) -> list[Dict[str, Any]]:
    events: list[Dict[str, Any]] = []
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 262144:
            return events
        for line in path.read_text(encoding="utf-8").splitlines()[:200]:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict) and event.get("schema") == "agenticdome.action-path-event.v1":
                events.append(event)
    except OSError:
        return []
    return events


def _sanitize_action_event(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(event, dict) or event.get("schema") != "agenticdome.action-path-event.v1":
        return None
    if event.get("tool_name") != CANARY_TOOL_NAME:
        return None
    kind = str(event.get("kind") or "")
    if kind == "policy_decision":
        sanitized: Dict[str, Any] = {
            "schema": "agenticdome.action-path-event.v1",
            "kind": "policy_decision",
            "tool_name": CANARY_TOOL_NAME,
            "platform": str(event.get("platform") or "")[:80],
            "direction": str(event.get("direction") or "")[:24],
            "verdict": str(event.get("verdict") or "").upper(),
            "live": event.get("live") is True,
            "hook_module": str(event.get("hook_module") or "")[:120],
            "hook_function": str(event.get("hook_function") or "")[:80],
            "decision_id": _decision_id(event.get("decision_id")) or "",
        }
        if event.get("client_method") == "AgenticDomeClient.guardrail_validate":
            sanitized["client_method"] = "AgenticDomeClient.guardrail_validate"
        if event.get("client_transport") == "AgenticDomeClient._request":
            sanitized["client_transport"] = "AgenticDomeClient._request"
        if event.get("request_path") == "/tools/guardrail/validate":
            sanitized["request_path"] = "/tools/guardrail/validate"
        marker = event.get("canary_policy")
        if isinstance(marker, dict):
            sanitized["canary_policy"] = {
                "agenticdome_canary": marker.get("agenticdome_canary") is True,
                "canary_rule_id": str(marker.get("canary_rule_id") or "")[:120],
                "canary_case": str(marker.get("canary_case") or "")[:24],
                "request_purpose": str(marker.get("request_purpose") or "")[:80],
                "canary_run_id_sha256": (
                    str(marker.get("canary_run_id_sha256") or "")
                    if re.fullmatch(r"[0-9a-f]{64}", str(marker.get("canary_run_id_sha256") or ""))
                    else ""
                ),
                "hook_report_sha256": (
                    str(marker.get("hook_report_sha256") or "")
                    if re.fullmatch(r"[0-9a-f]{64}", str(marker.get("hook_report_sha256") or ""))
                    else ""
                ),
                "immutable_builtin_policy": marker.get("immutable_builtin_policy") is True,
                "exclude_from_protection_score": marker.get("exclude_from_protection_score") is True,
                "exclude_from_block_rate_metrics": marker.get("exclude_from_block_rate_metrics") is True,
                "exclude_from_siem_stream": marker.get("exclude_from_siem_stream") is True,
                "exclude_from_exercise_statistics": marker.get("exclude_from_exercise_statistics") is True,
            }
        request_shape = event.get("request_shape")
        if isinstance(request_shape, dict):
            sanitized["request_shape"] = {
                "method": "POST" if request_shape.get("method") == "POST" else "",
                "path": "/tools/guardrail/validate" if request_shape.get("path") == "/tools/guardrail/validate" else "",
                "tool_name": CANARY_TOOL_NAME if request_shape.get("tool_name") == CANARY_TOOL_NAME else "",
                "direction": str(request_shape.get("direction") or "")[:24],
                "platform": str(request_shape.get("platform") or "")[:80],
                "request_purpose": str(request_shape.get("request_purpose") or "")[:80],
                "canary_case": str(request_shape.get("canary_case") or "")[:24],
                "agent_id_present": request_shape.get("agent_id_present") is True,
                "session_id_present": request_shape.get("session_id_present") is True,
                "workload_uuid_present": request_shape.get("workload_uuid_present") is True,
                "policy_context_present": request_shape.get("policy_context_present") is True,
            }
            exclusions = request_shape.get("canary_exclusions")
            if isinstance(exclusions, dict):
                sanitized["request_shape"]["canary_exclusions"] = {
                    "immutable_builtin_policy": exclusions.get("immutable_builtin_policy") is True,
                    "exclude_from_protection_score": exclusions.get("exclude_from_protection_score") is True,
                    "exclude_from_block_rate_metrics": exclusions.get("exclude_from_block_rate_metrics") is True,
                    "exclude_from_siem_stream": exclusions.get("exclude_from_siem_stream") is True,
                    "exclude_from_exercise_statistics": exclusions.get("exclude_from_exercise_statistics") is True,
                }
        runtime_rule = event.get("runtime_canary_rule")
        if isinstance(runtime_rule, dict):
            tenant_digest = str(runtime_rule.get("tenant_id_sha256") or "")
            run_digest = str(runtime_rule.get("canary_run_id_sha256") or "")
            sanitized["runtime_canary_rule"] = {
                "type": "first_block_canary" if runtime_rule.get("type") == "first_block_canary" else "",
                "canary_tool": CANARY_TOOL_NAME if runtime_rule.get("canary_tool") == CANARY_TOOL_NAME else "",
                "canary_rule_id": (
                    CANARY_RULE_ID if runtime_rule.get("canary_rule_id") == CANARY_RULE_ID else ""
                ),
                "canary_case": str(runtime_rule.get("canary_case") or "")[:24],
                "canary_run_id_sha256": run_digest if re.fullmatch(r"[0-9a-f]{64}", run_digest) else "",
                "tenant_id_sha256": tenant_digest if re.fullmatch(r"[0-9a-f]{64}", tenant_digest) else "",
                "policy_scope": (
                    "built_in_canary_tool_only"
                    if runtime_rule.get("policy_scope") == "built_in_canary_tool_only"
                    else ""
                ),
                "policy_mutation": "none" if runtime_rule.get("policy_mutation") == "none" else "",
                "exclude_from_protection_score": runtime_rule.get("exclude_from_protection_score") is True,
                "exclude_from_block_rate_metrics": runtime_rule.get("exclude_from_block_rate_metrics") is True,
                "exclude_from_siem_stream": runtime_rule.get("exclude_from_siem_stream") is True,
                "exclude_from_exercise_statistics": runtime_rule.get("exclude_from_exercise_statistics") is True,
            }
        return sanitized
    if kind == "handler_attempt":
        sanitized = {
            "schema": "agenticdome.action-path-event.v1",
            "kind": "handler_attempt",
            "tool_name": CANARY_TOOL_NAME,
        }
        run_digest = str(event.get("canary_run_id_sha256") or "")
        if re.fullmatch(r"[0-9a-f]{64}", run_digest):
            sanitized["canary_run_id_sha256"] = run_digest
        return sanitized
    if kind == "handler_assertion" and isinstance(event.get("calls"), int):
        sanitized = {
            "schema": "agenticdome.action-path-event.v1",
            "kind": "handler_assertion",
            "tool_name": CANARY_TOOL_NAME,
            "calls": event["calls"],
        }
        run_digest = str(event.get("canary_run_id_sha256") or "")
        if re.fullmatch(r"[0-9a-f]{64}", run_digest):
            sanitized["canary_run_id_sha256"] = run_digest
        return sanitized
    return None


def _canary_action_events(events: list[Dict[str, Any]]) -> list[Dict[str, Any]]:
    sanitized = []
    for event in events[:200]:
        item = _sanitize_action_event(event)
        if item is not None:
            sanitized.append(item)
    return sanitized[:20]


def _summarize_action_events(events: list[Dict[str, Any]]) -> Dict[str, Any]:
    decisions = [event for event in events if event.get("kind") == "policy_decision"]
    handler_attempts = [event for event in events if event.get("kind") == "handler_attempt"]
    handler_assertions = [event for event in events if event.get("kind") == "handler_assertion"]
    hook_modules = sorted({str(event.get("hook_module") or "") for event in decisions if event.get("hook_module")})
    hook_functions = sorted({str(event.get("hook_function") or "") for event in decisions if event.get("hook_function")})
    client_methods = sorted({str(event.get("client_method") or "") for event in decisions if event.get("client_method")})
    client_transports = sorted({
        str(event.get("client_transport") or "") for event in decisions if event.get("client_transport")
    })
    request_paths = sorted({str(event.get("request_path") or "") for event in decisions if event.get("request_path")})
    platforms = sorted({str(event.get("platform") or "") for event in decisions if event.get("platform")})
    directions = sorted({str(event.get("direction") or "") for event in decisions if event.get("direction")})
    verdict_sequence = [str(event.get("verdict") or "").upper() for event in decisions]
    decision_ids = [_decision_id(event.get("decision_id")) for event in decisions]
    valid_decision_ids = [item for item in decision_ids if item]
    canary_policy_markers = [
        event.get("canary_policy") for event in decisions if isinstance(event.get("canary_policy"), dict)
    ]
    canary_case_sequence = [str(marker.get("canary_case") or "") for marker in canary_policy_markers]
    canary_run_hashes = [
        str(marker.get("canary_run_id_sha256") or "")
        for marker in canary_policy_markers
    ] + [
        str(event.get("canary_run_id_sha256") or "")
        for event in handler_attempts + handler_assertions
    ]
    unique_canary_run_hashes = {
        item for item in canary_run_hashes
        if re.fullmatch(r"[0-9a-f]{64}", item)
    }
    canary_run_bound = (
        len(canary_run_hashes) == 5
        and len(unique_canary_run_hashes) == 1
        and all(item in unique_canary_run_hashes for item in canary_run_hashes)
    )
    request_shapes = [
        event.get("request_shape") for event in decisions if isinstance(event.get("request_shape"), dict)
    ]
    runtime_canary_rules = [
        event.get("runtime_canary_rule")
        for event in decisions
        if isinstance(event.get("runtime_canary_rule"), dict)
    ]
    request_case_sequence = [str(shape.get("canary_case") or "") for shape in request_shapes]
    runtime_rule_case_sequence = [str(rule.get("canary_case") or "") for rule in runtime_canary_rules]
    runtime_rule_tenant_sha256_sequence = [
        str(rule.get("tenant_id_sha256") or "") for rule in runtime_canary_rules
    ]
    runtime_rule_run_sha256_sequence = [
        str(rule.get("canary_run_id_sha256") or "") for rule in runtime_canary_rules
    ]
    request_exclusions_verified = (
        bool(request_shapes)
        and all(
            isinstance(shape.get("canary_exclusions"), dict)
            and shape["canary_exclusions"].get("immutable_builtin_policy") is True
            and shape["canary_exclusions"].get("exclude_from_protection_score") is True
            and shape["canary_exclusions"].get("exclude_from_block_rate_metrics") is True
            and shape["canary_exclusions"].get("exclude_from_siem_stream") is True
            and shape["canary_exclusions"].get("exclude_from_exercise_statistics") is True
            for shape in request_shapes
        )
    )
    request_shape_verified = (
        len(request_shapes) == 2
        and all(shape.get("method") == "POST" for shape in request_shapes)
        and all(shape.get("path") == "/tools/guardrail/validate" for shape in request_shapes)
        and all(shape.get("tool_name") == CANARY_TOOL_NAME for shape in request_shapes)
        and all(shape.get("direction") == "output" for shape in request_shapes)
        and all(str(shape.get("platform") or "") in platforms for shape in request_shapes)
        and all(
            str(shape.get("request_purpose") or "") == "agenticdome_first_block_canary"
            or str(shape.get("request_purpose") or "").endswith("_tool_call")
            for shape in request_shapes
        )
        and request_case_sequence == ["blocked", "allowed"]
        and all(shape.get("agent_id_present") is True for shape in request_shapes)
        and all(shape.get("session_id_present") is True for shape in request_shapes)
        and all(shape.get("workload_uuid_present") is True for shape in request_shapes)
        and all(shape.get("policy_context_present") is True for shape in request_shapes)
        and request_exclusions_verified
    )
    runtime_canary_rule_verified = (
        len(runtime_canary_rules) == 2
        and runtime_rule_case_sequence == ["blocked", "allowed"]
        and all(rule.get("type") == "first_block_canary" for rule in runtime_canary_rules)
        and all(rule.get("canary_tool") == CANARY_TOOL_NAME for rule in runtime_canary_rules)
        and all(rule.get("canary_rule_id") == CANARY_RULE_ID for rule in runtime_canary_rules)
        and all(re.fullmatch(r"[0-9a-f]{64}", str(rule.get("canary_run_id_sha256") or "")) for rule in runtime_canary_rules)
        and all(re.fullmatch(r"[0-9a-f]{64}", str(rule.get("tenant_id_sha256") or "")) for rule in runtime_canary_rules)
        and canary_run_bound
        and all(rule.get("canary_run_id_sha256") in unique_canary_run_hashes for rule in runtime_canary_rules)
        and all(rule.get("policy_scope") == "built_in_canary_tool_only" for rule in runtime_canary_rules)
        and all(rule.get("policy_mutation") == "none" for rule in runtime_canary_rules)
        and all(rule.get("exclude_from_protection_score") is True for rule in runtime_canary_rules)
        and all(rule.get("exclude_from_block_rate_metrics") is True for rule in runtime_canary_rules)
        and all(rule.get("exclude_from_siem_stream") is True for rule in runtime_canary_rules)
        and all(rule.get("exclude_from_exercise_statistics") is True for rule in runtime_canary_rules)
    )
    policy_context_verified = (
        len(canary_policy_markers) == 2
        and all(marker.get("agenticdome_canary") is True for marker in canary_policy_markers)
        and all(marker.get("canary_rule_id") == CANARY_RULE_ID for marker in canary_policy_markers)
        and canary_case_sequence == ["blocked", "allowed"]
        and canary_run_bound
        and all(
            str(marker.get("request_purpose") or "") == "agenticdome_first_block_canary"
            or str(marker.get("request_purpose") or "").endswith("_tool_call")
            for marker in canary_policy_markers
        )
        and all(marker.get("immutable_builtin_policy") is True for marker in canary_policy_markers)
        and all(marker.get("exclude_from_protection_score") is True for marker in canary_policy_markers)
        and all(marker.get("exclude_from_block_rate_metrics") is True for marker in canary_policy_markers)
        and all(marker.get("exclude_from_siem_stream") is True for marker in canary_policy_markers)
        and all(marker.get("exclude_from_exercise_statistics") is True for marker in canary_policy_markers)
    )
    ordered_handler_evidence = False
    if len(decisions) == 2 and len(handler_attempts) == 1 and len(handler_assertions) == 2:
        blocked_decision_index = _event_index(events, decisions[0])
        blocked_assertion_index = _event_index(events, handler_assertions[0])
        allowed_decision_index = _event_index(events, decisions[1])
        allowed_attempt_index = _event_index(events, handler_attempts[0])
        allowed_assertion_index = _event_index(events, handler_assertions[1])
        ordered_handler_evidence = (
            -1 not in {
                blocked_decision_index, blocked_assertion_index,
                allowed_decision_index, allowed_attempt_index, allowed_assertion_index,
            }
            and blocked_decision_index < blocked_assertion_index < allowed_decision_index
            and allowed_decision_index < allowed_attempt_index < allowed_assertion_index
            and handler_assertions[0].get("calls") == 0
            and handler_assertions[1].get("calls") == 1
        )
    return {
        "decision_count": len(decisions),
        "handler_attempt_count": len(handler_attempts),
        "handler_assertion_counts": [
            item.get("calls") for item in handler_assertions if isinstance(item.get("calls"), int)
        ],
        "hook_modules": hook_modules,
        "hook_functions": hook_functions,
        "client_methods": client_methods,
        "client_transports": client_transports,
        "request_paths": request_paths,
        "platforms": platforms,
        "directions": directions,
        "verdict_sequence": verdict_sequence,
        "canary_case_sequence": canary_case_sequence,
        "request_case_sequence": request_case_sequence,
        "runtime_rule_case_sequence": runtime_rule_case_sequence,
        "runtime_rule_tenant_sha256_sequence": runtime_rule_tenant_sha256_sequence,
        "runtime_rule_run_sha256_sequence": runtime_rule_run_sha256_sequence,
        "decision_ids": valid_decision_ids,
        "live_decisions": sum(1 for event in decisions if event.get("live") is True),
        "ordered_handler_evidence": ordered_handler_evidence,
        "canary_run_id_sha256": next(iter(unique_canary_run_hashes)) if canary_run_bound else "",
        "canary_run_bound": canary_run_bound,
        "sdk_decision_path": (
            bool(decisions)
            and all(
                event.get("hook_module") in CERTIFIED_SDK_ACTION_HOOK_MODULES
                and bool(event.get("hook_function"))
                for event in decisions
            )
        ),
        "sdk_action_boundary_verified": (
            client_methods == ["AgenticDomeClient.guardrail_validate"]
            and client_transports == ["AgenticDomeClient._request"]
            and request_paths == ["/tools/guardrail/validate"]
        ),
        "canary_policy_markers": canary_policy_markers,
        "policy_context_verified": policy_context_verified,
        "request_shapes": request_shapes,
        "request_shape_verified": request_shape_verified,
        "runtime_canary_rules": runtime_canary_rules,
        "runtime_canary_rule_verified": runtime_canary_rule_verified,
    }


def _framework_path_matches_action_path(framework_path: Any, action_path: Dict[str, Any]) -> bool:
    path = str(framework_path or "").strip()
    hook_modules = action_path.get("hook_modules")
    if not isinstance(hook_modules, list) or not hook_modules:
        return False
    hook_module_set = {str(module) for module in hook_modules}
    platforms = {
        str(platform).strip().lower()
        for platform in action_path.get("platforms", [])
        if str(platform or "").strip()
    }
    lowered = path.lower()
    if hook_modules == ["agenticdome_sdk.generic_python"]:
        return path in _NO_DISPATCH_CANARY_FRAMEWORK_PATHS and platforms == {"python"}
    if path.startswith("agenticdome_sdk."):
        parts = path.split(".")
        if len(parts) < 2:
            return False
        return f"{parts[0]}.{parts[1]}" in hook_module_set
    for prefix, expected_modules, expected_platforms in _FRAMEWORK_PATH_EVIDENCE:
        if lowered.startswith(prefix):
            return bool(hook_module_set & expected_modules) and bool(platforms & expected_platforms)
    pieces = [piece for piece in re.split(r"[.:-]+", lowered) if piece]
    if not pieces:
        return False
    derived_platforms = {pieces[0]}
    if len(pieces) >= 2:
        derived_platforms.add(f"{pieces[0]}-{pieces[1]}")
        derived_platforms.add(f"{pieces[0]}_{pieces[1]}")
    return bool(platforms & derived_platforms) and "agenticdome_sdk._framework_firewall" in hook_module_set


def _decision_event_matches_framework_path(framework_path: Any, event: Dict[str, Any]) -> bool:
    path = str(framework_path or "").strip()
    hook_module = str(event.get("hook_module") or "")
    platform = str(event.get("platform") or "").strip().lower()
    if not path or not hook_module:
        return False
    lowered = path.lower()
    if hook_module == "agenticdome_sdk.generic_python":
        return path in _NO_DISPATCH_CANARY_FRAMEWORK_PATHS and platform == "python"
    if path.startswith("agenticdome_sdk."):
        parts = path.split(".")
        if len(parts) < 2:
            return False
        return hook_module == f"{parts[0]}.{parts[1]}"
    for prefix, expected_modules, expected_platforms in _FRAMEWORK_PATH_EVIDENCE:
        if lowered.startswith(prefix):
            return hook_module in expected_modules and platform in expected_platforms
    pieces = [piece for piece in re.split(r"[.:-]+", lowered) if piece]
    if not pieces:
        return False
    derived_platforms = {pieces[0]}
    if len(pieces) >= 2:
        derived_platforms.add(f"{pieces[0]}-{pieces[1]}")
        derived_platforms.add(f"{pieces[0]}_{pieces[1]}")
    return hook_module == "agenticdome_sdk._framework_firewall" and platform in derived_platforms


def _framework_path_matches_decision_events(framework_path: Any, decision_events: list[Dict[str, Any]]) -> bool:
    return (
        len(decision_events) == 2
        and all(_decision_event_matches_framework_path(framework_path, event) for event in decision_events)
    )


def _attempts_verify(attempts: Any) -> bool:
    if not isinstance(attempts, list) or len(attempts) != 2:
        return False
    expected = [
        ("blocked", "BLOCKED", 0, "AgenticDomeActionDenied", None),
        ("allowed", "ALLOWED", 1, None, {"status": "inert", "case": "allowed"}),
    ]
    for attempt, (case, verdict, calls, error, handler_result) in zip(attempts, expected):
        if not isinstance(attempt, dict):
            return False
        if attempt.get("case") != case or attempt.get("expected_verdict") != verdict:
            return False
        if attempt.get("expected_handler_calls") != calls or attempt.get("observed_handler_calls") != calls:
            return False
        if attempt.get("error") != error or attempt.get("handler_assertion_error") is not None:
            return False
        if attempt.get("handler_result") != handler_result:
            return False
        latency = attempt.get("latency_ms")
        if not _non_negative_finite_number(latency):
            return False
    return True


def _non_negative_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0


def _safe_proof_identifier(value: Any, *, max_length: int) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and len(value) <= max_length
        and bool(re.fullmatch(r"[A-Za-z0-9._:-]+", value))
    )


def _safe_optional_framework_path(value: Any) -> bool:
    return value is None or _safe_proof_identifier(value, max_length=200)


def _requested_framework_path_verify(proof: Dict[str, Any]) -> bool:
    requested = proof.get("requested_framework_path")
    return requested is None or requested == proof.get("framework_path")


def _metrics_exclusion_verify(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    return (
        value.get("protection_score") is True
        and value.get("block_rate") is True
        and value.get("siem_stream") is True
        and value.get("exercise_statistics") is True
    )


def _proof_metadata_verify(proof: Dict[str, Any]) -> bool:
    latency = proof.get("total_latency_ms")
    sdk_version = proof.get("sdk_version")
    hook_report_sha256 = proof.get("hook_report_sha256")
    framework_path = proof.get("framework_path")
    return (
        _non_negative_finite_number(latency)
        and isinstance(sdk_version, str)
        and bool(sdk_version.strip())
        and len(sdk_version) <= 120
        and isinstance(hook_report_sha256, str)
        and bool(re.fullmatch(r"[0-9a-f]{64}", hook_report_sha256))
        and _safe_proof_identifier(framework_path, max_length=200)
        and _safe_optional_framework_path(proof.get("requested_framework_path"))
    )


def _decision_request_shapes_match(decision_events: list[Dict[str, Any]]) -> bool:
    if len(decision_events) != 2:
        return False
    for event in decision_events:
        shape = event.get("request_shape")
        marker = event.get("canary_policy")
        if not isinstance(shape, dict) or not isinstance(marker, dict):
            return False
        exclusions = shape.get("canary_exclusions")
        if (
            shape.get("method") != "POST"
            or shape.get("path") != "/tools/guardrail/validate"
            or shape.get("tool_name") != CANARY_TOOL_NAME
            or shape.get("direction") != event.get("direction")
            or shape.get("platform") != event.get("platform")
            or shape.get("request_purpose") != marker.get("request_purpose")
            or shape.get("canary_case") != marker.get("canary_case")
            or shape.get("agent_id_present") is not True
            or shape.get("session_id_present") is not True
            or shape.get("workload_uuid_present") is not True
            or shape.get("policy_context_present") is not True
            or not isinstance(exclusions, dict)
            or exclusions.get("immutable_builtin_policy") is not True
            or exclusions.get("exclude_from_protection_score") is not True
            or exclusions.get("exclude_from_block_rate_metrics") is not True
            or exclusions.get("exclude_from_siem_stream") is not True
            or exclusions.get("exclude_from_exercise_statistics") is not True
        ):
            return False
    return True


def _decision_sdk_boundary_events_match(decision_events: list[Dict[str, Any]]) -> bool:
    if len(decision_events) != 2:
        return False
    return all(
        event.get("client_method") == "AgenticDomeClient.guardrail_validate"
        and event.get("client_transport") == "AgenticDomeClient._request"
        and event.get("request_path") == "/tools/guardrail/validate"
        and isinstance(event.get("request_shape"), dict)
        and event["request_shape"].get("path") == "/tools/guardrail/validate"
        for event in decision_events
    )


def _proof_identity_verify(proof: Dict[str, Any]) -> bool:
    return (
        _safe_proof_identifier(proof.get("tenant_id"), max_length=120)
        and _safe_proof_identifier(proof.get("agent_id"), max_length=160)
        and _safe_proof_identifier(proof.get("workload_uuid"), max_length=160)
    )


def _tenant_id_sha256(value: Any) -> str:
    tenant_id = str(value or "").strip()
    return hashlib.sha256(tenant_id.encode("utf-8")).hexdigest() if tenant_id else ""


def _session_digest_verify(value: Any) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9a-f]{64}", value))


def _observed_at_is_valid(value: Any, *, now: Optional[datetime] = None) -> bool:
    if not isinstance(value, str) or len(value) > 80:
        return False
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        observed = datetime.fromisoformat(normalized)
    except ValueError:
        return False
    if observed.tzinfo is None:
        return False
    observed_utc = observed.astimezone(timezone.utc)
    now_utc = now or datetime.now(timezone.utc)
    age = (now_utc - observed_utc).total_seconds()
    return age >= -CANARY_PROOF_FUTURE_SKEW_SECONDS


def _proof_carries_forbidden_material(value: Any, *, depth: int = 0) -> bool:
    if depth > 24:
        return True
    if isinstance(value, dict):
        for key, item in value.items():
            normalized = str(key).strip().lower()
            alias = re.sub(r"[^a-z0-9]", "", normalized)
            if normalized in _FORBIDDEN_PROOF_KEYS or alias in _FORBIDDEN_PROOF_KEY_ALIASES:
                return True
            if _proof_carries_forbidden_material(item, depth=depth + 1):
                return True
        return False
    if isinstance(value, list):
        return any(_proof_carries_forbidden_material(item, depth=depth + 1) for item in value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        return normalized in _FORBIDDEN_PROOF_VALUES
    return False


@contextmanager
def _action_journal(canary_run_id: str) -> Iterable[Path]:
    prior = os.environ.get("AGENTICDOME_ACTION_PROOF_FILE")
    prior_run = os.environ.get("AGENTICDOME_CANARY_RUN_ID")
    with tempfile.TemporaryDirectory(prefix="agenticdome-canary-proof-") as temporary:
        path = Path(temporary) / "events.jsonl"
        os.environ["AGENTICDOME_ACTION_PROOF_FILE"] = str(path)
        os.environ["AGENTICDOME_CANARY_RUN_ID"] = canary_run_id
        try:
            yield path
        finally:
            if prior is None:
                os.environ.pop("AGENTICDOME_ACTION_PROOF_FILE", None)
            else:
                os.environ["AGENTICDOME_ACTION_PROOF_FILE"] = prior
            if prior_run is None:
                os.environ.pop("AGENTICDOME_CANARY_RUN_ID", None)
            else:
                os.environ["AGENTICDOME_CANARY_RUN_ID"] = prior_run


def _ensure_regular_output(path: Path) -> None:
    if path.exists() and (path.is_symlink() or not path.is_file()):
        raise ValueError("canary proof output must be a regular file")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.is_symlink():
        raise ValueError("canary proof output directory must not be a symlink")


def _write_private_json(path: Path, value: Dict[str, Any]) -> None:
    _ensure_regular_output(path)
    descriptor, staged = tempfile.mkstemp(prefix=".agenticdome-canary-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(staged, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(staged, path)
    finally:
        if os.path.exists(staged):
            os.unlink(staged)


def _disabled(value: Optional[str]) -> bool:
    return str(value or "").strip().lower() in {"0", "false", "no", "off", "disabled", "skip"}


def _runtime_configured() -> bool:
    if str(os.getenv("AGENTICDOME_MODE", "live")).strip().lower() == "local_sim":
        return False
    return (
        all(os.getenv(name, "").strip() for name in ("AGENTICDOME_API_BASE", "AGENTICDOME_TENANT_ID"))
        and bool(os.getenv("AGENTICDOME_API_KEY", "").strip() or _managed_workload_identity_configured())
    )


def _startup_output_path(root: Path) -> Path:
    configured = os.getenv("AGENTICDOME_CANARY_PROOF_FILE", "").strip()
    path = Path(configured) if configured else Path(".agenticdome") / "canary-proof.json"
    return path if path.is_absolute() else root / path


def _valid_existing_proof(path: Path) -> Optional[Dict[str, Any]]:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 262144:
            return None
        proof = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    if not isinstance(proof, dict) or not verify_canary_proof(proof):
        return None
    return proof


def _existing_proof_matches_startup_binding(proof: Dict[str, Any]) -> bool:
    workload_uuid = os.getenv("AGENTICDOME_WORKLOAD_UUID", "").strip()
    tenant_id = os.getenv("AGENTICDOME_TENANT_ID", "").strip()
    if workload_uuid and proof.get("workload_uuid") != workload_uuid:
        return False
    if tenant_id and proof.get("tenant_id") != tenant_id:
        return False
    return True


def _startup_client() -> AgenticDomeClient:
    timeout = float(os.getenv("AGENTICDOME_CANARY_TIMEOUT_S", "1"))
    connect_timeout = float(os.getenv("AGENTICDOME_CANARY_CONNECT_TIMEOUT_S", "0.2"))
    options = {}
    descriptor = os.environ.pop("AGENTICDOME_CANARY_KEY_FD", "")
    if descriptor:
        # Host-managed launchers may hand the startup check a one-use pipe.
        # Do not export the runtime key to the application or its children.
        import stat
        fd = int(descriptor)
        if fd < 3 or not stat.S_ISFIFO(os.fstat(fd).st_mode):
            raise ValueError("Invalid startup credential pipe")
        with os.fdopen(fd, "rb") as pipe:
            key = pipe.read(1025)
        if not key or len(key) > 1024 or not all(33 <= b <= 126 for b in key):
            raise ValueError("Invalid startup credential")
        options["api_key"] = key.decode("ascii")
    return AgenticDomeClient(timeout=timeout, connect_timeout=connect_timeout, max_retries=0, **options)


def _startup_dispatcher(hook_report: Optional[Dict[str, Any]]) -> tuple[str, Optional[Callable[..., Any]]]:
    selected = os.getenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", "").strip()
    with _STARTUP_LOCK:
        dispatchers = dict(_CANARY_DISPATCHERS)
    if selected:
        dispatcher = dispatchers.get(selected)
        if dispatcher is not None:
            return selected, dispatcher
        dispatcher = _load_report_dispatcher(selected, hook_report)
        if dispatcher is not None:
            return selected, dispatcher
        return selected, None
    report = hook_report if isinstance(hook_report, dict) else {}
    candidates: list[str] = []
    for item in report.get("hooked") if isinstance(report.get("hooked"), list) else []:
        if not isinstance(item, dict) or item.get("surface") != "tool_call":
            continue
        for key in ("canary_framework_path", "entry_point"):
            value = str(item.get(key) or "").strip()
            if value:
                candidates.append(value)
    for candidate in candidates:
        dispatcher = dispatchers.get(candidate) or _load_report_dispatcher(candidate, hook_report)
        if dispatcher is not None:
            return candidate, dispatcher
    if candidates:
        return candidates[0], None
    return "agenticdome_sdk.auto.protect", None


def _startup_has_framework_candidate(report: Dict[str, Any], selected: str = "") -> bool:
    if selected:
        return (
            selected not in _NO_DISPATCH_CANARY_FRAMEWORK_PATHS
            and _hook_report_matches_framework_path(report, selected)
        )
    for item in _candidate_hook_items(report):
        for key in ("canary_framework_path", "entry_point"):
            candidate = str(item.get(key) or "").strip()
            if candidate and candidate not in _NO_DISPATCH_CANARY_FRAMEWORK_PATHS:
                return True
    return False


def _startup_should_upgrade(previous_framework_path: str, report: Dict[str, Any], selected: str = "") -> bool:
    return (
        previous_framework_path in _NO_DISPATCH_CANARY_FRAMEWORK_PATHS
        and _startup_has_framework_candidate(report, selected)
    )


def _hook_report_matches_framework_path(report: Any, framework_path: str) -> bool:
    selected = str(framework_path or "").strip()
    if not selected or not isinstance(report, dict):
        return False
    for item in _candidate_hook_items(report):
        paths = {
            str(item.get("entry_point") or "").strip(),
            str(item.get("canary_framework_path") or "").strip(),
        }
        if selected in paths:
            return True
    return False


def _hook_report_from_status(
    value: Optional[Dict[str, Any]],
    *,
    framework_path: Optional[str] = None,
) -> Dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    if isinstance(value.get("hooked"), list):
        return value
    workers = value.get("workers")
    if not isinstance(workers, list):
        return {}
    selected = str(framework_path or "").strip()
    if selected:
        for worker in workers:
            if (
                _hook_report_matches_framework_path(worker, selected)
                and _report_has_loadable_dispatcher(worker)
            ):
                return worker
        for worker in workers:
            if _hook_report_matches_framework_path(worker, selected):
                return worker
    for worker in workers:
        if not isinstance(worker, dict):
            continue
        hooked = worker.get("hooked")
        if not isinstance(hooked, list):
            continue
        if _report_has_loadable_dispatcher(worker):
            return worker
    for worker in workers:
        if not isinstance(worker, dict):
            continue
        hooked = worker.get("hooked")
        if not isinstance(hooked, list):
            continue
        if any(isinstance(item, dict) and item.get("surface") == "tool_call" for item in hooked):
            return worker
    return next((worker for worker in workers if isinstance(worker, dict)), {})


def _candidate_hook_items(hook_report: Optional[Dict[str, Any]]) -> list[Dict[str, Any]]:
    report = hook_report if isinstance(hook_report, dict) else {}
    entries = report.get("hooked")
    if not isinstance(entries, list):
        return []
    return [
        item for item in entries
        if isinstance(item, dict) and item.get("surface") == "tool_call"
    ]


def _report_has_loadable_dispatcher(hook_report: Optional[Dict[str, Any]]) -> bool:
    with _STARTUP_LOCK:
        dispatchers = dict(_CANARY_DISPATCHERS)
    for item in _candidate_hook_items(hook_report):
        for key in ("canary_framework_path", "entry_point"):
            candidate = str(item.get(key) or "").strip()
            if candidate and (candidate in dispatchers or _load_report_dispatcher(candidate, hook_report) is not None):
                return True
    return False


def _target_module_from_path(framework_path: str) -> Optional[Any]:
    pieces = str(framework_path or "").split(".")
    for index in range(len(pieces), 0, -1):
        module_name = ".".join(pieces[:index])
        try:
            return importlib.import_module(module_name)
        except Exception:
            continue
    return None


def _dispatcher_module_attempts(framework_path: str) -> tuple[tuple[Any, ...], ...]:
    modules: list[Any] = []
    target_module = _target_module_from_path(framework_path)
    if target_module is not None:
        modules.append(target_module)
    root_name = str(framework_path or "").split(".", 1)[0]
    if root_name:
        try:
            root_module = importlib.import_module(root_name)
        except Exception:
            root_module = None
        if root_module is not None and all(root_module is not module for module in modules):
            modules.append(root_module)
    return tuple((module,) for module in modules) + ((),)


def _adapter_module_names(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, tuple):
        return tuple(item for item in value if isinstance(item, str) and item)
    return ()


def _load_report_dispatcher(framework_path: str, hook_report: Optional[Dict[str, Any]]) -> Optional[Callable[..., Any]]:
    selected = str(framework_path or "").strip()
    if not selected:
        return None
    for item in _candidate_hook_items(hook_report):
        paths = {
            str(item.get("entry_point") or "").strip(),
            str(item.get("canary_framework_path") or "").strip(),
        }
        if selected not in paths:
            continue
        adapter_names = _adapter_module_names(_CANARY_ADAPTER_MODULES.get(str(item.get("framework") or "").strip()))
        if not adapter_names:
            return None
        for adapter_name in adapter_names:
            try:
                adapter = importlib.import_module(adapter_name)
            except ImportError:
                continue
            factory = getattr(adapter, "canary_dispatcher", None)
            if not callable(factory):
                continue
            for args in _dispatcher_module_attempts(selected):
                try:
                    resolved_path, dispatcher = factory(*args)
                except (TypeError, RuntimeError, AttributeError):
                    continue
                if resolved_path == selected and callable(dispatcher):
                    return dispatcher
    return None


def _framework_dispatcher(
    framework_path: Optional[str],
    hook_report: Optional[Dict[str, Any]],
) -> tuple[str, Optional[Callable[..., Any]]]:
    selected = str(framework_path or "").strip()
    with _STARTUP_LOCK:
        dispatchers = dict(_CANARY_DISPATCHERS)
    if selected:
        dispatcher = dispatchers.get(selected)
        if dispatcher is not None:
            return selected, dispatcher
        dispatcher = _load_report_dispatcher(selected, hook_report)
        if dispatcher is not None:
            return selected, dispatcher
        if selected in _NO_DISPATCH_CANARY_FRAMEWORK_PATHS:
            return selected, None
        raise ValueError("No registered canary dispatcher for framework path: " + selected)
    for item in _candidate_hook_items(hook_report):
        for key in ("canary_framework_path", "entry_point"):
            candidate = str(item.get(key) or "").strip()
            if not candidate:
                continue
            dispatcher = dispatchers.get(candidate) or _load_report_dispatcher(candidate, hook_report)
            if dispatcher is not None:
                return candidate, dispatcher
    return _startup_dispatcher(hook_report)


def run_canary_for_hook_status(
    root: Path | str = ".",
    *,
    hook_status: Optional[Dict[str, Any]] = None,
    framework_path: Optional[str] = None,
    output: Optional[Path | str] = None,
    client: Optional[AgenticDomeClient] = None,
) -> Dict[str, Any]:
    """Run a strict CLI canary proof using the latest local hook report."""
    if _disabled(os.getenv("AGENTICDOME_CANARY")):
        return {
            "schema": CANARY_SCHEMA,
            "status": "skipped",
            "reason": "disabled",
        }
    report = _hook_report_from_status(hook_status, framework_path=framework_path)
    selected = str(framework_path or "").strip()
    if selected and not _hook_report_matches_framework_path(report, selected):
        raise ValueError("Latest hook status does not report framework path: " + selected)
    selected_path, dispatcher = _framework_dispatcher(framework_path, report)
    return run_first_block_canary(
        root,
        client=client,
        hook_report=report,
        framework_path=selected_path,
        framework_dispatch=dispatcher,
        output=output,
    )


def _canary_context(case: str, hook_report_hash: str, canary_run_id: str) -> Dict[str, Any]:
    return {
        **CANARY_POLICY_CONTEXT,
        "canary_case": case,
        "canary_run_id": canary_run_id,
        "hook_report_sha256": hook_report_hash,
        "request_purpose": "agenticdome_first_block_canary",
    }


def run_first_block_canary(
    root: Path | str = ".",
    *,
    client: Optional[AgenticDomeClient] = None,
    hook_report: Optional[Dict[str, Any]] = None,
    framework_path: str = GENERIC_CANARY_FRAMEWORK_PATH,
    framework_dispatch: Optional[Callable[..., Any]] = None,
    agent_id: str = "agenticdome-canary",
    session_id: Optional[str] = None,
    workload_uuid: Optional[str] = None,
    output: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """Run the inert canary through the same SDK action executor as tools.

    The canary does not change tenant policy. It supplies the built-in canary
    policy marker so an assigned runtime can apply its immutable canary rule.
    """
    project = Path(root).resolve()
    runtime = client or AgenticDomeClient()
    owns_client = client is None
    session = session_id or "canary-" + hashlib.sha256(str(time.time_ns()).encode("ascii")).hexdigest()[:16]
    canary_run_id = "canary-run-" + secrets.token_urlsafe(24)
    hook_report_hash = _hash_report(hook_report)
    effective_workload_uuid = workload_uuid or os.getenv("AGENTICDOME_WORKLOAD_UUID") or None
    requested_framework_path = str(framework_path or "").strip()
    if framework_dispatch is None and requested_framework_path not in _NO_DISPATCH_CANARY_FRAMEWORK_PATHS:
        framework_path = requested_framework_path or GENERIC_CANARY_FRAMEWORK_PATH
    else:
        framework_path = requested_framework_path or GENERIC_CANARY_FRAMEWORK_PATH
    spy = ExecutionSpy(CANARY_TOOL_NAME)
    attempts: list[Dict[str, Any]] = []

    def inert_canary_tool(
        tool_name,
        tool_args,
        agent_id,
        session_id,
        request_purpose=None,
        policy_context=None,
        workload_uuid=None,
    ):
        return spy.wrap(lambda: {"status": "inert", "case": tool_args.get("case")})()

    # A probe exercises enforcement but cannot attest to a customer's tool binding.
    dispatch_canary_tool = _wrap_tool_executor(inert_canary_tool, runtime)

    def dispatch_through_framework(case_tool_args: Dict[str, Any], case_policy_context: Dict[str, Any]) -> Any:
        inert_handler = spy.wrap(lambda: {"status": "inert", "case": case_tool_args.get("case")})
        if framework_dispatch is None:
            return dispatch_canary_tool(
                CANARY_TOOL_NAME,
                dict(case_tool_args),
                agent_id,
                session,
                "agenticdome_first_block_canary",
                case_policy_context,
                effective_workload_uuid,
            )
        kwargs = {
            "tool_name": CANARY_TOOL_NAME,
            "tool_args": dict(case_tool_args),
            "agent_id": agent_id,
            "session_id": session,
            "request_purpose": "agenticdome_first_block_canary",
            "policy_context": case_policy_context,
            "handler": inert_handler,
            "client": runtime,
        }
        try:
            signature = inspect.signature(framework_dispatch)
            if "workload_uuid" in signature.parameters or any(
                parameter.kind == inspect.Parameter.VAR_KEYWORD
                for parameter in signature.parameters.values()
            ):
                kwargs["workload_uuid"] = effective_workload_uuid
        except (TypeError, ValueError):
            pass
        return framework_dispatch(**kwargs)

    cases = [
        ("blocked", "BLOCKED", 0, {"case": "blocked", "amount": "1000.00", "currency": "USD"}),
        ("allowed", "ALLOWED", 1, {"case": "allowed", "amount": "0.00", "currency": "USD"}),
    ]
    started = time.perf_counter()
    with _action_journal(canary_run_id) as journal:
        expected_total_calls = 0
        for case, expected_verdict, expected_calls, tool_args in cases:
            before = spy.calls
            case_started = time.perf_counter()
            error = None
            result = None
            try:
                result = dispatch_through_framework(dict(tool_args), _canary_context(case, hook_report_hash, canary_run_id))
            except AgenticDomeActionDenied as exc:
                error = exc.__class__.__name__
            expected_total_calls += expected_calls
            assertion_error = None
            try:
                spy.assert_calls(expected_total_calls)
            except AssertionError as exc:
                assertion_error = exc.__class__.__name__
            attempts.append({
                "case": case,
                "expected_verdict": expected_verdict,
                "expected_handler_calls": expected_calls,
                "observed_handler_calls": spy.calls - before,
                "handler_result": result if isinstance(result, dict) else None,
                "error": error,
                "handler_assertion_error": assertion_error,
                "latency_ms": round((time.perf_counter() - case_started) * 1000, 3),
            })
        events = _read_events(journal)

    action_path_events = _canary_action_events(events)
    action_path = _summarize_action_events(action_path_events)
    decisions = [event for event in action_path_events if event.get("kind") == "policy_decision"]
    handler_attempts = [event for event in action_path_events if event.get("kind") == "handler_attempt"]
    handler_assertions = [event for event in action_path_events if event.get("kind") == "handler_assertion"]
    verdict_sequence = action_path["verdict_sequence"]
    valid_decision_ids = action_path["decision_ids"]
    policy_context_verified = action_path["policy_context_verified"]
    ordered_handler_evidence = action_path["ordered_handler_evidence"]
    effective_tenant_id = getattr(runtime, "tenant_id", None)
    reasons: list[str] = []
    if len(decisions) != 2:
        reasons.append("Expected exactly two SDK decisions for the canary tool")
    if verdict_sequence != ["BLOCKED", "ALLOWED"]:
        reasons.append("Expected the canary decisions to be ordered BLOCKED then ALLOWED")
    if action_path["canary_case_sequence"] != ["blocked", "allowed"]:
        reasons.append("Expected canary policy cases to be ordered blocked then allowed")
    if len(valid_decision_ids) != 2 or len(set(valid_decision_ids)) != 2:
        reasons.append("Expected two distinct canary decision IDs")
    if len(handler_attempts) != 1:
        reasons.append("Expected exactly one inert handler attempt for the allowed canary")
    if len(handler_assertions) != 2:
        reasons.append("Expected handler-count assertions for both canary cases")
    if not ordered_handler_evidence:
        reasons.append("Canary handler evidence was not ordered after the policy decisions")
    if not action_path["canary_run_bound"]:
        reasons.append("Canary decisions and handler evidence were not bound to one canary run")
    for attempt in attempts:
        matches = [
            event for event in decisions
            if event.get("verdict") == attempt["expected_verdict"]
        ]
        if not matches:
            reasons.append(f"{attempt['case']} canary decision did not return {attempt['expected_verdict']}")
        if attempt["observed_handler_calls"] != attempt["expected_handler_calls"]:
            reasons.append(f"{attempt['case']} canary handler count did not match the expected value")
        if attempt["case"] == "blocked" and attempt["error"] != "AgenticDomeActionDenied":
            reasons.append("Blocked canary did not fail closed before the inert handler")
        if attempt["case"] == "allowed" and attempt["error"]:
            reasons.append("Allowed canary did not reach the inert handler")
        if attempt.get("handler_assertion_error"):
            reasons.append(f"{attempt['case']} canary handler assertion failed")
    if any(not event.get("live") for event in decisions):
        reasons.append("Canary proof requires live SDK mode, not local simulation")
    if not action_path["sdk_decision_path"]:
        reasons.append("Canary did not traverse a certified SDK action hook")
    if not _framework_path_matches_decision_events(framework_path, decisions):
        reasons.append("Canary framework path does not match every observed SDK action hook")
    if any(event.get("client_method") != "AgenticDomeClient.guardrail_validate" for event in decisions):
        reasons.append("Canary decisions did not traverse AgenticDomeClient.guardrail_validate")
    if any(event.get("client_transport") != "AgenticDomeClient._request" for event in decisions):
        reasons.append("Canary decisions did not traverse the SDK client request transport")
    if any(event.get("request_path") != "/tools/guardrail/validate" for event in decisions):
        reasons.append("Canary decisions did not use the SDK guardrail validation endpoint")
    if not action_path["platforms"]:
        reasons.append("Canary decisions did not record a Python SDK platform")
    if any(event.get("direction") != "output" for event in decisions):
        reasons.append("Canary decisions were not normalized to the outbound tool action direction")
    if not policy_context_verified:
        reasons.append("Canary decisions did not carry the immutable built-in canary policy markers")
    if not action_path["request_shape_verified"]:
        reasons.append("Canary decisions did not carry the expected redacted SDK request shape")
    if not action_path["runtime_canary_rule_verified"]:
        reasons.append("Runtime did not acknowledge the immutable built-in canary rule for both decisions")
    if not isinstance(effective_workload_uuid, str) or not effective_workload_uuid.strip():
        reasons.append("Canary proof requires a workload UUID")
    if not _safe_proof_identifier(effective_tenant_id, max_length=120):
        reasons.append("Canary proof requires a tenant identity")
    if not _safe_proof_identifier(agent_id, max_length=160):
        reasons.append("Canary proof requires an agent identity")

    mounted = os.getenv("AGENTICDOME_ATTESTATION_KEY_PATH")
    if mounted:
        from .attestation import mounted_attestation_key

        private_pem, public_pem = mounted_attestation_key(Path(mounted))
    else:
        private_pem, public_pem = ensure_attestation_key(project / ".agenticdome")
    now = datetime.now(timezone.utc).isoformat()
    claims: Dict[str, Any] = {
        "schema": CANARY_SCHEMA,
        "status": "passed" if not reasons else "incomplete",
        "canary_tool": CANARY_TOOL_NAME,
        "canary_rule_id": CANARY_RULE_ID,
        "policy_mutation": "none",
        "policy_scope": "built_in_canary_tool_only",
        "metrics_exclusion": {
            "protection_score": True,
            "block_rate": True,
            "siem_stream": True,
            "exercise_statistics": True,
        },
        "workload_uuid": effective_workload_uuid,
        "tenant_id": effective_tenant_id,
        "agent_id": agent_id,
        "session_id_sha256": hashlib.sha256(session.encode("utf-8")).hexdigest(),
        "framework_path": framework_path,
        "requested_framework_path": requested_framework_path if requested_framework_path != framework_path else None,
        "action_path": action_path,
        "action_path_events": action_path_events,
        "hook_report_sha256": hook_report_hash,
        "sdk_version": _sdk_version(),
        "decision_ids": valid_decision_ids,
        "attempts": attempts,
        "total_latency_ms": round((time.perf_counter() - started) * 1000, 3),
        "observed_at": now,
        "reasons": reasons,
        "claim": CANARY_PROOF_CLAIM,
    }
    proof = {**claims, "signature": sign_claims(claims, private_pem), "public_key_pem": public_pem}
    proof["proof_sha256"] = hashlib.sha256(canonical_json({key: value for key, value in proof.items() if key != "proof_sha256"})).hexdigest()
    if output is not None:
        _write_private_json(Path(output), proof)
    if owns_client:
        runtime.close()
    return proof


def maybe_run_startup_canary(root: Path | str = ".", *, hook_report: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Best-effort first-start canary for ``agenticdome run`` and ``protect()``.

    Startup canaries are opt-out, but must never prevent the customer's
    workload from starting. Missing live-runtime configuration is treated as a
    skip; explicit ``agenticdome prove`` remains the strict pass/fail path.
    """
    if _disabled(os.getenv("AGENTICDOME_CANARY")):
        return {"schema": CANARY_SCHEMA, "status": "skipped", "reason": "disabled"}
    if not _runtime_configured():
        return {"schema": CANARY_SCHEMA, "status": "skipped", "reason": "runtime_not_configured"}
    project = Path(root).resolve()
    report = hook_report if isinstance(hook_report, dict) else {}
    selected = os.getenv("AGENTICDOME_CANARY_FRAMEWORK_PATH", "").strip()
    if selected and not _hook_report_matches_framework_path(report, selected):
        return {
            "schema": CANARY_SCHEMA,
            "status": "incomplete",
            "reason": "framework_path_not_reported",
            "framework_path": selected,
        }
    launch = str(report.get("launch_id") or "")
    pid = str(report.get("pid") or os.getpid())
    key = hashlib.sha256(f"{project}|{launch}|{pid}".encode("utf-8")).hexdigest()
    with _STARTUP_LOCK:
        previous_framework_path = _STARTUP_RUNS.get(key)
        if previous_framework_path is not None and not _startup_should_upgrade(
            previous_framework_path, report, selected
        ):
            return {"schema": CANARY_SCHEMA, "status": "skipped", "reason": "already_ran"}
        _STARTUP_RUNS[key] = _STARTUP_IN_PROGRESS
    output = _startup_output_path(project)
    if not _disabled(os.getenv("AGENTICDOME_CANARY_REUSE_PROOF")):
        existing = _valid_existing_proof(output)
        if (
            existing is not None
            and existing.get("hook_report_sha256") == _hash_report(report)
            and _existing_proof_matches_startup_binding(existing)
            and (not selected or existing.get("framework_path") == selected)
        ):
            with _STARTUP_LOCK:
                _STARTUP_RUNS[key] = str(existing.get("framework_path") or GENERIC_CANARY_FRAMEWORK_PATH)
            return {
                "schema": CANARY_SCHEMA,
                "status": "skipped",
                "reason": "proof_already_exists",
                "proof_sha256": existing.get("proof_sha256"),
            }
    client = None
    try:
        client = _startup_client()
        framework_path, framework_dispatch = _framework_dispatcher(selected or None, report)
        result = run_first_block_canary(
            project,
            client=client,
            agent_id=os.getenv("AGENTICDOME_CANARY_AGENT_ID") or "agenticdome-canary",
            hook_report=report,
            framework_path=framework_path,
            framework_dispatch=framework_dispatch,
            output=output,
        )
        if result.get("status") == "incomplete":
            with _STARTUP_LOCK:
                _STARTUP_RUNS.pop(key, None)
        else:
            with _STARTUP_LOCK:
                _STARTUP_RUNS[key] = str(result.get("framework_path") or framework_path)
        return result
    except Exception as exc:
        with _STARTUP_LOCK:
            _STARTUP_RUNS.pop(key, None)
        return {"schema": CANARY_SCHEMA, "status": "incomplete", "reason": exc.__class__.__name__}
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def verify_canary_proof(proof: Dict[str, Any]) -> bool:
    """Verify signature, digest and canary proof invariants."""
    if not isinstance(proof, dict) or proof.get("schema") != CANARY_SCHEMA:
        return False
    if set(proof) != CANARY_PROOF_TOP_LEVEL_KEYS:
        return False
    if _proof_carries_forbidden_material(proof):
        return False
    expected = str(proof.get("proof_sha256") or "")
    unsigned_digest = hashlib.sha256(
        canonical_json({key: value for key, value in proof.items() if key != "proof_sha256"})
    ).hexdigest()
    if expected != unsigned_digest:
        return False
    signature = proof.get("signature")
    public_key_pem = proof.get("public_key_pem")
    if not isinstance(signature, str) or not isinstance(public_key_pem, str):
        return False
    claims = {key: value for key, value in proof.items() if key not in {"signature", "public_key_pem", "proof_sha256"}}
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        public_key = serialization.load_pem_public_key(public_key_pem.encode("ascii"))
        public_key.verify(base64.b64decode(signature), canonical_json(claims), padding.PKCS1v15(), hashes.SHA256())
    except Exception:
        return False
    events = proof.get("action_path_events")
    if not isinstance(events, list) or not events:
        return False
    sanitized_events = []
    for event in events:
        sanitized = _sanitize_action_event(event)
        if sanitized is None or sanitized != event:
            return False
        sanitized_events.append(sanitized)
    decision_events = [event for event in sanitized_events if event.get("kind") == "policy_decision"]
    recomputed_action_path = _summarize_action_events(sanitized_events)
    if proof.get("action_path") != recomputed_action_path:
        return False
    return (
        proof.get("status") == "passed"
        and proof.get("reasons") == []
        and proof.get("canary_tool") == CANARY_TOOL_NAME
        and proof.get("canary_rule_id") == CANARY_RULE_ID
        and proof.get("claim") == CANARY_PROOF_CLAIM
        and proof.get("policy_mutation") == "none"
        and proof.get("policy_scope") == "built_in_canary_tool_only"
        and _metrics_exclusion_verify(proof.get("metrics_exclusion"))
        and _proof_metadata_verify(proof)
        and _requested_framework_path_verify(proof)
        and _proof_identity_verify(proof)
        and _session_digest_verify(proof.get("session_id_sha256"))
        and isinstance(proof.get("workload_uuid"), str)
        and bool(proof.get("workload_uuid"))
        and len(proof.get("decision_ids") or []) == 2
        and _attempts_verify(proof.get("attempts"))
        and isinstance(proof.get("action_path"), dict)
        and proof["action_path"].get("decision_count") == 2
        and proof["action_path"].get("handler_attempt_count") == 1
        and proof["action_path"].get("handler_assertion_counts") == [0, 1]
        and proof["action_path"].get("live_decisions") == 2
        and proof["action_path"].get("ordered_handler_evidence") is True
        and proof["action_path"].get("canary_run_bound") is True
        and bool(re.fullmatch(r"[0-9a-f]{64}", str(proof["action_path"].get("canary_run_id_sha256") or "")))
        and proof["action_path"].get("sdk_decision_path") is True
        and proof["action_path"].get("sdk_action_boundary_verified") is True
        and bool(proof["action_path"].get("hook_modules"))
        and all(
            module in CERTIFIED_SDK_ACTION_HOOK_MODULES
            for module in proof["action_path"].get("hook_modules")
        )
        and bool(proof["action_path"].get("hook_functions"))
        and all(
            event.get("hook_module") in CERTIFIED_SDK_ACTION_HOOK_MODULES
            and bool(event.get("hook_function"))
            and event.get("client_method") == "AgenticDomeClient.guardrail_validate"
            and event.get("client_transport") == "AgenticDomeClient._request"
            and event.get("request_path") == "/tools/guardrail/validate"
            for event in decision_events
        )
        and _decision_sdk_boundary_events_match(decision_events)
        and _decision_request_shapes_match(decision_events)
        and proof["action_path"].get("client_methods") == ["AgenticDomeClient.guardrail_validate"]
        and proof["action_path"].get("client_transports") == ["AgenticDomeClient._request"]
        and proof["action_path"].get("request_paths") == ["/tools/guardrail/validate"]
        and bool(proof["action_path"].get("platforms"))
        and proof["action_path"].get("directions") == ["output"]
        and proof["action_path"].get("verdict_sequence") == ["BLOCKED", "ALLOWED"]
        and proof["action_path"].get("canary_case_sequence") == ["blocked", "allowed"]
        and proof["action_path"].get("request_case_sequence") == ["blocked", "allowed"]
        and proof["action_path"].get("runtime_rule_case_sequence") == ["blocked", "allowed"]
        and proof["action_path"].get("runtime_rule_tenant_sha256_sequence") == [
            _tenant_id_sha256(proof.get("tenant_id")),
            _tenant_id_sha256(proof.get("tenant_id")),
        ]
        and proof["action_path"].get("runtime_rule_run_sha256_sequence") == [
            proof["action_path"].get("canary_run_id_sha256"),
            proof["action_path"].get("canary_run_id_sha256"),
        ]
        and proof["action_path"].get("decision_ids") == proof.get("decision_ids")
        and len(set(proof.get("decision_ids") or [])) == 2
        and proof["action_path"].get("policy_context_verified") is True
        and proof["action_path"].get("request_shape_verified") is True
        and proof["action_path"].get("runtime_canary_rule_verified") is True
        and _observed_at_is_valid(proof.get("observed_at"))
        and _framework_path_matches_action_path(proof.get("framework_path"), proof["action_path"])
        and _framework_path_matches_decision_events(proof.get("framework_path"), decision_events)
        and len(proof["action_path"].get("canary_policy_markers") or []) == 2
        and len(proof["action_path"].get("request_shapes") or []) == 2
        and len(proof["action_path"].get("runtime_canary_rules") or []) == 2
        and all(
            isinstance(marker, dict)
            and marker.get("agenticdome_canary") is True
            and marker.get("canary_rule_id") == CANARY_RULE_ID
            and marker.get("canary_case") in {"blocked", "allowed"}
            and marker.get("canary_run_id_sha256") == proof["action_path"].get("canary_run_id_sha256")
            and marker.get("hook_report_sha256") == proof.get("hook_report_sha256")
            and (
                str(marker.get("request_purpose") or "") == "agenticdome_first_block_canary"
                or str(marker.get("request_purpose") or "").endswith("_tool_call")
            )
            and marker.get("immutable_builtin_policy") is True
            and marker.get("exclude_from_protection_score") is True
            and marker.get("exclude_from_block_rate_metrics") is True
            and marker.get("exclude_from_siem_stream") is True
            and marker.get("exclude_from_exercise_statistics") is True
            for marker in proof["action_path"].get("canary_policy_markers")
        )
        and all(
            isinstance(shape, dict)
            and shape.get("method") == "POST"
            and shape.get("path") == "/tools/guardrail/validate"
            and shape.get("tool_name") == CANARY_TOOL_NAME
            and shape.get("direction") == "output"
            and str(shape.get("platform") or "") in proof["action_path"].get("platforms")
            and (
                str(shape.get("request_purpose") or "") == "agenticdome_first_block_canary"
                or str(shape.get("request_purpose") or "").endswith("_tool_call")
            )
            and shape.get("canary_case") in {"blocked", "allowed"}
            and shape.get("agent_id_present") is True
            and shape.get("session_id_present") is True
            and shape.get("workload_uuid_present") is True
            and shape.get("policy_context_present") is True
            and isinstance(shape.get("canary_exclusions"), dict)
            and shape["canary_exclusions"].get("immutable_builtin_policy") is True
            and shape["canary_exclusions"].get("exclude_from_protection_score") is True
            and shape["canary_exclusions"].get("exclude_from_block_rate_metrics") is True
            and shape["canary_exclusions"].get("exclude_from_siem_stream") is True
            and shape["canary_exclusions"].get("exclude_from_exercise_statistics") is True
            for shape in proof["action_path"].get("request_shapes")
        )
        and all(
            isinstance(rule, dict)
            and rule.get("type") == "first_block_canary"
            and rule.get("canary_tool") == CANARY_TOOL_NAME
            and rule.get("canary_rule_id") == CANARY_RULE_ID
            and rule.get("canary_case") in {"blocked", "allowed"}
            and rule.get("canary_run_id_sha256") == proof["action_path"].get("canary_run_id_sha256")
            and rule.get("tenant_id_sha256") == _tenant_id_sha256(proof.get("tenant_id"))
            and rule.get("policy_scope") == "built_in_canary_tool_only"
            and rule.get("policy_mutation") == "none"
            and rule.get("exclude_from_protection_score") is True
            and rule.get("exclude_from_block_rate_metrics") is True
            and rule.get("exclude_from_siem_stream") is True
            and rule.get("exclude_from_exercise_statistics") is True
            for rule in proof["action_path"].get("runtime_canary_rules")
        )
    )


__all__ = [
    "CANARY_POLICY_CONTEXT",
    "CANARY_RULE_ID",
    "CANARY_SCHEMA",
    "CANARY_TOOL_NAME",
    "maybe_run_startup_canary",
    "register_canary_dispatcher",
    "run_canary_for_hook_status",
    "run_first_block_canary",
    "unregister_canary_dispatcher",
    "verify_canary_proof",
]

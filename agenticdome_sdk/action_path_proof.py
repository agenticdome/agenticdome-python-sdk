"""Opt-in, source-free evidence for a customer-run action-path test.

The test must install ExecutionSpy around the actual business handler.  A
sidecar verdict on its own never proves that the handler did or did not run.
"""

from __future__ import annotations

import functools
import hashlib
import inspect
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence, Tuple


_ADAPTERS = frozenset({
    "crewai", "pydantic", "langgraph", "microsoft_agent_framework",
    "autogen", "microsoft_ai_foundry", "openai_agents", "claude",
    "smolagents", "agno", "google_adk", "llamaindex", "aws_bedrock",
    "mcp_host", "generic_python", "_auto_autogen", "_framework_firewall",
})
_CLIENT_TRANSPORT = ContextVar("agenticdome_action_proof_client_transport", default=None)
_GUARDRAIL_INVOCATION = ContextVar("agenticdome_action_proof_guardrail_invocation", default=None)


def begin_guardrail_invocation(client: Any) -> Any:
    """Scope SDK transport proof to one real guardrail_validate invocation."""
    if not os.environ.get("AGENTICDOME_ACTION_PROOF_FILE"):
        return None
    _CLIENT_TRANSPORT.set(None)
    return _GUARDRAIL_INVOCATION.set({"client_id": id(client), "nonce": object()})


def end_guardrail_invocation(token: Any) -> None:
    if token is None:
        return
    _CLIENT_TRANSPORT.set(None)
    try:
        _GUARDRAIL_INVOCATION.reset(token)
    except (LookupError, ValueError):
        _GUARDRAIL_INVOCATION.set(None)


def clear_client_transport_marker() -> None:
    if os.environ.get("AGENTICDOME_ACTION_PROOF_FILE"):
        _CLIENT_TRANSPORT.set(None)


def _hook_frame() -> Tuple[str, str]:
    frame = sys._getframe(2)
    generic = ("", "")
    try:
        while frame:
            module = str(frame.f_globals.get("__name__", ""))
            if module.startswith("agenticdome_sdk.") and module.rsplit(".", 1)[-1] in _ADAPTERS:
                if module != "agenticdome_sdk._framework_firewall":
                    return module, frame.f_code.co_name
                if not generic[0]:
                    generic = (module, frame.f_code.co_name)
            frame = frame.f_back
    finally:
        del frame
    return generic


def _guardrail_validate_client_id() -> Optional[int]:
    frame = sys._getframe(2)
    try:
        try:
            from .client import AgenticDomeClient

            expected_code = getattr(AgenticDomeClient.guardrail_validate, "__code__", None)
        except Exception:
            return False
        while frame:
            if (
                frame.f_globals.get("__name__") == "agenticdome_sdk.client"
                and frame.f_code.co_name == "guardrail_validate"
                and expected_code is not None
                and frame.f_code is expected_code
                and isinstance(frame.f_locals.get("self"), AgenticDomeClient)
            ):
                return id(frame.f_locals["self"])
            frame = frame.f_back
    finally:
        del frame
    return None


def mark_client_transport(*, client: Any, method: str, path: str, request_body: Optional[Dict[str, Any]]) -> None:
    """Record a redacted marker that the SDK client transport actually ran."""
    if not os.environ.get("AGENTICDOME_ACTION_PROOF_FILE"):
        return
    invocation = _GUARDRAIL_INVOCATION.get()
    if not isinstance(invocation, dict) or invocation.get("client_id") != id(client):
        return
    shape = _canary_request_shape(request_body, request_path=path)
    if shape is None:
        return
    _CLIENT_TRANSPORT.set({
        "client_id": id(client),
        "guardrail_nonce": invocation.get("nonce"),
        "method": str(method or "").upper(),
        "path": str(path or ""),
        "request_shape": shape,
    })


def _consume_client_transport(*, client_id: Optional[int], method: str, path: str,
                              request_body: Optional[Dict[str, Any]]) -> bool:
    marker = _CLIENT_TRANSPORT.get()
    if not isinstance(marker, dict) or client_id is None:
        return False
    invocation = _GUARDRAIL_INVOCATION.get()
    if not isinstance(invocation, dict):
        _CLIENT_TRANSPORT.set(None)
        return False
    expected_shape = _canary_request_shape(request_body, request_path=path)
    if expected_shape is None:
        _CLIENT_TRANSPORT.set(None)
        return False
    if (
        marker.get("client_id") == client_id
        and invocation.get("client_id") == client_id
        and marker.get("guardrail_nonce") is invocation.get("nonce")
        and marker.get("method") == str(method or "").upper()
        and marker.get("path") == path
        and marker.get("request_shape") == expected_shape
    ):
        _CLIENT_TRANSPORT.set(None)
        return True
    _CLIENT_TRANSPORT.set(None)
    return False


def _append_event(event: Dict[str, Any]) -> None:
    path = os.environ.get("AGENTICDOME_ACTION_PROOF_FILE", "")
    if not path or not os.path.isabs(path):
        return
    event = {"schema": "agenticdome.action-path-event.v1", **event}
    encoded = (json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(encoded) > 4096:
        return
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 262144:
                return
            os.write(fd, encoded)
        finally:
            os.close(fd)
    except OSError:
        # Proof is optional instrumentation; it must not change enforcement.
        return


def _canary_run_id_sha256(value: Any) -> Optional[str]:
    run_id = str(value or "")
    if not re.fullmatch(r"[A-Za-z0-9._:-]{16,160}", run_id):
        return None
    return hashlib.sha256(run_id.encode("utf-8")).hexdigest()


def _current_canary_run_binding() -> Dict[str, str]:
    digest = _canary_run_id_sha256(os.environ.get("AGENTICDOME_CANARY_RUN_ID"))
    return {"canary_run_id_sha256": digest} if digest else {}


def _canary_policy_marker(policy_context: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not isinstance(policy_context, dict) or policy_context.get("agenticdome_canary") is not True:
        return None
    rule_id = str(policy_context.get("canary_rule_id") or "")
    if not re.fullmatch(r"[A-Za-z0-9._:-]{1,120}", rule_id):
        rule_id = ""
    marker = {
        "agenticdome_canary": True,
        "canary_rule_id": rule_id,
    }
    case = str(policy_context.get("canary_case") or "")
    if re.fullmatch(r"(blocked|allowed)", case):
        marker["canary_case"] = case
    purpose = str(policy_context.get("request_purpose") or "")
    if purpose == "agenticdome_first_block_canary" or purpose.endswith("_tool_call"):
        marker["request_purpose"] = purpose
    run_digest = _canary_run_id_sha256(policy_context.get("canary_run_id"))
    if run_digest:
        marker["canary_run_id_sha256"] = run_digest
    hook_report_sha256 = str(policy_context.get("hook_report_sha256") or "")
    if re.fullmatch(r"[0-9a-f]{64}", hook_report_sha256):
        marker["hook_report_sha256"] = hook_report_sha256
    for key in (
        "immutable_builtin_policy",
        "exclude_from_protection_score",
        "exclude_from_block_rate_metrics",
        "exclude_from_siem_stream",
        "exclude_from_exercise_statistics",
    ):
        marker[key] = policy_context.get(key) is True
    return marker


def _canary_request_shape(request_body: Optional[Dict[str, Any]], *, request_path: Optional[str]) -> Optional[Dict[str, Any]]:
    if not isinstance(request_body, dict):
        return None
    policy_context = request_body.get("policy_context")
    marker = _canary_policy_marker(policy_context if isinstance(policy_context, dict) else None)
    if marker is None:
        return None
    tool_args = request_body.get("tool_args")
    case = str((tool_args or {}).get("case") or "") if isinstance(tool_args, dict) else ""
    shape = {
        "method": "POST",
        "path": request_path if request_path == "/tools/guardrail/validate" else "",
        "tool_name": str(request_body.get("tool_name") or "")[:160],
        "direction": str(request_body.get("direction") or "")[:24],
        "platform": str(request_body.get("platform") or "")[:80],
        "request_purpose": str(request_body.get("request_purpose") or marker.get("request_purpose") or "")[:80],
        "canary_case": case if re.fullmatch(r"(blocked|allowed)", case) else "",
        "agent_id_present": bool(str(request_body.get("agent_id") or "").strip()),
        "session_id_present": bool(str(request_body.get("session_id") or "").strip()),
        "workload_uuid_present": bool(str(request_body.get("workload_uuid") or "").strip()),
        "policy_context_present": True,
    }
    shape["canary_exclusions"] = {
        "immutable_builtin_policy": marker.get("immutable_builtin_policy") is True,
        "exclude_from_protection_score": marker.get("exclude_from_protection_score") is True,
        "exclude_from_block_rate_metrics": marker.get("exclude_from_block_rate_metrics") is True,
        "exclude_from_siem_stream": marker.get("exclude_from_siem_stream") is True,
        "exclude_from_exercise_statistics": marker.get("exclude_from_exercise_statistics") is True,
    }
    return shape


def _runtime_canary_rule_ack(
    response: Dict[str, Any],
    policy_context: Optional[Dict[str, Any]],
    expected_tenant_id: Optional[Any] = None,
) -> Optional[Dict[str, Any]]:
    """Return a source-free acknowledgement that the runtime used its canary rule."""
    marker = _canary_policy_marker(policy_context)
    if marker is None or not isinstance(response, dict):
        return None
    envelope = response.get("result") if isinstance(response.get("result"), dict) else response
    if not isinstance(envelope, dict):
        return None
    context = envelope.get("context")
    if not isinstance(context, dict):
        context = response.get("context")
    if not isinstance(context, dict):
        return None
    rule_id = str(context.get("canary_rule_id") or "")
    case = str(context.get("canary_case") or "")
    scope = str(context.get("policy_scope") or "")
    mutation = str(context.get("policy_mutation") or "")
    canary_tool = str(context.get("canary_tool") or "")
    tenant_id = str(context.get("tenant_id") or "").strip()
    expected_tenant = str(expected_tenant_id or "").strip()
    runtime_run_digest = _canary_run_id_sha256(context.get("canary_run_id"))
    expected_run_digest = str(marker.get("canary_run_id_sha256") or "")
    if (
        context.get("type") != "first_block_canary"
        or rule_id != marker.get("canary_rule_id")
        or case != marker.get("canary_case")
        or canary_tool != "agenticdome.canary.transfer_funds"
        or scope != "built_in_canary_tool_only"
        or mutation != "none"
        or not expected_tenant
        or tenant_id != expected_tenant
        or not runtime_run_digest
        or runtime_run_digest != expected_run_digest
    ):
        return None
    ack = {
        "type": "first_block_canary",
        "canary_tool": canary_tool[:160],
        "canary_rule_id": rule_id[:120],
        "canary_case": case[:24],
        "canary_run_id_sha256": runtime_run_digest,
        "tenant_id_sha256": hashlib.sha256(tenant_id.encode("utf-8")).hexdigest(),
        "policy_scope": scope,
        "policy_mutation": mutation,
        "exclude_from_protection_score": context.get("exclude_from_protection_score") is True,
        "exclude_from_block_rate_metrics": context.get("exclude_from_block_rate_metrics") is True,
        "exclude_from_siem_stream": context.get("exclude_from_siem_stream") is True,
        "exclude_from_exercise_statistics": context.get("exclude_from_exercise_statistics") is True,
    }
    if all(ack[key] is True for key in (
        "exclude_from_protection_score",
        "exclude_from_block_rate_metrics",
        "exclude_from_siem_stream",
        "exclude_from_exercise_statistics",
    )):
        return ack
    return None


def record_policy_decision(*, tool_name: Optional[str], platform: Optional[str],
                           direction: str, response: Dict[str, Any], live: bool,
                           policy_context: Optional[Dict[str, Any]] = None,
                           tenant_id: Optional[Any] = None,
                           client_method: Optional[str] = None,
                           request_path: Optional[str] = None,
                           request_body: Optional[Dict[str, Any]] = None) -> None:
    """Record no prompt, arguments, identity, token, or raw response."""
    if not os.environ.get("AGENTICDOME_ACTION_PROOF_FILE") or not tool_name:
        return
    module, function = _hook_frame()
    envelope = response.get("result") if isinstance(response.get("result"), dict) else response
    verdict = str(envelope.get("verdict") or envelope.get("decision") or "UNKNOWN").upper()
    decision_id = str(envelope.get("decision_id") or response.get("decision_id") or "")
    event = {
        "kind": "policy_decision", "tool_name": str(tool_name)[:160],
        "platform": str(platform or "")[:80], "direction": str(direction)[:24],
        "verdict": verdict if verdict in {"ALLOWED", "BLOCKED", "REDACTED"} else "UNKNOWN",
        "live": bool(live), "hook_module": module, "hook_function": function,
        "decision_id": decision_id if re.fullmatch(r"[A-Za-z0-9._:-]{1,100}", decision_id) else "",
    }
    sdk_client_id = _guardrail_validate_client_id()
    sdk_client_boundary = sdk_client_id is not None
    sdk_transport_boundary = _consume_client_transport(
        client_id=sdk_client_id,
        method="POST",
        path=request_path or "",
        request_body=request_body,
    )
    if (
        sdk_client_boundary
        and sdk_transport_boundary
        and client_method == "AgenticDomeClient.guardrail_validate"
    ):
        event["client_method"] = client_method
        event["client_transport"] = "AgenticDomeClient._request"
    if sdk_client_boundary and sdk_transport_boundary and request_path == "/tools/guardrail/validate":
        event["request_path"] = request_path
    canary_policy = _canary_policy_marker(policy_context)
    if canary_policy is not None:
        event["canary_policy"] = canary_policy
        request_shape = _canary_request_shape(
            request_body,
            request_path=request_path if sdk_client_boundary and sdk_transport_boundary else None,
        )
        if request_shape is not None:
            event["request_shape"] = request_shape
        runtime_rule = _runtime_canary_rule_ack(response, policy_context, tenant_id)
        if runtime_rule is not None:
            event["runtime_canary_rule"] = runtime_rule
    _append_event(event)


class ExecutionSpy:
    """Wrap the real test handler, then assert its invocation count in the test."""

    def __init__(self, tool_name: str):
        if not tool_name or len(tool_name) > 160:
            raise ValueError("tool_name must contain 1-160 characters")
        self.tool_name = tool_name
        self.calls = 0

    def wrap(self, handler: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(handler):
            @functools.wraps(handler)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                self.calls += 1
                _append_event({"kind": "handler_attempt", "tool_name": self.tool_name, **_current_canary_run_binding()})
                return await handler(*args, **kwargs)
            return async_wrapper

        @functools.wraps(handler)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            self.calls += 1
            _append_event({"kind": "handler_attempt", "tool_name": self.tool_name, **_current_canary_run_binding()})
            return handler(*args, **kwargs)
        return sync_wrapper

    def assert_calls(self, expected: int) -> None:
        if not isinstance(expected, int) or expected < 0:
            raise ValueError("expected must be a non-negative integer")
        if self.calls != expected:
            raise AssertionError(f"Expected {expected} handler calls; observed {self.calls}")
        _append_event({
            "kind": "handler_assertion",
            "tool_name": self.tool_name,
            "calls": self.calls,
            **_current_canary_run_binding(),
        })


def run_action_path_test(root: Path, *, tool_name: str, expected_verdict: str,
                         expected_calls: int, command: Sequence[str],
                         timeout_seconds: int = 600) -> Tuple[int, Dict[str, Any]]:
    """Run an explicit customer test command, never a shell, and inspect evidence."""
    if not tool_name or len(tool_name) > 160:
        raise ValueError("tool_name must contain 1-160 characters")
    expected_verdict = expected_verdict.upper()
    if expected_verdict not in {"ALLOWED", "BLOCKED", "REDACTED"}:
        raise ValueError("expected_verdict must be ALLOWED, BLOCKED or REDACTED")
    if expected_calls not in {0, 1}:
        raise ValueError("expected_calls must be 0 or 1 for an isolated action test")
    if (expected_verdict == "BLOCKED" and expected_calls != 0) or (expected_verdict != "BLOCKED" and expected_calls != 1):
        raise ValueError("Blocked actions must not execute; allowed/redacted actions need one observed test-handler call")
    if not command or command[0] == "--" or any(not item or "\x00" in item for item in command):
        raise ValueError("Provide one explicit test command after --; a shell is not used")
    required = ("AGENTICDOME_API_BASE", "AGENTICDOME_API_KEY", "AGENTICDOME_TENANT_ID")
    missing = [key for key in required if not os.environ.get(key, "").strip()]
    if missing:
        raise ValueError("Live action-path proof requires " + ", ".join(missing))
    if os.environ.get("AGENTICDOME_MODE", "").strip().lower() in {"local_sim", "simulation", "sim"}:
        raise ValueError("Action-path proof requires a live assigned sidecar, not local simulation")
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="agenticdome-action-proof-") as temporary:
        journal = Path(temporary) / "events.jsonl"
        environment = os.environ.copy()
        environment["AGENTICDOME_ACTION_PROOF_FILE"] = str(journal)
        try:
            completed = subprocess.run(list(command), cwd=root, env=environment,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       timeout=timeout_seconds, check=False)
            test_exit = completed.returncode
            timeout = False
        except subprocess.TimeoutExpired:
            test_exit = None
            timeout = True
        events = []
        if journal.exists():
            for line in journal.read_text(encoding="utf-8").splitlines()[:200]:
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(value, dict) and value.get("schema") == "agenticdome.action-path-event.v1":
                    events.append(value)
    decisions = [item for item in events if item.get("kind") == "policy_decision" and item.get("tool_name") == tool_name]
    attempts = [item for item in events if item.get("kind") == "handler_attempt" and item.get("tool_name") == tool_name]
    assertions = [item for item in events if item.get("kind") == "handler_assertion" and item.get("tool_name") == tool_name]
    decision = decisions[0] if len(decisions) == 1 else {}
    assertion = assertions[0] if len(assertions) == 1 else {}
    reasons = []
    if timeout:
        reasons.append("The customer test timed out")
    elif test_exit != 0:
        reasons.append("The customer test did not pass")
    if len(decisions) != 1:
        reasons.append("Expected exactly one SDK tool decision for this action")
    elif not decision.get("live") or decision.get("direction") != "output":
        reasons.append("The decision was not a live outbound tool decision")
    elif not decision.get("hook_module"):
        reasons.append("No certified SDK framework hook was observed; a direct client call is insufficient")
    elif decision.get("verdict") != expected_verdict:
        reasons.append("Observed verdict differs from the expected verdict")
    if len(assertions) != 1 or assertion.get("calls") != expected_calls or len(attempts) != expected_calls:
        reasons.append("The real-handler spy did not establish the expected execution count")
    elif len(decisions) == 1:
        decision_index = events.index(decision)
        assertion_index = events.index(assertion)
        if assertion_index <= decision_index or any(events.index(attempt) <= decision_index or events.index(attempt) >= assertion_index for attempt in attempts):
            reasons.append("Handler evidence was not ordered after the policy decision and before the test assertion")
    report = {
        "schema": "agenticdome.action-path-proof.v1", "status": "passed" if not reasons else "incomplete",
        "tool_name": tool_name, "expected_verdict": expected_verdict,
        "observed_verdict": decision.get("verdict"),
        "decision_id": decision.get("decision_id") or None,
        "hook_module": decision.get("hook_module"), "hook_function": decision.get("hook_function"),
        "expected_handler_calls": expected_calls,
        "observed_handler_calls": len(attempts),
        "handler_assertion_passed": bool(assertion) and assertion.get("calls") == expected_calls,
        "customer_test_exit_code": test_exit, "timed_out": timeout,
        "duration_ms": round((time.monotonic() - started) * 1000),
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "reasons": reasons,
        "next_action": (
            "Run the same safe test command directly to inspect its logs, then check the selected hook and spy placement. No test output was retained."
            if reasons else
            "Review the corresponding retained sidecar decision and repeat with an allowed/blocked counterpart before promoting this route."
        ),
        "qualification": "The SDK hook and live verdict were observed locally. Handler execution is established by a customer-installed spy around the actual test handler; verify that this test exercises the production route. No business action is run by the CLI itself.",
    }
    report["proof_sha256"] = hashlib.sha256(
        json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return (0 if not reasons else 2), report


def load_action_path_proof(root: Path) -> Optional[Dict[str, Any]]:
    """Load a current, intact customer-run report without trusting free text."""
    path = root / ".agenticdome" / "action-proof.json"
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 16384:
            return None
        report = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(report, dict) or report.get("schema") != "agenticdome.action-path-proof.v1":
            return None
        expected = str(report.get("proof_sha256") or "")
        source = {key: value for key, value in report.items() if key != "proof_sha256"}
        digest = hashlib.sha256(json.dumps(source, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        if digest != expected:
            return None
        observed_at = datetime.fromisoformat(str(report.get("observed_at") or ""))
        age = datetime.now(timezone.utc) - observed_at.astimezone(timezone.utc)
        if age.total_seconds() < -300 or age.total_seconds() > 7 * 86400:
            return None
        if report.get("status") != "passed" or report.get("hook_module") not in {
            "agenticdome_sdk." + adapter for adapter in _ADAPTERS
        }:
            return None
        if report.get("observed_verdict") not in {"ALLOWED", "BLOCKED", "REDACTED"}:
            return None
        if report.get("expected_handler_calls") not in {0, 1} or report.get("observed_handler_calls") != report.get("expected_handler_calls"):
            return None
        return {
            "schema": "agenticdome.action-path-proof.v1", "status": "passed",
            "tool_name": str(report.get("tool_name") or "")[:160],
            "observed_verdict": report["observed_verdict"],
            "decision_id": str(report.get("decision_id") or "")[:100] or None,
            "hook_module": report["hook_module"],
            "hook_function": str(report.get("hook_function") or "")[:100],
            "observed_handler_calls": report["observed_handler_calls"],
            "observed_at": report["observed_at"],
            "proof_sha256": expected,
            "evidence_origin": "customer_test",
        }
    except (OSError, ValueError, TypeError, OverflowError, json.JSONDecodeError):
        return None


__all__ = ["ExecutionSpy", "run_action_path_test", "record_policy_decision", "load_action_path_proof"]

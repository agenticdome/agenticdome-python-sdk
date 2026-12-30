"""Thin device-flow onboarding client; proprietary analysis stays in the private sidecar."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import subprocess
import time
import tempfile
import urllib.error
import urllib.request
import uuid
import webbrowser
from pathlib import Path
from typing import Any, Dict, Optional

from .attestation import ensure_attestation_key
SCOPES = ["onboarding:read", "metadata:write", "evidence:write", "workload:write", "repository:prepare"]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _request(url: str, data: Dict[str, Any], token: str = "", headers: Optional[Dict[str, str]] = None,
             *, no_redirect: bool = False, timeout: float = 90) -> Dict[str, Any]:
    request_headers = {"Accept": "application/json", "Content-Type": "application/json", **(headers or {})}
    if token:
        request_headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, data=json.dumps(data, separators=(",", ":")).encode("utf-8"), headers=request_headers, method="POST")
    try:
        open_request = urllib.request.build_opener(_NoRedirect()).open if no_redirect else urllib.request.urlopen
        with open_request(request, timeout=timeout) as response:  # noqa: S310 - operator-selected HTTPS portal/assigned sidecar
            raw = response.read(16385) if no_redirect else response.read()
            if no_redirect and len(raw) > 16384:
                raise RuntimeError("The portal response was too large.")
            result = json.loads(raw.decode("utf-8"))
            if not isinstance(result, dict):
                raise RuntimeError("AgenticDome returned a non-object response.")
            return result
    except urllib.error.HTTPError as exc:
        try:
            body = json.loads((exc.read(16385) if no_redirect else exc.read()).decode("utf-8"))
        except Exception:
            body = {}
        error = body.get("error") or body.get("message") or body.get("detail") or exc.reason
        failure = RuntimeError(str(error))
        setattr(failure, "status", exc.code)
        raise failure from exc


def _get(url: str, token: str) -> Dict[str, Any]:
    request = urllib.request.Request(url, headers={"Accept": "application/json", "Authorization": "Bearer " + token}, method="GET")
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 - explicit AgenticDome portal
        value = json.loads(response.read().decode("utf-8"))
    if not isinstance(value, dict):
        raise RuntimeError("AgenticDome returned a non-object response.")
    return value


def _run_git(root: Path, *arguments: str, env: Optional[Dict[str, str]] = None) -> str:
    result = subprocess.run(["git", *arguments], cwd=root, env=env, text=True, capture_output=True, timeout=180, check=False)
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "git command failed").strip()[:500])
    return result.stdout.strip()


def _open_review_pr(root: Path, portal: str, session: Dict[str, Any], connection_uuid: str, patch_path: Path, run_tests: bool = False) -> Dict[str, Any]:
    if not (root / ".git").exists():
        raise RuntimeError("--open-pr requires a Git working tree.")
    if _run_git(root, "status", "--porcelain", "--untracked-files=no"):
        raise RuntimeError("Tracked working-tree changes exist. Commit or stash them before --open-pr.")
    credential = _get(portal + "/api/agentguard/repositories/" + connection_uuid + "/credential", session["access_token"])
    branch = "agenticdome/connect-" + session["session_uuid"].split("-")[0]
    _run_git(root, "switch", "-c", branch)
    try:
        _run_git(root, "apply", "--check", str(patch_path))
        paths = []
        for line in _run_git(root, "apply", "--numstat", str(patch_path)).splitlines():
            parts = line.split("\t", 2)
            if len(parts) == 3 and parts[2]:
                paths.append(parts[2])
        _run_git(root, "apply", str(patch_path))
        paths = sorted(set(paths))
        if not paths:
            raise RuntimeError("The generated integration patch did not create reviewable files.")
        if run_tests:
            from .onboarding_cli import verify_project
            exit_code, verification = verify_project(root, live=False, run_tests=True)
            if exit_code != 0:
                raise RuntimeError("Local verification or project tests failed; review .agenticdome/verification.json before retrying.")
        _run_git(root, "add", "--", *paths)
        _run_git(root, "commit", "-m", "Add AgenticDome verified-action integration")
        with tempfile.NamedTemporaryFile("w", prefix="agenticdome-askpass-", delete=False) as handle:
            handle.write("#!/usr/bin/env python3\nimport os,sys\nprint(os.environ['AGENTICDOME_GIT_USERNAME'] if 'Username' in sys.argv[1] else os.environ['AGENTICDOME_GIT_PASSWORD'])\n")
            askpass = handle.name
        os.chmod(askpass, 0o700)
        push_env = dict(os.environ)
        push_env.update({
            "GIT_ASKPASS": askpass, "GIT_ASKPASS_REQUIRE": "force", "GIT_TERMINAL_PROMPT": "0",
            "AGENTICDOME_GIT_USERNAME": "x-access-token" if credential["provider"] == "github" else "oauth2",
            "AGENTICDOME_GIT_PASSWORD": credential["token"],
        })
        try:
            _run_git(root, "push", credential["git_http_url"], "HEAD:refs/heads/" + branch, env=push_env)
        finally:
            os.unlink(askpass)
        return _request(portal + "/api/agentguard/repositories/" + connection_uuid + "/pull-request", {
            "head": branch, "title": "Add AgenticDome verified-action integration",
            "body": "Generated locally from source-free metadata and a tenant-bound private Copilot plan. No source or diff was uploaded to AgenticDome. Review and merge manually.",
        }, session["access_token"])
    except Exception as exc:
        raise RuntimeError(f"Review branch {branch} was retained for inspection after PR preparation failed: {exc}") from exc


def _approve_metadata(ir: Dict[str, Any], assume_yes: bool) -> None:
    functions = ir.get("functions") if isinstance(ir.get("functions"), list) else []
    print(json.dumps({
        "privacy_preview": {
            "schema": ir.get("schema"), "source_upload": False,
            "structural_functions": len(functions), "engines": sorted((ir.get("engines") or {}).keys()),
            "excluded": ["source text", "string literals", "secrets", "environment values", "absolute paths"],
        }
    }, indent=2, sort_keys=True))
    if not assume_yes and input("Send this source-free metadata to your assigned AgenticDome runtime? [y/N] ").strip().lower() not in {"y", "yes"}:
        raise SystemExit("No metadata was uploaded.")


def approve_cli_device(portal: str, payload: Dict[str, Any], *, no_browser: bool,
                       developer_login: bool = False, validate_browser_url=None) -> Optional[Dict[str, Any]]:
    verifier = secrets.token_urlsafe(64)
    challenge = hashlib.sha256(verifier.encode("ascii")).hexdigest()
    prefix = portal + ("/api/agentguard/login" if developer_login else "/api/agentguard/connect")
    request_options = {"no_redirect": True, "timeout": 10} if developer_login or validate_browser_url else {}
    device = _request(prefix + "/device", {"pkce_challenge": challenge, **payload}, **request_options)
    approval_url = str(device["verification_uri_complete"])
    if validate_browser_url is not None:
        validate_browser_url(approval_url)
    user_code = device["user_code"]
    if developer_login and (not isinstance(user_code, str) or not re.fullmatch(r"[A-Z0-9]{4}-[A-Z0-9]{4}", user_code)):
        raise RuntimeError("The portal sent an invalid approval code.")
    print(f"Approve this device at {approval_url} (code {user_code}).")
    if not no_browser:
        webbrowser.open(approval_url)
    deadline = time.monotonic() + int(device.get("expires_in", 600))
    interval = max(3, int(device.get("interval", 5)))
    while time.monotonic() < deadline:
        time.sleep(interval)
        if time.monotonic() >= deadline:
            break
        try:
            return _request(prefix + "/token", {"device_code": device["device_code"], "pkce_verifier": verifier}, **request_options)
        except RuntimeError as exc:
            if str(exc) == "authorization_pending":
                continue
            if str(exc) == "slow_down":
                interval = min(interval + 3, 30)
                continue
            raise
    return None


def _check_connect_directory(root: Path) -> Path:
    """Check access before consuming an approval, without creating project files."""
    state = root / ".agenticdome"
    error = (
        f"Connect cannot access the workload folder or save its private state in {root}. "
        "Run as the service account from the workload folder, or use "
        "agenticdome --path /absolute/path/to/workload connect with the same options."
    )
    try:
        if not os.access(root, os.R_OK | os.X_OK):
            raise SystemExit(error)
        if state.is_symlink() or (state.exists() and not state.is_dir()):
            raise SystemExit("Connect needs a local project state directory and regular files.")
        if not os.access(state if state.exists() else root, os.W_OK | os.X_OK):
            raise SystemExit(error)
        for name in ("workload.json", "config.json", "connect-session.json",
                     "attestation-private.pem", "attestation-public.pem"):
            path = state / name
            if path.is_symlink() or (path.exists() and not path.is_file()):
                raise SystemExit("Connect needs a local project state directory and regular files.")
            if path.exists() and not os.access(path, os.W_OK if name == "attestation-public.pem" else os.R_OK):
                raise SystemExit(error)
    except OSError:
        raise SystemExit(error) from None
    return state


def run_connect(root: Path, args: Any) -> Dict[str, Any]:
    # Import lazily to avoid a module cycle and keep the public client purely orchestration code.
    from .onboarding_cli import (
        _active_copilot_catalog_binding, _copilot_semantic_analysis,
        _ensure_workload_id, _installed_sdk_version, _scope_gap_message, _write_json, inspect_repository,
    )

    from . import quickstart
    from urllib.parse import urlsplit

    portal = quickstart.origin(str(args.portal), getattr(args, "allow_insecure_http", False))
    # Older programmatic callers without the new CLI options requested a full plan.
    guided = not getattr(args, "plan", True) and not args.open_pr
    def same_origin(url):
        approval = urlsplit(url)
        if (approval.scheme, approval.netloc) != (urlsplit(portal).scheme, urlsplit(portal).netloc):
            raise SystemExit("Approval must use the selected portal.")
    specialists = bool(getattr(args, "include_specialists", False))
    if specialists and not guided:
        raise SystemExit("--include-specialists requires guided Connect.")
    if specialists:
        from .specialists import manifest
        try:
            declared = manifest(root)
        except (ValueError, OSError, RecursionError):
            raise SystemExit("Check agenticdome.specialists.json. Use up to 40 non-secret IDs with frameworks and optional parent, task and tool identifiers.") from None
    include_inputs = bool(getattr(args, "include_tool_inputs", False))
    if include_inputs and not guided:
        raise SystemExit("--include-tool-inputs requires guided Connect without --plan or --open-pr.")
    _check_connect_directory(root)
    session = approve_cli_device(portal, {"scopes": ["workload:write"] if guided else SCOPES},
                                 no_browser=args.no_browser, validate_browser_url=same_origin)
    if session is None:
        raise SystemExit("Device approval expired; run agenticdome connect again.")
    if not session.get("runtime") or (not guided and not session.get("copilot")):
        raise SystemExit("No eligible runtime or planning service is assigned. Check your tenant and runtime in Connect.")
    state_dir = _check_connect_directory(root)
    signals = quickstart.Signals()
    signals.include_tool_inputs = include_inputs
    signals.include_specialists = specialists
    report = inspect_repository(root, remote_analysis=False, signals=signals)
    if report.get("scope", {}).get("complete") is not True:
        raise SystemExit(_scope_gap_message(report))
    ir = report["copilot_ir"]
    name = args.workload_name or root.name
    plan = quickstart.assess(report, signals, root, getattr(args, "fixed_startup", False))
    version = _installed_sdk_version()
    summary = {k: plan[k] for k in ("method", "reasons", "automatic", "explicit", "mcp", "roles")}
    if re.fullmatch(r"[0-9][0-9A-Za-z.+_-]{0,63}", version):
        summary["sdk_version"] = version
    if specialists:
        rows = declared + signals.specialists
        summary["specialists"] = rows[:40]
        summary["specialists_partial"] = len(rows) > 40
        print("Review caller and task names below. Signed startup reports can also include new specialist IDs and tool names on this installation. No permissions are granted.")
        if len(rows) > 40:
            print("Partial inventory. Only the first 40 entries will be sent.")
    if include_inputs:
        summary["tool_inputs"] = signals.tool_inputs
        print("Optional input inventory: up to 25 Python definitions or call sites, 20 fields each. Check the names before confirming.")
    if guided:
        print("Connect · confirm this workload and the metadata sent to your portal")
        print(json.dumps({"tenant": session["tenant_id"], "name": name, "environment": args.environment,
                          "runtime": session["runtime"]["api_base"], "frameworks": plan["frameworks"],
                          "assessment": summary}, indent=2))
        print("Local package check:", json.dumps(plan["packages"]), "Python SDK:", version)
        print("Registers a workload ID and public key for signed startup and test summaries. No source, credentials or launch arguments uploaded.")
        if not args.yes and input("Register on this tenant? [y/N] ").strip().lower() not in {"y", "yes"}:
            raise SystemExit("No workload registered.")
    else:
        _approve_metadata(ir, bool(args.yes))
    state_dir.mkdir(mode=0o700, exist_ok=True)
    local_workload_id = _ensure_workload_id(root)
    workload_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, session["tenant_id"] + ":" + local_workload_id))
    previous_session_path = root / ".agenticdome" / "connect-session.json"
    if previous_session_path.is_file():
        try:
            previous_session = json.loads(previous_session_path.read_text(encoding="utf-8"))
            if (previous_session.get("portal") != portal or previous_session.get("tenant_id") != session["tenant_id"]
                    or previous_session.get("environment", args.environment) != args.environment):
                raise SystemExit("This folder belongs to a different portal, tenant or environment. Use a separate deployment folder.")
            workload_uuid = str(uuid.UUID(str(previous_session["workload_uuid"])))
        except (OSError, ValueError, KeyError, TypeError, AttributeError, json.JSONDecodeError):
            raise SystemExit("The previous Connect workload identity is unreadable. Restore its connect-session.json before retrying to avoid creating a duplicate workload.")
    if previous_session_path.exists() and not (state_dir / "attestation-private.pem").is_file():
        raise SystemExit("Restore the existing signing key or arrange approved key rotation before reconnecting.")
    _, public_pem = ensure_attestation_key(state_dir)
    frameworks = plan["frameworks"]
    registration = _request(portal + "/api/agentguard/connect/workloads", {
        "session_uuid": session["session_uuid"], "workload_uuid": workload_uuid,
        "name": args.workload_name or root.name, "environment": args.environment,
        "attestation_public_key": public_pem, "frameworks": frameworks,
        "capabilities": {"signed_manifests": True, "signed_heartbeats": True, "outcome_receipts": True, "onboarding": summary},
    }, session["access_token"], no_redirect=True)
    if guided and registration.get("workload_uuid") != workload_uuid:
        raise SystemExit("The portal did not confirm this workload ID.")

    runtime_base = str(session["runtime"]["api_base"]).rstrip("/")
    from .onboarding_cli import _ir_sha256
    ir_digest = _ir_sha256(ir)
    config_path = state_dir / "config.json"
    if not config_path.exists():
        config_path.write_text(json.dumps({
            "schema": "agenticdome.project-config.v1", "workload_id": local_workload_id,
            "frameworks": frameworks or ["custom-python"],
            "execution_broker_mode": "policy",
            "business_purpose": "REVIEW_REQUIRED_NOT_INVENTED", "sensitive_tools": [],
            "deployment": {"preference": "managed", "region": session["runtime"].get("region") or "auto"},
            "source_upload": False,
        }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if guided:
        _write_json(state_dir / "connect-session.json", {
            "schema": "agenticdome.connect-state.v1", "portal": portal, "tenant_id": session["tenant_id"],
            "workload_uuid": workload_uuid, "environment": args.environment,
            **({"specialists": True} if specialists else {}),
        })
        return {"status": "assessed", "workload_uuid": workload_uuid, "assessment": plan,
                "instructions": quickstart.guidance(plan, session, portal, registration, workload_uuid),
                "ai_instruction": quickstart.instruction(plan, workload_uuid)}
    copilot_key = str(session["copilot"]["api_key"])
    previous = {name: os.environ.get(name) for name in ("AGENTICDOME_API_BASE", "AGENTICDOME_COPILOT_API_KEY", "AGENTICDOME_TENANT_ID")}
    os.environ.update({"AGENTICDOME_API_BASE": runtime_base, "AGENTICDOME_COPILOT_API_KEY": copilot_key, "AGENTICDOME_TENANT_ID": session["tenant_id"]})
    try:
        semantic = _copilot_semantic_analysis(root, ir, required=True)
        binding = _active_copilot_catalog_binding(root)
        if semantic.get("ir_sha256") != ir_digest or not binding:
            raise SystemExit("The private Copilot result was not bound to this workload and the installed SDK catalog.")
        # The portal stores a compact inventory, never the potentially large
        # per-function graph. Every selected part was analyzed at the sidecar.
        portal_ir = {
            "schema": "agenticdome.copilot-ir.v1", "source_upload": False,
            "metadata_kind": "bounded_workload_summary", "selected_ir_sha256": ir_digest,
            "files": [], "functions": [],
            "features": {"functions": len(ir.get("functions", []))},
            "scope": {
                "complete": True, "fingerprint": ir.get("scope", {}).get("fingerprint"),
                "eligible_files_scanned": ir.get("scope", {}).get("eligible_files_scanned", 0),
            },
            "workload_coverage": {
                "selected_parts": semantic.get("workload_coverage", {}).get("selected_parts", 1),
                "analyzed_parts": semantic.get("workload_coverage", {}).get("analyzed_parts", 1),
                "cross_part_flow_proven": semantic.get("workload_coverage", {}).get("cross_part_flow_proven", True),
            },
        }
        plan = {
            "schema": "agenticdome.copilot-plan.v1", "tenant_id": session["tenant_id"],
            "semantic_analysis": semantic, "catalog_binding": binding,
            "aggregation": {"kind": "sdk_local_bounded_parts", "signature_scope": "individual_sidecar_parts_only"},
        }
        _request(portal + "/api/agentguard/connect/sessions/" + session["session_uuid"] + "/metadata", {"ir": portal_ir, "signed_plan": plan}, session["access_token"])

        from .onboarding_cli import create_scaffold
        patch_path = create_scaffold(root)
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

    resumable = {"schema": "agenticdome.connect-state.v1", "portal": portal, "tenant_id": session["tenant_id"], "session_uuid": session["session_uuid"], "workload_uuid": workload_uuid, "token_expires_at": session["expires_at"], "access_token": session["access_token"]}
    state_path = state_dir / "connect-session.json"
    _write_json(state_path, {**resumable, "environment": args.environment})
    pull_request = None
    if args.open_pr:
        if not args.repository_connection:
            raise SystemExit("--open-pr requires --repository-connection with a connection UUID from the customer portal.")
        pull_request = _open_review_pr(root, portal, session, args.repository_connection, patch_path)
    effective_config = json.loads(config_path.read_text(encoding="utf-8"))
    broker_setup = dict(session["runtime"].get("execution_broker") or {
        "status": "readiness_not_reported",
        "next_action": "Ask AgenticDome to confirm policy-aware sidecar readiness before live verification.",
    })
    broker_setup["sdk_mode"] = effective_config.get("execution_broker_mode", "existing_sdk_or_environment_default")
    cross_part_review_required = semantic.get("workload_coverage", {}).get("cross_part_flow_proven") is False
    next_action = (
        "Review the generated pull request and run agenticdome verify. Cross-part limitations will be recorded as optional observations in .agenticdome/DISCLAIMER.md; no acknowledgement is required solely for them."
        if args.open_pr else
        "Review the generated patch, apply it on a branch, and run agenticdome verify. Cross-part limitations will be recorded as optional observations in .agenticdome/DISCLAIMER.md; no acknowledgement is required solely for them."
    ) if cross_part_review_required else (
        "Review the generated pull request and run agenticdome verify."
        if args.open_pr else "Review the generated patch, apply it on a branch, then run agenticdome verify."
    )
    return {
        "status": "changeset_ready", "source_upload": False, "tenant_id": session["tenant_id"],
        "session_uuid": session["session_uuid"], "workload_uuid": workload_uuid,
        "runtime_region": session["runtime"].get("region"), "frameworks": frameworks,
        "execution_broker": broker_setup,
        "attachment_points": len(semantic.get("attachment_points") or []),
        "bypass_risks": len(semantic.get("bypass_risks") or []),
        "cross_part_review_required": cross_part_review_required,
        "patch": str(patch_path.relative_to(root)),
        "pull_request": pull_request,
        "next_action": next_action,
        "sdk_version": _installed_sdk_version(),
    }


def run_assist(root: Path) -> Dict[str, Any]:
    """Execute one explicitly approved local-worker task; no discovery IP or source leaves the host."""
    state_path = root / ".agenticdome" / "connect-session.json"
    if not state_path.exists():
        raise SystemExit("No resumable session exists. Run agenticdome connect first.")
    state = json.loads(state_path.read_text(encoding="utf-8"))
    portal = str(state["portal"]).rstrip("/")
    if not state.get("access_token"):
        raise SystemExit("Run agenticdome connect --plan to approve local planning tasks first.")
    token = str(state["access_token"])
    workload = urllib.parse.quote(str(state["workload_uuid"]), safe="")
    listing = _get(portal + "/api/agentguard/connect/tasks?workload_uuid=" + workload, token)
    tasks = listing.get("tasks") if isinstance(listing.get("tasks"), list) else []
    if not tasks:
        return {"status": "no_approved_tasks", "source_upload": False, "next_action": "Approve a prepared task in the customer portal."}
    task = tasks[0]
    worker_id = hashlib.sha256((str(state["workload_uuid"]) + ":local-cli").encode()).hexdigest()
    claimed = _request(portal + "/api/agentguard/connect/tasks/" + str(task["uuid"]) + "/claim", {"worker_id": worker_id}, token)
    lease = str(claimed["lease_token"])
    action_passport = str(claimed["action_passport"])
    try:
        if task.get("task_type") != "PREPARE_REPOSITORY_CHANGE":
            raise RuntimeError("This approved task type must execute in the portal coordinator, not the local SDK.")
        task_input = task.get("input") if isinstance(task.get("input"), dict) else {}
        connection = str(task_input.get("repository_connection_uuid") or "")
        patch_path = root / ".agenticdome" / "scaffold" / "agenticdome.patch"
        if not connection or not patch_path.exists():
            raise RuntimeError("The approved repository binding or generated review patch is missing. Run agenticdome connect again.")
        pr = _open_review_pr(root, portal, state, connection, patch_path, run_tests=True)
        result = {"pull_request_number": pr.get("number"), "pull_request_url": pr.get("url"), "provider": pr.get("provider"), "branch": "agenticdome/connect-" + str(state["session_uuid"]).split("-")[0], "tests_status": "PASSED"}
        _request(portal + "/api/agentguard/connect/tasks/" + str(task["uuid"]) + "/complete", {"lease_token": lease, "action_passport": action_passport, "result": result}, token)
        return {"status": "completed", "task_uuid": task["uuid"], "pull_request": pr, "source_upload": False, "automatic_merge": False}
    except Exception as exc:
        try:
            _request(portal + "/api/agentguard/connect/tasks/" + str(task["uuid"]) + "/fail", {"lease_token": lease, "action_passport": action_passport, "error": str(exc)[:2000]}, token)
        finally:
            raise

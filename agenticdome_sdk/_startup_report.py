"""Send signed attachment metadata outside the tool execution path."""

import atexit
import json
import os
import re
import stat
import threading
from pathlib import Path
from uuid import UUID, uuid4


def _small_file(path: Path, limit: int, *, private: bool = False) -> str:
    flags = os.O_RDONLY | (getattr(os, "O_NOFOLLOW", 0) if private else 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), encoding="utf-8") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or (private and os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077)):
            raise ValueError("Expected a private attestation file")
        value = handle.read(limit + 1)
    if len(value) > limit:
        raise ValueError("Workload attestation file exceeds its size limit")
    return value


def _connection():
    from urllib.parse import urlsplit

    portal = os.getenv("AGENTICDOME_CONTROL_PLANE_URL")
    tenant = os.getenv("AGENTICDOME_TENANT_ID")
    workload = os.getenv("AGENTICDOME_WORKLOAD_UUID")
    key = os.getenv("AGENTICDOME_ATTESTATION_KEY_PATH")
    directory = Path(".agenticdome")
    if not (portal and tenant and workload and key):
        state = json.loads(_small_file(directory / "connect-session.json", 16_384, private=True))
        if state.get("schema") != "agenticdome.connect-state.v1":
            return None
        for value, field in ((portal, "portal"), (tenant, "tenant_id"), (workload, "workload_uuid")):
            if value and value.rstrip("/") != state.get(field):
                return None
        portal, tenant, workload = (state[field] for field in ("portal", "tenant_id", "workload_uuid"))
    target = urlsplit(portal)
    loopback = target.hostname in {"127.0.0.1", "::1"}
    if not target.hostname or target.username or target.password or target.query or target.fragment:
        return None
    if target.scheme != "https" and not (target.scheme == "http" and loopback):
        return None
    return portal.rstrip("/"), tenant, str(UUID(workload)), _small_file(
        Path(key) if key else directory / "attestation-private.pem", 16_384, private=not key,
    )


def bind_connected_workload():
    """Use the same private registration for Python decisions and signed reports."""
    if os.getenv("AGENTICDOME_WORKLOAD_UUID") or not os.getenv("AGENTICDOME_TENANT_ID"):
        return
    if not enabled():
        return
    try:
        connection = _connection()
    except (OSError, KeyError, ValueError, TypeError, AttributeError):
        return
    if connection and connection[1] == os.environ.get("AGENTICDOME_TENANT_ID"):
        os.environ.setdefault("AGENTICDOME_WORKLOAD_UUID", connection[2])


def enabled() -> bool:
    if os.getenv("AGENTICDOME_MODE", "live").strip().lower() != "live":
        return False
    if os.getenv("AGENTICDOME_EVIDENCE_ENABLED", "").strip().lower() in {"false", "0", "off", "no"}:
        return False
    return bool(os.getenv("AGENTICDOME_ATTESTATION_KEY_PATH") or Path(".agenticdome/connect-session.json").is_file())


def _wire_metadata(entry: dict) -> dict:
    row = _metadata(entry)
    # Human explanations stay in the local report. Only bounded reason codes cross the wire.
    if "reason" in row and not re.fullmatch(r"[a-z_]{1,64}", row["reason"]):
        row["reason"] = "surface_unavailable"
    return row


def _bound_claims(claims: dict) -> None:
    from .attestation import canonical_json

    # Keep the signed summary inside the receiver's 32 rows per state and 16 KiB
    # envelope. Reserve space for the signature and explicit omission counts.
    omitted = {}
    ordering = ("not_found", "not_available", "disabled", "skipped", "hooked")
    for state in ordering:
        rows = claims.get(state, [])
        if len(rows) > 32:
            omitted[state] = len(rows) - 32
            del rows[32:]
    size = len(canonical_json(claims))
    for state in ordering:
        rows = claims.get(state, [])
        while rows and size > 14_500:
            size -= len(canonical_json(rows.pop()))
            omitted[state] = omitted.get(state, 0) + 1
    if omitted:
        claims["omitted_hooks"] = omitted


def _metadata(entry: dict) -> dict:
    row = {key: entry[key] for key in ("framework", "entry_point", "reason", "surface", "mode") if key in entry}
    package = entry.get("package", "")
    if re.fullmatch(r"[A-Za-z0-9@._/-]{1,128}", package):
        row["package"] = package
    version = entry.get("version", "")
    if re.fullmatch(r"[0-9][0-9A-Za-z.!+_-]{0,63}", version):
        row["version"] = version
    return row


def _canary_proof_summary(report: dict):
    proof = report.get("canary_proof")
    if not isinstance(proof, dict):
        return None
    summary = {
        key: proof[key]
        for key in ("schema", "status", "reason", "proof_sha256", "framework_path", "observed_at")
        if isinstance(proof.get(key), str) and proof[key]
    }
    latency = proof.get("total_latency_ms")
    if isinstance(latency, (int, float)) and 0 <= latency <= 60000:
        summary["total_latency_ms"] = latency
    action_path = proof.get("action_path")
    if isinstance(action_path, dict):
        integer_keys = ("decision_count", "handler_attempt_count", "live_decisions")
        boolean_keys = (
            "ordered_handler_evidence", "sdk_decision_path", "sdk_action_boundary_verified",
            "policy_context_verified", "request_shape_verified", "runtime_canary_rule_verified",
        )
        bounded = {}
        for key in integer_keys:
            value = action_path.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 20:
                bounded[key] = value
        for key in boolean_keys:
            value = action_path.get(key)
            if isinstance(value, bool):
                bounded[key] = value
        if bounded:
            summary["action_path"] = bounded
    return summary or None


class StartupReporter:
    def __init__(self):
        self._worker = uuid4().hex
        self._pid = os.getpid()
        self._latest = None
        self._observed_at_ms = 0
        self._lock = threading.Lock()
        self._thread = None
        self._current = None
        self._timer = None
        atexit.register(self._finish)

    def _changed(self):
        if self._pid != os.getpid():
            return
        with self._lock:
            if self._current is None or self._timer is not None:
                return
            self._timer = threading.Timer(2.0, self._flush_inventory)
            self._timer.daemon = True
            self._timer.start()

    def _flush_inventory(self):
        import time
        with self._lock:
            self._timer = None
            if self._current is None:
                return
            self._latest = dict(self._current, observed_at=time.time())
            if self._thread is None:
                self._thread = threading.Thread(target=self._send_pending, daemon=True)
                self._thread.start()

    def submit(self, report: dict) -> None:
        if report.get("process_role") == "supervisor":
            # Never fork Gunicorn workers while a background reporter is importing
            # dependencies or holding HTTP/crypto library locks in the parent.
            if self._observed_at_ms == 0:
                self._latest = report
                self._send_pending()
            return
        from . import specialists
        with self._lock:
            self._current = report
            specialists.bind(self._changed)
            self._latest = report
            if self._thread is None:
                self._thread = threading.Thread(target=self._send_pending, name="agenticdome-startup-report", daemon=True)
                self._thread.start()

    def _finish(self) -> None:
        if os.getpid() == self._pid:
            thread = self._thread
            if thread is not None:
                thread.join(timeout=1)

    def _send_pending(self) -> None:
        while True:
            with self._lock:
                report = self._latest
                if report is None:
                    self._thread = None
                    return
                self._latest = None
            try:
                self._send(report)
            except (OSError, KeyError, ValueError, TypeError, AttributeError, RuntimeError):
                # The local report remains available when the console is unreachable.
                pass

    def _send(self, report: dict) -> None:
        from .attestation import canonical_json, sign_claims

        connection = _connection()
        if connection is None:
            return
        portal, tenant, workload, private_key = connection
        self._observed_at_ms = max(self._observed_at_ms + 1, int(report["observed_at"] * 1000))
        claims = {
            "schema": "agenticdome.startup-hook-report.v1",
            "sdk": "python",
            "tenant_id": tenant,
            "workload_uuid": workload,
            "launch_id": report["launch_id"],
            "worker_id": self._worker,
            "started_at_ms": int(report["started_at"] * 1000),
            "observed_at_ms": self._observed_at_ms,
            **{state: [_wire_metadata(hook) for hook in report[state]]
               for state in ("hooked", "skipped", "not_found", "not_available", "disabled") if state in report},
        }
        from .client import _sdk_version
        version = _sdk_version()
        if re.fullmatch(r"[0-9][0-9A-Za-z.+_-]{0,63}", version):
            claims["sdk_version"] = version
        if report.get("process_role") == "supervisor":
            claims["process_role"] = "supervisor"
        if "observe_queue" in report:
            claims["observe_queue"] = report["observe_queue"]
        canary_proof = _canary_proof_summary(report)
        if canary_proof is not None:
            claims["canary_proof"] = canary_proof
        _bound_claims(claims)
        # Preserve hook and canary evidence first, even on a large installation.
        if report.get("process_role") != "supervisor":
            from . import specialists
            inventory = specialists.snapshot()
            if inventory:
                claims["specialists"] = inventory[:40]
                claims["specialists_partial"] = len(inventory) > 40
                while claims["specialists"] and len(canonical_json(claims)) > 14500:
                    claims["specialists"].pop()
                    claims["specialists_partial"] = True
        payload = canonical_json({**claims, "signature": sign_claims(claims, private_key)})
        if len(payload) <= 16_384:
            from urllib.request import HTTPRedirectHandler, Request, build_opener

            class NoRedirect(HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers, newurl):
                    return None

            request = Request(f"{portal}/api/agentguard/runtime/startup-hook-report", data=payload, method="POST",
                              headers={"Content-Type": "application/json", "Accept": "application/json"})
            with build_opener(NoRedirect).open(request, timeout=2):
                pass

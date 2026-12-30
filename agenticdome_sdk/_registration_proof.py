"""Bind the two SDK decision paths and content inspection to the Connect registration."""
import base64
from contextvars import ContextVar
import hashlib
import os
import time
import uuid
from functools import lru_cache
from pathlib import Path

executor_session = ContextVar("agenticdome_executor_session", default=None)

PATHS = {"/mesh/validate", "/a2a", "/mcp", "/tools/guardrail/validate", "/tools/execution/authorize",
         "/tools/execution/resolve", "/mesh/content/inspect", "/mesh/evidence/events", "/mesh/evidence/outcomes"}


@lru_cache(maxsize=4)
def _key(path, inode, changed_ns, private):
    from ._startup_report import _small_file
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    return load_pem_private_key(_small_file(Path(path), 16384, private=private).encode("ascii"), password=None)


def proof(path, tenant, body):
    if path not in PATHS or not isinstance(body, dict):
        return None
    action = body
    if path in {"/a2a", "/mcp"}:
        action = (body.get("params") or {}).get("arguments") or (body.get("params") or {}).get("input") or {}
    workload = action.get("workload_uuid") or os.getenv("AGENTICDOME_WORKLOAD_UUID")
    check = None if path.startswith("/mesh/") else executor_session.get()
    if check and (action.get("session_id") != check or not workload):
        raise ValueError("Deployment check requires the connected workload and its test session")
    if not workload:
        return None
    mounted = os.getenv("AGENTICDOME_ATTESTATION_KEY_PATH")
    if not mounted and not Path(".agenticdome/connect-session.json").is_file():
        if check:
            raise ValueError("Mount this workload’s attestation key before testing")
        return None  # Legacy UUID-only reports confer no authority.
    if str(tenant) != os.getenv("AGENTICDOME_TENANT_ID", str(tenant)):
        raise ValueError("The registered workload belongs to another tenant")
    if str(workload).lower() != os.getenv("AGENTICDOME_WORKLOAD_UUID", workload).lower():
        raise ValueError("Use the registered workload UUID")
    key_path = Path(mounted or ".agenticdome/attestation-private.pem").absolute()
    info = key_path.stat()
    key = _key(str(key_path), info.st_ino, info.st_ctime_ns, not mounted)
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from .attestation import canonical_json

    stamp, nonce = str(int(time.time())), uuid.uuid4().hex
    digest = hashlib.sha256(canonical_json(body)).hexdigest()
    # Token consumption verifies a prior decision and carries no request purpose.
    # It still needs a signed action, never the diagnostic penalty exemption.
    verify = (path == "/a2a" and body.get("method") == "actions/call"
              and (body.get("params") or {}).get("name") == "security.decision.verify")
    mode = "executor" if check and not verify else "action"
    claims = ["agenticdome.decision.v1", str(tenant), path, workload, mode, stamp, nonce, digest]
    signature = key.sign(canonical_json(claims), padding.PKCS1v15(), hashes.SHA256())
    return ".".join((workload, mode, stamp, nonce, base64.b64encode(signature).decode("ascii")))

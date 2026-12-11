"""Create a short-lived role assertion for one workload exchange."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
import secrets
import uuid


def sign_role_proof(*, region: str, tenant_id: str, deployment_id: str, agent_id: str, framework: str) -> dict[str, str]:
    """Sign GetCallerIdentity using the AWS workload's standard credential chain."""
    if not isinstance(region, str) or not re.fullmatch(r"[a-z]{2}-[a-z]+-[1-9][0-9]?", region) or region.startswith("cn-"):
        raise ValueError("A commercial AWS STS region is required")
    deployment_id = str(uuid.UUID(deployment_id))
    for value, limit in ((tenant_id, 191), (agent_id, 191), (framework, 64)):
        if not isinstance(value, str) or not 1 <= len(value) <= limit or value != value.strip() or any(
            ord(char) < 32 or ord(char) == 127 for char in value
        ):
            raise ValueError("Workload identity labels must be bounded text")

    try:
        from botocore.auth import SigV4Auth
        from botocore.awsrequest import AWSRequest
        from botocore.session import get_session
    except ImportError as exc:
        raise RuntimeError("Install the AWS SDK to sign an AWS workload proof") from exc

    nonce = secrets.token_hex(32)
    scope = json.dumps(
        ["agenticdome.aws-role-proof.v1", f"urn:agenticdome:identity:{tenant_id}", tenant_id,
         deployment_id, agent_id, framework, nonce], separators=(",", ":"), ensure_ascii=False,
    )
    host = f"sts.{region}.amazonaws.com"
    request = AWSRequest(
        method="POST", url=f"https://{host}/", data=b"Action=GetCallerIdentity&Version=2011-06-15",
        headers={"Host": host, "Content-Type": "application/x-www-form-urlencoded",
                 "X-AgenticDome-Workload-Binding": hashlib.sha256(scope.encode()).hexdigest()},
    )
    try:
        credentials = get_session().get_credentials()
        if credentials is None:
            raise ValueError()
        frozen = credentials.get_frozen_credentials()
        if not frozen.token or not frozen.access_key.startswith("ASIA"):
            raise ValueError()
        date = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        request.context["timestamp"] = date
        request.headers["X-Amz-Date"] = date
        request.headers["X-Amz-Security-Token"] = frozen.token
        signer = SigV4Auth(frozen, "sts", region)
        # SigV4Auth.add_auth logs its canonical request at DEBUG, including
        # the temporary session token. Reuse its signing primitives directly.
        signed_headers = signer.signed_headers(signer.headers_to_sign(request))
        canonical = signer.canonical_request(request)
        signature = signer.signature(signer.string_to_sign(request, canonical), request)
        authorization = (f"AWS4-HMAC-SHA256 Credential={signer.scope(request)}, "
                         f"SignedHeaders={signed_headers}, Signature={signature}")
    except Exception:
        raise RuntimeError("AWS role credentials are unavailable for workload identity") from None

    return {"authorization": authorization, "date": date, "session_token": frozen.token, "nonce": nonce}

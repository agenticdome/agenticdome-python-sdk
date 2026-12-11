"""Refresh tenant-approved SDK modes beside the caller's decision path."""

import os
from threading import Event, Thread
from time import monotonic
from urllib.parse import urlsplit
from uuid import UUID

SCHEMA = "agenticdome.sdk-surface-lease.v1"
PATH = "/tools/surface-policy"
SURFACES = frozenset({"input", "model_call", "tool_result", "handoff", "retrieval", "output"})
POLL_SECONDS = 12


def configured_target():
    if os.getenv("AGENTICDOME_MODE", "live").strip().lower() != "live":
        return None
    api_base = os.getenv("AGENTICDOME_API_BASE", "").strip().rstrip("/")
    tenant = os.getenv("AGENTICDOME_TENANT_ID", "").strip()
    deployment = os.getenv("AGENTICDOME_IDENTITY_DEPLOYMENT", "").strip()
    if not all((api_base, tenant, deployment, os.getenv("AGENTICDOME_API_KEY", "").strip(),
                os.getenv("AGENTICDOME_AGENT_ID", "").strip(), os.getenv("AGENTICDOME_AGENT_FRAMEWORK", "").strip())):
        return None
    if not any(os.getenv(name, "").strip() for name in (
        "AGENTICDOME_AGENT_CREDENTIAL", "AGENTICDOME_AGENT_CREDENTIAL_FILE", "AGENTICDOME_AGENT_TOKEN",
        "AGENTICDOME_AGENT_TOKEN_FILE",
    )):
        return None
    try:
        url = urlsplit(api_base)
        if not url.hostname or url.username or url.password or url.query or url.fragment:
            return None
        if url.scheme != "https" and (url.scheme != "http" or url.hostname not in {"127.0.0.1", "::1"}):
            return None
        deployment = str(UUID(deployment))
    except ValueError:
        return None
    return api_base, tenant, "identity-deployment:" + deployment


class SurfacePolicyRefresh:
    def __init__(self, target, initial=frozenset()):
        self.target = target
        self.enforced = initial
        self._stop = Event()
        self._worker = Thread(target=self._run, name="agenticdome-surface-policy", daemon=True)

    def start(self):
        self._worker.start()

    def close(self):
        self._stop.set()
        self._worker.join(timeout=1)

    def _apply(self, lease, requested_at):
        _, tenant, workload = self.target
        if not isinstance(lease, dict):
            return
        lifetime = lease.get("expires_in")
        surfaces = lease.get("enforced_surfaces")
        if (
            lease.get("schema") != SCHEMA or lease.get("tenant_id") != tenant or lease.get("workload_ref") != workload
            or type(lifetime) is not int or not 1 <= lifetime <= 30 or monotonic() >= requested_at + lifetime
            or not isinstance(surfaces, list) or len(surfaces) > len(SURFACES)
            or not all(isinstance(surface, str) and surface in SURFACES for surface in surfaces)
        ):
            return
        # Only a fresh, scoped reply can change mode, including switching back to observe.
        self.enforced = frozenset(surfaces)

    def _run(self):
        from requests.exceptions import RequestException

        from .client import AgenticDomeClient, AgenticDomeError

        api_base, tenant, _ = self.target
        client = None
        try:
            while not self._stop.is_set():
                requested_at = monotonic()
                try:
                    if client is None:
                        client = AgenticDomeClient(api_base=api_base, tenant_id=tenant, timeout=3, max_retries=0)
                    lease = client._request("GET", PATH, allow_redirects=False)
                    self._apply(lease, requested_at)
                except (AgenticDomeError, RequestException, OSError, ValueError):
                    # A broken refresh cannot turn off live enforcement. The existing
                    # inline guard still checks decisions and fails closed on errors.
                    pass
                if self._stop.wait(POLL_SECONDS):
                    return
        finally:
            if client is not None:
                client.close()

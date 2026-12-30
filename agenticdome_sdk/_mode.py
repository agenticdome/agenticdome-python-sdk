"""Runtime-mode helpers shared by the core client and framework adapters."""

from __future__ import annotations

import os
from typing import Optional


LIVE_MODE = "live"
LOCAL_SIM_MODE = "local_sim"
SUPPORTED_MODES = {LIVE_MODE, LOCAL_SIM_MODE}


def resolve_mode(value: Optional[str] = None) -> str:
    """Return a validated SDK mode without silently changing live behavior."""
    mode = str(value if value is not None else os.getenv("AGENTICDOME_MODE", LIVE_MODE)).strip().lower()
    if mode not in SUPPORTED_MODES:
        raise ValueError("AGENTICDOME_MODE must be 'live' or 'local_sim'")
    if mode == LOCAL_SIM_MODE and str(os.getenv("AGENTICDOME_PRODUCTION_MODE", "")).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }:
        raise ValueError("AGENTICDOME_MODE=local_sim is refused when AGENTICDOME_PRODUCTION_MODE=true")
    return mode


def is_local_sim_mode(value: Optional[str] = None) -> bool:
    return resolve_mode(value) == LOCAL_SIM_MODE


def managed_workload_credentials_available(api_base: str, tenant_id: str) -> bool:
    """Return true when platform federation can enrol without a tenant API key."""
    if not (str(api_base).strip() and str(tenant_id).strip()):
        return False
    deployment = (
        os.getenv("AGENTICDOME_IDENTITY_DEPLOYMENT", "")
        or os.getenv("AGENTICDOME_RUNTIME_GRID_DEPLOYMENT_UUID", "")
    ).strip()
    if not deployment:
        return False
    if os.getenv("AGENTICDOME_WORKLOAD_IDENTITY_PROVIDER","").strip():
        # The selected provider validates its own required settings before use.
        return True
    proof_names = (
        "AGENTICDOME_AGENT_TOKEN",
        "AGENTICDOME_AGENT_CREDENTIAL",
        "AGENTICDOME_WORKLOAD_TOKEN",
    )
    for name in proof_names:
        value = os.getenv(name, "").strip()
        filename = os.getenv(name + "_FILE", "").strip()
        if value or filename:
            return True
    provider = os.getenv("AGENTICDOME_IDENTITY_PROVIDER", "").strip().lower()
    if provider == "aws-iam-role":
        return bool(
            (
                os.getenv("AGENTICDOME_AWS_REGION", "")
                or os.getenv("AWS_REGION", "")
                or os.getenv("AWS_DEFAULT_REGION", "")
            ).strip()
        )
    if provider == "gcp-compute-engine":
        return bool(os.getenv("AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE", "").strip())
    if provider == "azure-managed-identity":
        return bool(os.getenv("AGENTICDOME_AZURE_RESOURCE", "").strip())
    return bool(os.getenv("AGENTICDOME_WORKLOAD_TOKEN_FILE", "").strip())


def credentials_or_local_sim(api_base: str, api_key: str, tenant_id: str) -> bool:
    """Adapters may omit cloud credentials only in the explicit simulation mode."""
    return is_local_sim_mode() or bool(
        str(api_base).strip() and str(tenant_id).strip()
        and (str(api_key).strip() or managed_workload_credentials_available(api_base, tenant_id))
    )

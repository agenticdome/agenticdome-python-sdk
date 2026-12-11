"""Workload proof sources and off-path runtime identity refresh."""

from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

import requests


_GCE_IDENTITY_URL = "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/identity"
_AZURE_IDENTITY_URL = "http://169.254.169.254/metadata/identity/oauth2/token"
_AZURE_TOKEN_URL = "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
_ENV_PROVIDER = "AGENTICDOME_WORKLOAD_IDENTITY_PROVIDER"
_PLATFORM_ENV_PROVIDER = "AGENTICDOME_IDENTITY_PROVIDER"


class WorkloadIdentityError(RuntimeError):
    """No usable managed workload identity is available."""


def _https_url(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https" or not parsed.hostname or parsed.port not in (None, 443)
        or parsed.username is not None or parsed.password is not None or parsed.fragment
        or any(ord(character) <= 32 or ord(character) == 127 or character == "\\" for character in value)
    ):
        raise ValueError("Workload identity endpoints require an approved HTTPS address")
    return value


def _token(value) -> str:
    if not isinstance(value, str) or not 32 <= len(value) <= 16384 or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", value):
        raise WorkloadIdentityError("The workload identity token is invalid")
    return value


def _projected_token_path(path: str | Path) -> Path:
    try:
        value = os.fspath(path)
    except TypeError:
        raise WorkloadIdentityError("The workload identity token file is unavailable") from None
    if (
        not isinstance(value, str) or not 1 <= len(value) <= 4096 or value != value.strip()
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise WorkloadIdentityError("The workload identity token file is unavailable")
    return Path(value)


def _metadata_resource(value: str, label: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 512 or value != value.strip():
        raise ValueError(f"A bounded {label} is required")
    parsed = urlsplit(value)
    if (
        parsed.scheme not in {"https", "api"} or not parsed.netloc
        or parsed.username is not None or parsed.password is not None
        or parsed.query or parsed.fragment
        or any(ord(character) < 32 or ord(character) == 127 or character == "\\" for character in value)
    ):
        raise ValueError(f"A bounded {label} is required")
    return value


def _uuid_value(value: str | None, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", value,
    ):
        raise ValueError(f"{label} must be a UUID")
    return value


def projected_token(path: str | Path) -> Callable[[], str]:
    """Read a renewed Kubernetes or external OIDC token from a local mount."""
    source = _projected_token_path(path)

    def read() -> str:
        try:
            with source.open("rb") as handle:
                return _token(handle.read(16385).decode("ascii").strip())
        except OSError:
            raise WorkloadIdentityError("The workload identity token file is unavailable") from None
        except UnicodeDecodeError:
            raise WorkloadIdentityError("The workload identity token is invalid") from None

    return read


def github_actions_token(audience: str) -> Callable[[], str]:
    """Obtain a fresh GitHub Actions proof for the approved issuer audience."""
    if not isinstance(audience, str) or not audience.strip() or len(audience) > 512:
        raise ValueError("A bounded GitHub Actions audience is required")

    def read() -> str:
        url = _https_url(os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL", ""))
        hostname = urlsplit(url).hostname or ""
        credential = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
        if not hostname.endswith(".actions.githubusercontent.com") or not credential:
            raise WorkloadIdentityError("GitHub Actions OIDC is unavailable")
        with _proof_session() as session, session.get(
            url, params={"audience": audience},
            headers={"Authorization": f"Bearer {credential}", "Accept": "application/json"},
            timeout=(3, 8), allow_redirects=False,
        ) as response:
            if response.status_code != 200:
                raise WorkloadIdentityError("GitHub Actions did not issue a workload token")
            return _token(response.json().get("value"))

    return read


def gcp_compute_engine_token(audience: str) -> Callable[[], str]:
    """Get an ID token for the service account attached to a Compute Engine VM."""
    if (
        not isinstance(audience, str) or not 1 <= len(audience) <= 512 or audience != audience.strip()
        or any(ord(character) < 32 or ord(character) == 127 for character in audience)
    ):
        raise ValueError("A bounded Compute Engine audience is required")

    def read() -> str:
        with _proof_session() as session, session.get(
            _GCE_IDENTITY_URL, params={"audience": audience, "format": "standard"},
            headers={"Metadata-Flavor": "Google", "Accept": "text/plain"},
            timeout=(3, 8), allow_redirects=False, stream=True,
        ) as response:
            if response.status_code != 200 or response.headers.get("Metadata-Flavor") != "Google":
                raise WorkloadIdentityError("Compute Engine did not issue a workload token")
            token = bytearray()
            for chunk in response.iter_content(chunk_size=4096):
                token.extend(chunk)
                if len(token) > 16384:
                    raise WorkloadIdentityError("The workload identity token is invalid")
        try:
            return _token(token.decode("ascii").strip())
        except UnicodeDecodeError:
            raise WorkloadIdentityError("The workload identity token is invalid") from None

    return read


def _azure_user_assigned_resource_id(value: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 1024 or value != value.strip():
        raise ValueError("Azure Managed Identity resource_id must be a bounded resource ID")
    if any(ord(character) < 32 or ord(character) == 127 or character == "\\" for character in value):
        raise ValueError("Azure Managed Identity resource_id must be a bounded resource ID")
    pattern = (
        r"/subscriptions/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
        r"/resourceGroups/[A-Za-z0-9_.() -]{1,90}"
        r"/providers/Microsoft\.ManagedIdentity/userAssignedIdentities/[A-Za-z0-9_-]{1,128}"
    )
    if not re.fullmatch(pattern, value):
        raise ValueError("Azure Managed Identity resource_id must be a bounded resource ID")
    return value


def azure_managed_identity_token(
    resource: str, *, client_id: str | None = None, object_id: str | None = None, resource_id: str | None = None,
) -> Callable[[], str]:
    """Get an access token from Azure Instance Metadata Service for a managed identity."""
    resource = _metadata_resource(resource, "Azure Managed Identity resource")
    selectors = {"client_id": client_id, "object_id": object_id, "mi_res_id": resource_id}
    selected = {name: value for name, value in selectors.items() if value is not None}
    if len(selected) > 1:
        raise ValueError("Choose one Azure Managed Identity selector")
    for name, value in selected.items():
        if name == "mi_res_id":
            selected[name] = _azure_user_assigned_resource_id(value)
        elif not isinstance(value, str) or not re.fullmatch(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", value,
        ):
            raise ValueError(f"Azure Managed Identity {name} must be a UUID")

    def read() -> str:
        params = {"api-version": "2018-02-01", "resource": resource}
        params.update(selected)
        with _proof_session() as session, session.get(
            _AZURE_IDENTITY_URL, params=params,
            headers={"Metadata": "true", "Accept": "application/json"},
            timeout=(3, 8), allow_redirects=False,
        ) as response:
            if response.status_code != 200:
                raise WorkloadIdentityError("Azure Managed Identity did not issue a workload token")
            try:
                data = response.json()
                if str(data.get("token_type", "")).lower() != "bearer":
                    raise WorkloadIdentityError("Azure Managed Identity returned an invalid token response")
                returned_resource = data.get("resource")
                if returned_resource is not None and returned_resource != resource:
                    raise WorkloadIdentityError("Azure Managed Identity returned an invalid token response")
                return _token(data.get("access_token"))
            except (ValueError, TypeError, AttributeError):
                raise WorkloadIdentityError("The workload identity token is invalid") from None

    return read


def _env_value(name: str) -> str | None:
    value = os.environ.get(name, "").strip()
    return value or None


def _required_env(name: str, *, limit: int = 191) -> str:
    value = _env_value(name)
    if (
        not isinstance(value, str) or not 1 <= len(value) <= limit
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise ValueError(f"{name} is required for workload identity")
    return value


def _required_any_env(names: tuple[str, ...], *, limit: int = 191) -> str:
    for name in names:
        value = _env_value(name)
        if value:
            return _required_env(name, limit=limit)
    raise ValueError(f"{names[0]} is required for workload identity")


def azure_managed_identity_token_from_env(resource: str | None = None) -> Callable[[], str]:
    """Get an Azure Managed Identity token using bounded AgenticDome environment selectors."""
    selected_resource = resource or _env_value("AGENTICDOME_AZURE_RESOURCE")
    client_values = [
        value for value in (
            _env_value("AGENTICDOME_AZURE_CLIENT_ID"),
            _env_value("AZURE_CLIENT_ID"),
        ) if value
    ]
    client_id = client_values[0] if client_values else None
    if len(set(client_values)) > 1:
        raise ValueError("Choose one Azure Managed Identity client_id")
    object_id = _env_value("AGENTICDOME_AZURE_OBJECT_ID")
    managed_resource_id = _env_value("AGENTICDOME_AZURE_RESOURCE_ID")
    return azure_managed_identity_token(
        selected_resource, client_id=client_id, object_id=object_id, resource_id=managed_resource_id,
    )


def azure_workload_identity_token_from_env(path: str | Path | None = None) -> Callable[[], str]:
    """Read the Azure Workload Identity projected token from its configured token file."""
    if path is not None:
        return projected_token(path)
    token_paths = [
        _projected_token_path(value) for value in (
            os.environ.get("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", ""),
            os.environ.get("AZURE_FEDERATED_TOKEN_FILE", ""),
        ) if value
    ]
    if not token_paths:
        raise WorkloadIdentityError("Azure Workload Identity token file is unavailable")
    if len(token_paths) > 1:
        try:
            distinct = {path.resolve(strict=True) for path in token_paths}
        except OSError:
            distinct = {Path(os.fspath(path)) for path in token_paths}
    else:
        distinct = set(token_paths)
    if len(distinct) > 1:
        raise ValueError("Choose one Azure Workload Identity token file")
    return projected_token(token_paths[0])


def azure_workload_identity_token(
    resource: str, *, tenant_id: str | None = None, client_id: str | None = None, path: str | Path | None = None,
) -> Callable[[], str]:
    """Exchange an Azure federated token file for an Entra workload access token."""
    resource = _metadata_resource(resource, "Azure Workload Identity resource")
    tenant_values = [value for value in (tenant_id, _env_value("AGENTICDOME_AZURE_TENANT_ID"), _env_value("AZURE_TENANT_ID")) if value]
    client_values = [value for value in (client_id, _env_value("AGENTICDOME_AZURE_CLIENT_ID"), _env_value("AZURE_CLIENT_ID")) if value]
    if len(set(tenant_values)) > 1:
        raise ValueError("Choose one Azure Workload Identity tenant_id")
    if len(set(client_values)) > 1:
        raise ValueError("Choose one Azure Workload Identity client_id")
    selected_tenant = tenant_values[0] if tenant_values else None
    selected_client = client_values[0] if client_values else None
    selected_tenant = _uuid_value(selected_tenant, "Azure Workload Identity tenant_id")
    selected_client = _uuid_value(selected_client, "Azure Workload Identity client_id")
    assertion = azure_workload_identity_token_from_env(path)
    token_url = _AZURE_TOKEN_URL.format(tenant_id=selected_tenant)
    scope = resource.rstrip("/") + "/.default"

    def read() -> str:
        with _proof_session() as session, session.post(
            token_url,
            data={
                "grant_type": "client_credentials",
                "client_id": selected_client,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion(),
                "scope": scope,
            },
            headers={"Accept": "application/json"},
            timeout=(3, 8),
            allow_redirects=False,
        ) as response:
            if response.status_code != 200:
                raise WorkloadIdentityError("Azure Workload Identity did not issue a workload token")
            try:
                data = response.json()
                if str(data.get("token_type", "")).lower() != "bearer":
                    raise WorkloadIdentityError("Azure Workload Identity returned an invalid token response")
                returned_scope = data.get("scope")
                if returned_scope is not None:
                    scopes = returned_scope.split() if isinstance(returned_scope, str) else []
                    if scope not in scopes:
                        raise WorkloadIdentityError("Azure Workload Identity returned an invalid token response")
                return _token(data.get("access_token"))
            except (ValueError, TypeError, AttributeError):
                raise WorkloadIdentityError("The workload identity token is invalid") from None

    return read


def _proof_session() -> requests.Session:
    session = requests.Session()
    session.trust_env = False
    return session


class FederatedIdentity:
    """Prewarm and renew one tenant, deployment, agent and framework identity."""

    def __init__(
        self, *, api_base: str, tenant_id: str, deployment_id: str, agent_id: str,
        framework: str, proof: Callable[[], str] | None = None, aws_region: str | None = None,
    ) -> None:
        if (proof is None) == (aws_region is None):
            raise ValueError("Choose one workload proof source")
        self.api_base = _https_url(api_base).rstrip("/")
        parsed = urlsplit(self.api_base)
        if parsed.query:
            raise ValueError("The assigned runtime base URL cannot include a query")
        self.tenant_id = self._label(tenant_id, 191)
        self.deployment_id = str(uuid.UUID(deployment_id))
        self.agent_id = self._label(agent_id, 191)
        self.framework = self._label(framework, 64)
        self._proof = proof
        self._aws_region = aws_region
        self._current: tuple[str, float, float] | None = None
        self._worker: threading.Thread | None = None
        self._closed = threading.Event()
        self._lifecycle = threading.Lock()

    @classmethod
    def from_env(cls) -> FederatedIdentity:
        """Build a keyless workload identity from bounded AgenticDome environment settings."""
        provider = (_env_value(_ENV_PROVIDER) or _env_value(_PLATFORM_ENV_PROVIDER) or "").lower().replace("-", "_")
        aliases = {
            "projected": "projected_token",
            "projected_jwt": "projected_token",
            "token_file": "projected_token",
            "kubernetes_service_account": "projected_token",
            "generic_oidc": "projected_token",
            "github": "github_actions",
            "github_oidc": "github_actions",
            "gce": "gcp_compute_engine",
            "gcp": "gcp_compute_engine",
            "gcp_compute": "gcp_compute_engine",
            "google_compute_engine": "gcp_compute_engine",
            "aws_iam_role": "aws_sts",
            "aws_signed_sts_fixture": "aws_sts",
            "azure_mi": "azure_managed_identity",
            "azure_managed": "azure_managed_identity",
            "azure_wi": "azure_workload_identity",
            "azure_workload": "azure_workload_identity",
        }
        provider = aliases.get(provider, provider)
        base = {
            "api_base": _required_env("AGENTICDOME_API_BASE", limit=512),
            "tenant_id": _required_env("AGENTICDOME_TENANT_ID"),
            "deployment_id": _required_env("AGENTICDOME_IDENTITY_DEPLOYMENT", limit=36),
            "agent_id": _required_env("AGENTICDOME_AGENT_ID"),
            "framework": _required_env("AGENTICDOME_AGENT_FRAMEWORK", limit=64),
        }
        if provider == "projected_token":
            filename = _required_env("AGENTICDOME_WORKLOAD_TOKEN_FILE", limit=4096)
            return cls(**base, proof=projected_token(filename))
        if provider == "github_actions":
            return cls(**base, proof=github_actions_token(_required_any_env(
                ("AGENTICDOME_WORKLOAD_AUDIENCE", "AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE"), limit=512,
            )))
        if provider == "gcp_compute_engine":
            return cls(**base, proof=gcp_compute_engine_token(_required_any_env(
                ("AGENTICDOME_WORKLOAD_AUDIENCE", "AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE"), limit=512,
            )))
        if provider == "aws_sts":
            region = _env_value("AGENTICDOME_AWS_REGION") or _env_value("AWS_REGION") or _env_value("AWS_DEFAULT_REGION")
            if not region:
                raise ValueError("AGENTICDOME_AWS_REGION is required for AWS workload identity")
            return cls(**base, aws_region=region)
        if provider == "azure_managed_identity":
            return cls(**base, proof=azure_managed_identity_token_from_env())
        if provider == "azure_workload_identity":
            resource = _env_value("AGENTICDOME_AZURE_RESOURCE")
            if not resource:
                raise ValueError("AGENTICDOME_AZURE_RESOURCE is required for Azure Workload Identity")
            return cls(**base, proof=azure_workload_identity_token(resource))
        raise ValueError(
            "AGENTICDOME_WORKLOAD_IDENTITY_PROVIDER must be one of projected_token, github_actions, "
            "aws_sts, gcp_compute_engine, azure_managed_identity, or azure_workload_identity"
        )

    @staticmethod
    def env_configured() -> bool:
        """Return whether the SDK should attempt explicit environment federation."""
        return bool(_env_value(_ENV_PROVIDER) or _env_value(_PLATFORM_ENV_PROVIDER))

    @staticmethod
    def _label(value: str, limit: int) -> str:
        if not isinstance(value, str) or not value.strip() or len(value) > limit or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError("Workload identity labels must be bounded text")
        return value.strip()

    def _refresh(self) -> None:
        started = time.monotonic()
        headers = {"X-Tenant-Id": self.tenant_id, "X-AgenticDome-Deployment": self.deployment_id}
        labels = {"agent_id": self.agent_id, "framework": self.framework}
        if self._aws_region is None:
            headers["X-AgenticDome-Workload-Token"] = _token(self._proof())
        else:
            from ._aws_sts import sign_role_proof

            try:
                proof = sign_role_proof(region=self._aws_region, tenant_id=self.tenant_id,
                                        deployment_id=self.deployment_id, **labels)
            except RuntimeError:
                raise WorkloadIdentityError("AWS role proof is unavailable") from None
            labels["aws_sts_proof"] = json.dumps(proof, separators=(",", ":"))
        with _proof_session() as session, session.post(
            self.api_base + "/identity/v1/workload", headers=headers, json=labels,
            timeout=(3, 8), allow_redirects=False,
        ) as response:
            if response.status_code != 200:
                raise WorkloadIdentityError("The assigned runtime rejected the workload proof")
            data = response.json()
        lifetime = data.get("expires_in")
        if (
            data.get("token_type") != "Bearer" or data.get("deployment_id") != self.deployment_id
            or type(lifetime) is not int or not 1 <= lifetime <= 900
            or started + lifetime <= time.monotonic()
        ):
            raise WorkloadIdentityError("The assigned runtime returned invalid identity metadata")
        self._current = (
            _token(data.get("access_token")), started + lifetime, started + max(1, lifetime - min(30, lifetime / 4)),
        )

    def start(self) -> FederatedIdentity:
        """Get the first identity during application startup."""
        with self._lifecycle:
            if self._closed.is_set():
                raise WorkloadIdentityError("This workload identity provider is closed")
            if self._worker is None:
                try:
                    self._refresh()
                except (OSError, ValueError, AttributeError, requests.RequestException, WorkloadIdentityError):
                    raise WorkloadIdentityError("Workload identity startup failed") from None
                self._worker = threading.Thread(target=self._renew, name="agenticdome-workload-identity", daemon=True)
                self._worker.start()
        return self

    def _renew(self) -> None:
        while (state := self._current) is not None:
            delay = max(0, state[2] - time.monotonic())
            if self._closed.wait(delay):
                return
            try:
                self._refresh()
            except (OSError, ValueError, AttributeError, requests.RequestException, WorkloadIdentityError):
                if self._closed.wait(5):
                    return

    def token(self) -> str:
        """Read a cached, live identity without I/O or waiting."""
        state = self._current
        if state is None or self._closed.is_set() or time.monotonic() >= state[1]:
            raise WorkloadIdentityError("No current workload identity is available")
        return state[0]

    def close(self) -> None:
        with self._lifecycle:
            self._closed.set()
            self._current = None
        if self._worker is not None and self._worker is not threading.current_thread():
            self._worker.join(timeout=0.2)

    def __enter__(self) -> FederatedIdentity:
        return self.start()

    def __exit__(self, *_exc) -> None:
        self.close()

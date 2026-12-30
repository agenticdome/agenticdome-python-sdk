import json
import time
import uuid
from types import SimpleNamespace

import pytest

from agenticdome_sdk import federation
from agenticdome_sdk.client import AgenticDomeClient, AgenticDomeError


def fake_token(label):
    return label * 11 + "." + "b" * 12 + "." + "c" * 12


class Response:
    status_code = 200

    def __init__(self, data):
        self.data = data

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def json(self):
        return self.data


class MetadataResponse(Response):
    def __init__(self, body, *, status=200, flavor="Google"):
        self.body = body
        self.status_code = status
        self.headers = {"Metadata-Flavor": flavor}

    def iter_content(self, chunk_size):
        for offset in range(0, len(self.body), chunk_size):
            yield self.body[offset:offset + chunk_size]


def configure_federated_env(monkeypatch, deployment, *, provider="azure_managed_identity"):
    for name in (
        "AGENTICDOME_API_KEY", "AGENTICDOME_BEARER_TOKEN", "AGENTICDOME_SERVICE_TOKEN", "SERVICE_SECRET",
        "AGENTICDOME_AWS_REGION", "AWS_REGION", "AWS_DEFAULT_REGION",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://runtime.example.test")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "fixture-tenant")
    monkeypatch.setenv("AGENTICDOME_IDENTITY_DEPLOYMENT", deployment)
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_AGENT_FRAMEWORK", "python")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_IDENTITY_PROVIDER", provider)


def test_federated_client_uses_the_preissued_token_without_an_api_key_or_exchange_on_decision(tmp_path, monkeypatch):
    deployment = str(uuid.uuid4())
    source_file = tmp_path / "projected-token"
    source_file.write_text(fake_token("a") + "\n")
    exchanges = []

    def issue(session, url, **options):
        assert session.trust_env is False
        exchanges.append((url, options))
        return Response({"access_token": fake_token("d"), "token_type": "Bearer",
                         "expires_in": 600, "deployment_id": deployment})

    monkeypatch.setattr(federation.requests.Session, "post", issue)
    monkeypatch.setenv("AGENTICDOME_API_KEY", "unrelated-fictional-key")
    provider = federation.FederatedIdentity(
        api_base="https://runtime.example.test", tenant_id="fixture-tenant", deployment_id=deployment,
        agent_id="fixture-agent", framework="python", proof=federation.projected_token(source_file),
    )
    sdk = AgenticDomeClient(federated_identity=provider)
    requests_seen = []

    def guardrail(**options):
        requests_seen.append(options)
        return SimpleNamespace(status_code=200, ok=True, headers={"X-AgenticDome-Identity":"verified"}, text='{"verdict":"ALLOWED"}',
                               json=lambda: {"verdict": "ALLOWED"})

    monkeypatch.setattr(sdk.session, "request", guardrail)
    with pytest.raises(federation.WorkloadIdentityError):
        sdk.guardrail_validate(text="Fixture", direction="input", agent_id="fixture-agent")
    with provider:
        for _ in range(3):
            assert sdk.guardrail_validate(text="Fixture", direction="input", agent_id="fixture-agent")["verdict"] == "ALLOWED"
        with pytest.raises(AgenticDomeError):
            sdk._request("GET", "/tools/provenance/status")
        with pytest.raises(AgenticDomeError):
            sdk._request("POST", "/tools/guardrail/validate", tenant_id="different-tenant")
        with sdk.identity_context(user_token="fictional-user-token"):
            sdk.guardrail_validate(text="Fixture", direction="input", agent_id="fixture-agent")
            assert requests_seen[-1]["headers"]["X-AgenticDome-User-Token"] == "fictional-user-token"
        sdk.guardrail_validate(text="Fixture", direction="input", agent_id="fixture-agent")
        assert "X-AgenticDome-User-Token" not in requests_seen[-1]["headers"]
        for path in ("/mcp","/a2a","/tools/execution/authorize","/gateway/v1/guard",
                     "/mesh/content/inspect","/mesh/evidence/events","/mesh/evidence/outcomes","/mesh/validate"):
            with sdk.identity_context(delegation_token="scoped", task_id="case-1"):
                sdk._request("POST",path,json_body={"agent_id":"fixture-agent","platform":"python"})
            assert requests_seen[-1]["headers"]["X-AgenticDome-Delegation-Token"]=="scoped"
        with pytest.raises(AgenticDomeError):
            sdk._request("POST","/mcp",json_body={"params":{"arguments":{"agent_id":"different"}}})
    assert len(exchanges) == 1
    url, request = exchanges[0]
    assert url == "https://runtime.example.test/identity/v1/workload"
    assert request["headers"]["X-AgenticDome-Workload-Token"] == fake_token("a")
    assert request["allow_redirects"] is False
    for request in requests_seen:
        assert request["headers"]["X-AgenticDome-Agent-Token"] == fake_token("d")
        assert "X-API-Key" not in request["headers"]
        assert "X-AgenticDome-Workload-Token" not in request["headers"]
        assert request["allow_redirects"] is False
        assert request["json"]["platform"] == "python"
    assert len(requests_seen) == 13
    assert "unrelated-fictional-key" not in json.dumps(requests_seen)
    assert sdk.session.trust_env is False


def test_federated_identity_from_env_uses_azure_managed_identity(monkeypatch):
    deployment = str(uuid.uuid4())
    resource = "api://agenticdome-fixture-workload"
    configure_federated_env(monkeypatch, deployment)
    monkeypatch.setenv("AGENTICDOME_AZURE_RESOURCE", resource)
    calls = []

    def get(session, url, **options):
        assert session.trust_env is False
        calls.append((url, options))
        return Response({"access_token": fake_token("m"), "token_type": "Bearer", "resource": resource})

    def post(session, url, **options):
        assert session.trust_env is False
        calls.append((url, options))
        return Response({
            "access_token": fake_token("a"), "token_type": "Bearer", "expires_in": 600, "deployment_id": deployment,
        })

    monkeypatch.setattr(federation.requests.Session, "get", get)
    monkeypatch.setattr(federation.requests.Session, "post", post)
    identity = federation.FederatedIdentity.from_env()
    with identity:
        assert identity.token() == fake_token("a")
    assert calls[0] == (
        "http://169.254.169.254/metadata/identity/oauth2/token",
        {"params": {"api-version": "2018-02-01", "resource": resource},
         "headers": {"Metadata": "true", "Accept": "application/json"},
         "timeout": (3, 8), "allow_redirects": False},
    )
    assert calls[1][0] == "https://runtime.example.test/identity/v1/workload"
    assert calls[1][1]["headers"]["X-AgenticDome-Workload-Token"] == fake_token("m")
    assert calls[1][1]["json"] == {"agent_id": "fixture-agent", "framework": "python"}


def test_federated_identity_from_env_uses_azure_workload_identity_exchange(tmp_path, monkeypatch):
    deployment = str(uuid.uuid4())
    tenant_id = str(uuid.uuid4())
    client_id = str(uuid.uuid4())
    resource = "api://agenticdome-fixture-workload"
    token_file = tmp_path / "azure-federated-token"
    token_file.write_text(fake_token("w"))
    configure_federated_env(monkeypatch, deployment, provider="azure_workload_identity")
    monkeypatch.setenv("AGENTICDOME_AZURE_RESOURCE", resource)
    monkeypatch.setenv("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("AZURE_TENANT_ID", tenant_id)
    monkeypatch.setenv("AZURE_CLIENT_ID", client_id)
    calls = []

    def post(session, url, **options):
        assert session.trust_env is False
        calls.append((url, options))
        if url.startswith("https://login.microsoftonline.com/"):
            return Response({"access_token": fake_token("m"), "token_type": "Bearer", "scope": resource + "/.default"})
        return Response({
            "access_token": fake_token("a"), "token_type": "Bearer", "expires_in": 600, "deployment_id": deployment,
        })

    monkeypatch.setattr(federation.requests.Session, "post", post)
    identity = federation.FederatedIdentity.from_env()
    with identity:
        assert identity.token() == fake_token("a")
    assert calls[0] == (
        f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
        {"data": {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": fake_token("w"),
            "scope": resource + "/.default",
        }, "headers": {"Accept": "application/json"}, "timeout": (3, 8), "allow_redirects": False},
    )
    assert calls[1][0] == "https://runtime.example.test/identity/v1/workload"
    assert calls[1][1]["headers"]["X-AgenticDome-Workload-Token"] == fake_token("m")


def test_agenticdome_client_auto_uses_env_federation_without_api_key(monkeypatch):
    deployment = str(uuid.uuid4())
    resource = "api://agenticdome-fixture-workload"
    configure_federated_env(monkeypatch, deployment)
    monkeypatch.setenv("AGENTICDOME_AZURE_RESOURCE", resource)

    monkeypatch.setattr(
        federation.requests.Session,
        "get",
        lambda *_args, **_options: Response({
            "access_token": fake_token("m"), "token_type": "Bearer", "resource": resource,
        }),
    )
    monkeypatch.setattr(
        federation.requests.Session,
        "post",
        lambda *_args, **_options: Response({
            "access_token": fake_token("a"), "token_type": "Bearer", "expires_in": 600, "deployment_id": deployment,
        }),
    )
    requests_seen = []

    def guardrail(_session, **options):
        requests_seen.append(options)
        return SimpleNamespace(status_code=200, ok=True, text='{"verdict":"ALLOWED"}',
                               json=lambda: {"verdict": "ALLOWED"})

    monkeypatch.setattr(federation.requests.Session, "request", guardrail)
    client = AgenticDomeClient()
    try:
        assert client.guardrail_validate(
            text="Fixture", direction="input", agent_id="fixture-agent", platform="python",
        )["verdict"] == "ALLOWED"
    finally:
        client._federated_identity.close()
    assert requests_seen[0]["headers"]["X-AgenticDome-Agent-Token"] == fake_token("a")
    assert "X-API-Key" not in requests_seen[0]["headers"]
    assert "X-AgenticDome-Workload-Token" not in requests_seen[0]["headers"]


def test_agenticdome_client_rejects_mixed_env_federation_and_api_key(monkeypatch):
    configure_federated_env(monkeypatch, str(uuid.uuid4()))
    monkeypatch.setenv("AGENTICDOME_AZURE_RESOURCE", "api://agenticdome-fixture-workload")
    monkeypatch.setenv("AGENTICDOME_API_KEY", "fictional-api-key")
    with pytest.raises(ValueError, match="cannot be combined"):
        AgenticDomeClient()


def test_federated_identity_from_env_preserves_aws_region_binding(monkeypatch):
    deployment = str(uuid.uuid4())
    configure_federated_env(monkeypatch, deployment, provider="aws_sts")
    monkeypatch.setenv("AGENTICDOME_AWS_REGION", "us-east-2")
    signed = []
    exchanged = []

    def sign(**scope):
        signed.append(scope)
        return {"nonce": "fixture-aws-proof"}

    def exchange(session, url, **options):
        assert session.trust_env is False
        exchanged.append((url, options))
        return Response({
            "access_token": fake_token("a"), "token_type": "Bearer", "expires_in": 600, "deployment_id": deployment,
        })

    from agenticdome_sdk import _aws_sts

    monkeypatch.setattr(_aws_sts, "sign_role_proof", sign)
    monkeypatch.setattr(federation.requests.Session, "post", exchange)
    identity = federation.FederatedIdentity.from_env()
    with identity:
        assert identity.token() == fake_token("a")
    assert signed == [{
        "region": "us-east-2", "tenant_id": "fixture-tenant", "deployment_id": deployment,
        "agent_id": "fixture-agent", "framework": "python",
    }]
    assert exchanged[0][1]["json"] == {"agent_id": "fixture-agent", "framework": "python",
                                       "aws_sts_proof": '{"nonce":"fixture-aws-proof"}'}
    assert exchanged[0][1]["headers"] == {"X-Tenant-Id": "fixture-tenant", "X-AgenticDome-Deployment": deployment}


def test_aws_role_source_signs_at_startup_and_background_renewal(monkeypatch):
    from agenticdome_sdk import _aws_sts

    deployment = str(uuid.uuid4())
    signed = []
    exchanged = []

    def sign(**scope):
        assert scope == {"region": "us-east-2", "tenant_id": "fixture-tenant", "deployment_id": deployment,
                         "agent_id": "fixture-agent", "framework": "python"}
        proof = {"nonce": "fixture-" + str(len(signed))}
        signed.append(proof)
        return proof

    def exchange(session, url, **kwargs):
        assert session.trust_env is False
        assert url == "https://runtime.example.test/identity/v1/workload"
        assert kwargs["headers"] == {"X-Tenant-Id": "fixture-tenant", "X-AgenticDome-Deployment": deployment}
        assert kwargs["allow_redirects"] is False
        exchanged.append(json.loads(kwargs["json"]["aws_sts_proof"]))
        first = len(exchanged) == 1
        return Response({"access_token": fake_token("a" if first else "d"), "token_type": "Bearer",
                         "expires_in": 3 if first else 30, "deployment_id": deployment})

    monkeypatch.setattr(_aws_sts, "sign_role_proof", sign)
    monkeypatch.setattr(federation.requests.Session, "post", exchange)
    provider = federation.FederatedIdentity(
        api_base="https://runtime.example.test", tenant_id="fixture-tenant", deployment_id=deployment,
        agent_id="fixture-agent", framework="python", aws_region="us-east-2",
    )
    with provider:
        assert provider.token() == fake_token("a")
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            try:
                if provider.token() == fake_token("d"):
                    break
            except federation.WorkloadIdentityError:
                pass
            time.sleep(0.02)
        assert provider.token() == fake_token("d")
        assert exchanged == signed and len(exchanged) == 2 and exchanged[0] != exchanged[1]


@pytest.mark.parametrize("source", ["projected", "compute-engine"])
def test_background_refresh_replaces_the_token_and_the_provider_stops(tmp_path, monkeypatch, source):
    deployment = str(uuid.uuid4())
    returned = iter([(fake_token("a"), 3), (fake_token("d"), 30)])
    provider_proofs = [fake_token("b"), fake_token("e")]
    submitted = []
    if source == "compute-engine":
        proofs = iter(provider_proofs)
        monkeypatch.setattr(federation.requests.Session, "get",
                            lambda *_args, **_kwargs: MetadataResponse(next(proofs).encode("ascii")))
        proof = federation.gcp_compute_engine_token("https://workload.example.test/fixture")
    else:
        token_file = tmp_path / "projected-token"
        token_file.write_text(provider_proofs[0])
        proof = federation.projected_token(token_file)

    def exchange(*args, **kwargs):
        access_token, expires_in = next(returned)
        submitted.append(kwargs["headers"]["X-AgenticDome-Workload-Token"])
        if source == "projected":
            token_file.write_text(provider_proofs[1])
        return Response({
            "access_token": access_token, "token_type": "Bearer", "expires_in": expires_in, "deployment_id": deployment,
        })

    monkeypatch.setattr(federation.requests.Session, "post", exchange)
    provider = federation.FederatedIdentity(
        api_base="https://runtime.example.test", tenant_id="fixture-tenant", deployment_id=deployment,
        agent_id="fixture-agent", framework="python", proof=proof,
    )
    with provider:
        assert provider.token() == fake_token("a")
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            try:
                if provider.token() == fake_token("d"):
                    break
            except federation.WorkloadIdentityError:
                pass
            time.sleep(0.02)
        assert provider.token() == fake_token("d")
        assert submitted == provider_proofs
    with pytest.raises(federation.WorkloadIdentityError):
        provider.token()


def test_github_oidc_only_sends_the_job_credential_to_the_github_provider(monkeypatch):
    calls = []
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://pipelines.actions.githubusercontent.com/fixture?id=1")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "fictional-job-bearer")
    monkeypatch.setattr(federation.requests.Session, "get", lambda _, url, **kw: calls.append((url, kw)) or Response({"value": fake_token("a")}))
    read = federation.github_actions_token("fictional-approved-audience")
    assert read() == fake_token("a")
    assert calls[0][1]["allow_redirects"] is False
    assert calls[0][1]["params"] == {"audience": "fictional-approved-audience"}
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://pipelines.actions.githubusercontent.com.example.test/fixture")
    with pytest.raises(federation.WorkloadIdentityError):
        read()
    assert len(calls) == 1


def test_compute_engine_uses_only_its_fixed_identity_endpoint(monkeypatch):
    calls = []
    audience = "https://workload.example.test/fixture?name=workload"

    def get(session, url, **options):
        assert session.trust_env is False
        calls.append((url, options))
        return MetadataResponse((fake_token("a") + "\n").encode("ascii"))

    monkeypatch.setenv("GCE_METADATA_HOST", "untrusted.example.test")
    monkeypatch.setattr(federation.requests.Session, "get", get)
    read = federation.gcp_compute_engine_token(audience)
    assert calls == []
    assert read() == fake_token("a")
    assert calls == [(
        "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/identity",
        {"params": {"audience": audience, "format": "standard"},
         "headers": {"Metadata-Flavor": "Google", "Accept": "text/plain"},
         "timeout": (3, 8), "allow_redirects": False, "stream": True},
    )]


def test_azure_managed_identity_uses_only_its_fixed_metadata_endpoint(monkeypatch):
    calls = []
    resource = "api://agenticdome-fixture-workload"
    client_id = str(uuid.uuid4())

    def get(session, url, **options):
        assert session.trust_env is False
        calls.append((url, options))
        return Response({"access_token": fake_token("z"), "token_type": "Bearer"})

    monkeypatch.setenv("IDENTITY_ENDPOINT", "https://untrusted.example.test/token")
    monkeypatch.setenv("MSI_ENDPOINT", "https://untrusted.example.test/msi")
    monkeypatch.setattr(federation.requests.Session, "get", get)
    read = federation.azure_managed_identity_token(resource, client_id=client_id)
    assert calls == []
    assert read() == fake_token("z")
    assert calls == [(
        "http://169.254.169.254/metadata/identity/oauth2/token",
        {"params": {"api-version": "2018-02-01", "resource": resource, "client_id": client_id},
         "headers": {"Metadata": "true", "Accept": "application/json"},
         "timeout": (3, 8), "allow_redirects": False},
    )]


def test_azure_managed_identity_can_select_a_user_assigned_identity_by_object_id(monkeypatch):
    calls = []
    resource = "api://agenticdome-fixture-workload"
    object_id = str(uuid.uuid4())

    def get(session, url, **options):
        assert session.trust_env is False
        calls.append((url, options))
        return Response({"access_token": fake_token("o"), "token_type": "Bearer"})

    monkeypatch.setattr(federation.requests.Session, "get", get)
    read = federation.azure_managed_identity_token(resource, object_id=object_id)
    assert read() == fake_token("o")
    assert calls == [(
        "http://169.254.169.254/metadata/identity/oauth2/token",
        {"params": {"api-version": "2018-02-01", "resource": resource, "object_id": object_id},
         "headers": {"Metadata": "true", "Accept": "application/json"},
         "timeout": (3, 8), "allow_redirects": False},
    )]


def test_azure_managed_identity_can_select_a_user_assigned_identity_by_resource_id(monkeypatch):
    calls = []
    resource = "api://agenticdome-fixture-workload"
    managed_identity = (
        "/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/agenticdome-fixtures"
        "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/support-agent"
    )

    def get(session, url, **options):
        assert session.trust_env is False
        calls.append((url, options))
        return Response({"access_token": fake_token("r"), "token_type": "Bearer"})

    monkeypatch.setattr(federation.requests.Session, "get", get)
    read = federation.azure_managed_identity_token(resource, resource_id=managed_identity)
    assert read() == fake_token("r")
    assert calls == [(
        "http://169.254.169.254/metadata/identity/oauth2/token",
        {"params": {"api-version": "2018-02-01", "resource": resource, "mi_res_id": managed_identity},
         "headers": {"Metadata": "true", "Accept": "application/json"},
         "timeout": (3, 8), "allow_redirects": False},
    )]


def test_azure_managed_identity_accepts_response_bound_to_requested_resource(monkeypatch):
    resource = "api://agenticdome-fixture-workload"
    monkeypatch.setattr(
        federation.requests.Session,
        "get",
        lambda *_args, **_options: Response({
            "access_token": fake_token("a"),
            "token_type": "Bearer",
            "resource": resource,
        }),
    )
    assert federation.azure_managed_identity_token(resource)() == fake_token("a")


@pytest.mark.parametrize("response", [
    Response({"access_token": fake_token("a")}),
    Response({"access_token": fake_token("a"), "token_type": "mac"}),
    Response({"not_access_token": fake_token("a"), "token_type": "Bearer"}),
    Response({"access_token": "invalid", "token_type": "Bearer"}),
    Response({"access_token": fake_token("a"), "token_type": "Bearer", "resource": "api://another-workload"}),
    Response({"access_token": fake_token("a"), "token_type": "Bearer", "resource": ["api://agenticdome-fixture-workload"]}),
])
def test_azure_managed_identity_rejects_invalid_json_metadata_responses(monkeypatch, response):
    monkeypatch.setattr(federation.requests.Session, "get", lambda *_args, **_options: response)
    with pytest.raises(federation.WorkloadIdentityError):
        federation.azure_managed_identity_token("api://agenticdome-fixture-workload")()


def test_azure_managed_identity_rejects_non_success_metadata_response(monkeypatch):
    class ErrorResponse(Response):
        status_code = 500

    monkeypatch.setattr(federation.requests.Session, "get", lambda *_args, **_options: ErrorResponse({}))
    with pytest.raises(federation.WorkloadIdentityError):
        federation.azure_managed_identity_token("api://agenticdome-fixture-workload")()


def test_azure_managed_identity_from_env_selects_one_user_assigned_identity(monkeypatch):
    calls = []
    managed_identity = (
        "/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/agenticdome-fixtures"
        "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/support-agent"
    )
    monkeypatch.setenv("AGENTICDOME_AZURE_RESOURCE", "api://agenticdome-fixture-workload")
    monkeypatch.setenv("AGENTICDOME_AZURE_RESOURCE_ID", managed_identity)
    monkeypatch.setenv("IDENTITY_ENDPOINT", "https://untrusted.example.test/token")
    monkeypatch.setattr(
        federation.requests.Session, "get",
        lambda session, url, **options: calls.append((session.trust_env, url, options)) or Response({
            "access_token": fake_token("e"), "token_type": "Bearer",
        }),
    )
    read = federation.azure_managed_identity_token_from_env()
    assert read() == fake_token("e")
    assert calls == [(
        False,
        "http://169.254.169.254/metadata/identity/oauth2/token",
        {"params": {"api-version": "2018-02-01", "resource": "api://agenticdome-fixture-workload",
                    "mi_res_id": managed_identity},
         "headers": {"Metadata": "true", "Accept": "application/json"},
         "timeout": (3, 8), "allow_redirects": False},
    )]


def test_azure_managed_identity_from_env_normalizes_resource_and_blank_selectors(monkeypatch):
    calls = []
    resource = "api://agenticdome-fixture-workload"
    monkeypatch.setenv("AGENTICDOME_AZURE_RESOURCE", f"  {resource}  ")
    monkeypatch.setenv("AGENTICDOME_AZURE_OBJECT_ID", "   ")
    monkeypatch.setenv("AGENTICDOME_AZURE_RESOURCE_ID", "\t")
    monkeypatch.setenv("IDENTITY_ENDPOINT", "https://untrusted.example.test/token")
    monkeypatch.setattr(
        federation.requests.Session, "get",
        lambda session, url, **options: calls.append((session.trust_env, url, options)) or Response({
            "access_token": fake_token("n"), "token_type": "Bearer",
        }),
    )
    read = federation.azure_managed_identity_token_from_env()
    assert read() == fake_token("n")
    assert calls == [(
        False,
        "http://169.254.169.254/metadata/identity/oauth2/token",
        {"params": {"api-version": "2018-02-01", "resource": resource},
         "headers": {"Metadata": "true", "Accept": "application/json"},
         "timeout": (3, 8), "allow_redirects": False},
    )]


def test_azure_managed_identity_from_env_rejects_ambiguous_client_ids(monkeypatch):
    monkeypatch.setenv("AGENTICDOME_AZURE_RESOURCE", "api://agenticdome-fixture-workload")
    monkeypatch.setenv("AGENTICDOME_AZURE_CLIENT_ID", str(uuid.uuid4()))
    monkeypatch.setenv("AZURE_CLIENT_ID", str(uuid.uuid4()))
    with pytest.raises(ValueError, match="Choose one Azure Managed Identity client_id"):
        federation.azure_managed_identity_token_from_env()


def test_azure_managed_identity_from_env_rejects_multiple_selector_types(monkeypatch):
    calls = []
    managed_identity = (
        "/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/agenticdome-fixtures"
        "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/support-agent"
    )
    monkeypatch.setattr(
        federation.requests.Session, "get",
        lambda *_args, **_options: calls.append((_args, _options)) or Response({
            "access_token": fake_token("e"), "token_type": "Bearer",
        }),
    )
    monkeypatch.setenv("AGENTICDOME_AZURE_RESOURCE", "api://agenticdome-fixture-workload")
    monkeypatch.setenv("AGENTICDOME_AZURE_CLIENT_ID", str(uuid.uuid4()))
    monkeypatch.setenv("AGENTICDOME_AZURE_OBJECT_ID", str(uuid.uuid4()))
    with pytest.raises(ValueError, match="Choose one Azure Managed Identity selector"):
        federation.azure_managed_identity_token_from_env()
    monkeypatch.delenv("AGENTICDOME_AZURE_CLIENT_ID")
    monkeypatch.setenv("AGENTICDOME_AZURE_RESOURCE_ID", managed_identity)
    with pytest.raises(ValueError, match="Choose one Azure Managed Identity selector"):
        federation.azure_managed_identity_token_from_env()
    assert calls == []


def test_azure_workload_identity_from_env_reads_only_the_selected_projected_token(tmp_path, monkeypatch):
    selected = tmp_path / "azure-federated-token"
    ignored = tmp_path / "ignored-token"
    selected.write_text(fake_token("w") + "\n")
    ignored.write_text(fake_token("x") + "\n")
    monkeypatch.setenv("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", str(selected))
    monkeypatch.setenv("AZURE_FEDERATED_TOKEN_FILE", str(selected))
    monkeypatch.setenv("IDENTITY_ENDPOINT", "https://untrusted.example.test/token")
    read = federation.azure_workload_identity_token_from_env()
    assert read() == fake_token("w")
    selected.write_text(fake_token("y") + "\n")
    assert read() == fake_token("y")
    assert ignored.read_text().strip() == fake_token("x")


def test_azure_workload_identity_from_env_rejects_missing_or_ambiguous_files(tmp_path, monkeypatch):
    with pytest.raises(federation.WorkloadIdentityError, match="token file is unavailable"):
        federation.azure_workload_identity_token_from_env()
    first = tmp_path / "first-token"
    second = tmp_path / "second-token"
    first.write_text(fake_token("f"))
    second.write_text(fake_token("s"))
    monkeypatch.setenv("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", str(first))
    monkeypatch.setenv("AZURE_FEDERATED_TOKEN_FILE", str(second))
    with pytest.raises(ValueError, match="Choose one Azure Workload Identity token file"):
        federation.azure_workload_identity_token_from_env()


def test_azure_workload_identity_from_env_rejects_unbounded_configured_path(tmp_path, monkeypatch):
    token_file = tmp_path / "azure-federated-token"
    token_file.write_text(fake_token("w"))
    monkeypatch.setenv("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", f" {token_file}")
    with pytest.raises(federation.WorkloadIdentityError, match="token file is unavailable"):
        federation.azure_workload_identity_token_from_env()
    monkeypatch.setenv("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("AZURE_FEDERATED_TOKEN_FILE", str(token_file) + "\n")
    with pytest.raises(federation.WorkloadIdentityError, match="token file is unavailable"):
        federation.azure_workload_identity_token_from_env()


def test_azure_workload_identity_from_env_allows_same_projected_token_alias(tmp_path, monkeypatch):
    token_file = tmp_path / "azure-federated-token"
    token_file.write_text(fake_token("w"))
    alias = tmp_path / "azure-federated-token-alias"
    alias.symlink_to(token_file)
    monkeypatch.setenv("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", str(alias))
    monkeypatch.setenv("AZURE_FEDERATED_TOKEN_FILE", str(token_file))
    read = federation.azure_workload_identity_token_from_env()
    assert read() == fake_token("w")
    token_file.write_text(fake_token("y"))
    assert read() == fake_token("y")


def test_azure_workload_identity_exchanges_projected_token_with_fixed_entra_endpoint(tmp_path, monkeypatch):
    calls = []
    tenant_id = str(uuid.uuid4())
    client_id = str(uuid.uuid4())
    resource = "api://agenticdome-fixture-workload"
    token_file = tmp_path / "azure-federated-token"
    token_file.write_text(fake_token("w"))
    monkeypatch.setenv("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("AZURE_TENANT_ID", tenant_id)
    monkeypatch.setenv("AZURE_CLIENT_ID", client_id)
    monkeypatch.setenv("IDENTITY_ENDPOINT", "https://untrusted.example.test/token")

    def post(session, url, **options):
        assert session.trust_env is False
        calls.append((url, options))
        return Response({"access_token": fake_token("a"), "token_type": "Bearer"})

    monkeypatch.setattr(federation.requests.Session, "post", post)
    read = federation.azure_workload_identity_token(resource)
    assert read() == fake_token("a")
    assert calls == [(
        f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
        {"data": {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": fake_token("w"),
            "scope": resource + "/.default",
        }, "headers": {"Accept": "application/json"}, "timeout": (3, 8), "allow_redirects": False},
    )]


@pytest.mark.parametrize("response", [
    Response({"access_token": fake_token("a")}),
    Response({"access_token": fake_token("a"), "token_type": "mac"}),
    Response({"not_access_token": fake_token("a"), "token_type": "Bearer"}),
    Response({"access_token": "invalid", "token_type": "Bearer"}),
    Response({"access_token": fake_token("a"), "token_type": "Bearer", "scope": "api://different-workload/.default"}),
    Response({"access_token": fake_token("a"), "token_type": "Bearer", "scope": ["api://agenticdome-fixture-workload/.default"]}),
])
def test_azure_workload_identity_rejects_invalid_entra_responses(tmp_path, monkeypatch, response):
    tenant_id = str(uuid.uuid4())
    client_id = str(uuid.uuid4())
    token_file = tmp_path / "azure-federated-token"
    token_file.write_text(fake_token("w"))
    monkeypatch.setenv("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("AZURE_TENANT_ID", tenant_id)
    monkeypatch.setenv("AZURE_CLIENT_ID", client_id)
    monkeypatch.setattr(federation.requests.Session, "post", lambda *_args, **_options: response)
    with pytest.raises(federation.WorkloadIdentityError):
        federation.azure_workload_identity_token("api://agenticdome-fixture-workload")()


def test_azure_workload_identity_accepts_response_bound_to_requested_scope(tmp_path, monkeypatch):
    tenant_id = str(uuid.uuid4())
    client_id = str(uuid.uuid4())
    resource = "api://agenticdome-fixture-workload"
    token_file = tmp_path / "azure-federated-token"
    token_file.write_text(fake_token("w"))
    monkeypatch.setenv("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("AZURE_TENANT_ID", tenant_id)
    monkeypatch.setenv("AZURE_CLIENT_ID", client_id)
    monkeypatch.setattr(
        federation.requests.Session,
        "post",
        lambda *_args, **_options: Response({
            "access_token": fake_token("a"),
            "token_type": "Bearer",
            "scope": "unrelated.read " + resource + "/.default",
        }),
    )
    assert federation.azure_workload_identity_token(resource)() == fake_token("a")


def test_azure_workload_identity_exchange_rejects_unbounded_entra_metadata(tmp_path, monkeypatch):
    token_file = tmp_path / "azure-federated-token"
    token_file.write_text(fake_token("w"))
    monkeypatch.setenv("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("AZURE_TENANT_ID", "organizations")
    monkeypatch.setenv("AZURE_CLIENT_ID", str(uuid.uuid4()))
    with pytest.raises(ValueError, match="tenant_id must be a UUID"):
        federation.azure_workload_identity_token("api://agenticdome-fixture-workload")
    monkeypatch.setenv("AZURE_TENANT_ID", str(uuid.uuid4()))
    monkeypatch.setenv("AZURE_CLIENT_ID", "not-a-uuid")
    with pytest.raises(ValueError, match="client_id must be a UUID"):
        federation.azure_workload_identity_token("api://agenticdome-fixture-workload")
    with pytest.raises(ValueError, match="bounded Azure Workload Identity resource"):
        federation.azure_workload_identity_token("http://example.test/resource")
    monkeypatch.setenv("AGENTICDOME_AZURE_CLIENT_ID", str(uuid.uuid4()))
    monkeypatch.setenv("AZURE_CLIENT_ID", str(uuid.uuid4()))
    with pytest.raises(ValueError, match="Choose one Azure Workload Identity client_id"):
        federation.azure_workload_identity_token("api://agenticdome-fixture-workload")


def test_azure_workload_identity_rejects_conflicting_explicit_binding(tmp_path, monkeypatch):
    token_file = tmp_path / "azure-federated-token"
    token_file.write_text(fake_token("w"))
    tenant_id = str(uuid.uuid4())
    client_id = str(uuid.uuid4())
    monkeypatch.setenv("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("AZURE_TENANT_ID", str(uuid.uuid4()))
    with pytest.raises(ValueError, match="Choose one Azure Workload Identity tenant_id"):
        federation.azure_workload_identity_token(
            "api://agenticdome-fixture-workload",
            tenant_id=tenant_id,
            client_id=client_id,
        )
    monkeypatch.setenv("AZURE_TENANT_ID", tenant_id)
    monkeypatch.setenv("AZURE_CLIENT_ID", str(uuid.uuid4()))
    with pytest.raises(ValueError, match="Choose one Azure Workload Identity client_id"):
        federation.azure_workload_identity_token(
            "api://agenticdome-fixture-workload",
            tenant_id=tenant_id,
            client_id=client_id,
        )


@pytest.mark.parametrize("path", ["", " ", "\t", "token\nfile"])
def test_azure_workload_identity_from_env_rejects_unbounded_explicit_path(path):
    with pytest.raises(federation.WorkloadIdentityError, match="token file is unavailable"):
        federation.azure_workload_identity_token_from_env(path)


@pytest.mark.parametrize("contents", ["", "not-a-jwt", "\xff"])
def test_azure_workload_identity_from_env_rejects_unusable_token_file(tmp_path, monkeypatch, contents):
    token_file = tmp_path / "azure-federated-token"
    token_file.write_bytes(contents.encode("latin1"))
    monkeypatch.setenv("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", str(token_file))
    with pytest.raises(federation.WorkloadIdentityError):
        federation.azure_workload_identity_token_from_env()()


def test_azure_workload_identity_file_can_drive_startup_and_background_renewal(tmp_path, monkeypatch):
    deployment = str(uuid.uuid4())
    token_file = tmp_path / "azure-federated-token"
    provider_proofs = [fake_token("w"), fake_token("y")]
    token_file.write_text(provider_proofs[0])
    monkeypatch.setenv("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", str(token_file))
    returned = iter([(fake_token("a"), 3), (fake_token("d"), 30)])
    submitted = []

    def exchange(*_args, **kwargs):
        access_token, expires_in = next(returned)
        submitted.append(kwargs["headers"]["X-AgenticDome-Workload-Token"])
        token_file.write_text(provider_proofs[min(len(submitted), 1)])
        return Response({
            "access_token": access_token, "token_type": "Bearer", "expires_in": expires_in, "deployment_id": deployment,
        })

    monkeypatch.setattr(federation.requests.Session, "post", exchange)
    provider = federation.FederatedIdentity(
        api_base="https://runtime.example.test", tenant_id="fixture-tenant", deployment_id=deployment,
        agent_id="fixture-agent", framework="python", proof=federation.azure_workload_identity_token_from_env(),
    )
    with provider:
        assert provider.token() == fake_token("a")
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            try:
                if provider.token() == fake_token("d"):
                    break
            except federation.WorkloadIdentityError:
                pass
            time.sleep(0.02)
        assert provider.token() == fake_token("d")
        assert submitted == provider_proofs


def test_azure_workload_identity_entra_exchange_can_drive_runtime_identity_renewal(tmp_path, monkeypatch):
    deployment = str(uuid.uuid4())
    tenant_id = str(uuid.uuid4())
    client_id = str(uuid.uuid4())
    resource = "api://agenticdome-fixture-workload"
    token_file = tmp_path / "azure-federated-token"
    projected_assertions = [fake_token("w"), fake_token("y")]
    entra_tokens = [fake_token("m"), fake_token("n")]
    runtime_tokens = [(fake_token("a"), 3), (fake_token("d"), 30)]
    token_file.write_text(projected_assertions[0])
    monkeypatch.setenv("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("AZURE_TENANT_ID", tenant_id)
    monkeypatch.setenv("AZURE_CLIENT_ID", client_id)
    calls = []

    def post(session, url, **options):
        assert session.trust_env is False
        calls.append((url, options))
        if url == f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token":
            index = len([call for call in calls if call[0] == url]) - 1
            assert options["data"] == {
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": projected_assertions[index],
                "scope": resource + "/.default",
            }
            token_file.write_text(projected_assertions[min(index + 1, 1)])
            return Response({"access_token": entra_tokens[index], "token_type": "Bearer"})
        assert url == "https://runtime.example.test/identity/v1/workload"
        index = len([call for call in calls if call[0] == url]) - 1
        access_token, expires_in = runtime_tokens[index]
        assert options["headers"]["X-AgenticDome-Workload-Token"] == entra_tokens[index]
        assert "X-API-Key" not in options["headers"]
        assert options["json"] == {"agent_id": "fixture-agent", "framework": "python"}
        return Response({
            "access_token": access_token, "token_type": "Bearer",
            "expires_in": expires_in, "deployment_id": deployment,
        })

    monkeypatch.setattr(federation.requests.Session, "post", post)
    provider = federation.FederatedIdentity(
        api_base="https://runtime.example.test", tenant_id="fixture-tenant", deployment_id=deployment,
        agent_id="fixture-agent", framework="python",
        proof=federation.azure_workload_identity_token(resource),
    )
    with provider:
        assert provider.token() == fake_token("a")
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            try:
                if provider.token() == fake_token("d"):
                    break
            except federation.WorkloadIdentityError:
                pass
            time.sleep(0.02)
        assert provider.token() == fake_token("d")

    assert [call[0] for call in calls] == [
        f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
        "https://runtime.example.test/identity/v1/workload",
        f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
        "https://runtime.example.test/identity/v1/workload",
    ]


def test_azure_managed_identity_can_drive_startup_and_background_renewal(monkeypatch):
    deployment = str(uuid.uuid4())
    returned = iter([(fake_token("a"), 3), (fake_token("d"), 30)])
    provider_proofs = [fake_token("m"), fake_token("n")]
    proofs = iter(provider_proofs)
    submitted = []
    monkeypatch.setattr(
        federation.requests.Session, "get",
        lambda *_args, **_options: Response({"access_token": next(proofs), "token_type": "Bearer"}),
    )

    def exchange(*args, **kwargs):
        access_token, expires_in = next(returned)
        submitted.append(kwargs["headers"]["X-AgenticDome-Workload-Token"])
        return Response({
            "access_token": access_token, "token_type": "Bearer", "expires_in": expires_in, "deployment_id": deployment,
        })

    monkeypatch.setattr(federation.requests.Session, "post", exchange)
    provider = federation.FederatedIdentity(
        api_base="https://runtime.example.test", tenant_id="fixture-tenant", deployment_id=deployment,
        agent_id="fixture-agent", framework="python",
        proof=federation.azure_managed_identity_token("api://agenticdome-fixture-workload"),
    )
    with provider:
        assert provider.token() == fake_token("a")
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            try:
                if provider.token() == fake_token("d"):
                    break
            except federation.WorkloadIdentityError:
                pass
            time.sleep(0.02)
        assert provider.token() == fake_token("d")
        assert submitted == provider_proofs


@pytest.mark.parametrize("audience", ["", " ", "a\nb", "a" * 513])
def test_compute_engine_requires_a_bounded_audience(audience):
    with pytest.raises(ValueError, match="Compute Engine audience"):
        federation.gcp_compute_engine_token(audience)


@pytest.mark.parametrize("resource", ["", " ", "a\nb", "http://resource.example.test", "https://resource.example.test/path?query=1", "a" * 513])
def test_azure_managed_identity_requires_a_bounded_resource(resource):
    with pytest.raises(ValueError, match="Azure Managed Identity resource"):
        federation.azure_managed_identity_token(resource)


def test_azure_managed_identity_requires_a_bounded_client_id():
    with pytest.raises(ValueError, match="client_id"):
        federation.azure_managed_identity_token("api://agenticdome-fixture-workload", client_id="not-a-uuid")


def test_azure_managed_identity_requires_one_selector():
    with pytest.raises(ValueError, match="Choose one Azure Managed Identity selector"):
        federation.azure_managed_identity_token(
            "api://agenticdome-fixture-workload",
            client_id=str(uuid.uuid4()),
            object_id=str(uuid.uuid4()),
        )
    with pytest.raises(ValueError, match="Choose one Azure Managed Identity selector"):
        federation.azure_managed_identity_token(
            "api://agenticdome-fixture-workload",
            client_id=str(uuid.uuid4()),
            resource_id="/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/rg"
            "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/support-agent",
        )


def test_azure_managed_identity_requires_a_bounded_object_id():
    with pytest.raises(ValueError, match="object_id"):
        federation.azure_managed_identity_token("api://agenticdome-fixture-workload", object_id="not-a-uuid")


@pytest.mark.parametrize("resource_id", [
    "",
    " ",
    "a\nb",
    "https://management.azure.com/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/rg",
    "/subscriptions/not-a-uuid/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id",
    "/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/id",
    "/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/",
    "/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/" + "a" * 129,
])
def test_azure_managed_identity_requires_a_bounded_resource_id(resource_id):
    with pytest.raises(ValueError, match="resource_id"):
        federation.azure_managed_identity_token("api://agenticdome-fixture-workload", resource_id=resource_id)


@pytest.mark.parametrize("response", [
    MetadataResponse(b"fictional", status=302),
    MetadataResponse(fake_token("a").encode("ascii"), flavor="unexpected"),
    MetadataResponse(b"a" * 16385),
    MetadataResponse(b"\xff"),
    MetadataResponse(b"fictional-invalid-token"),
])
def test_compute_engine_rejects_invalid_metadata_responses(monkeypatch, response):
    monkeypatch.setattr(federation.requests.Session, "get", lambda *_args, **_options: response)
    with pytest.raises(federation.WorkloadIdentityError):
        federation.gcp_compute_engine_token("https://workload.example.test/fixture")()


@pytest.mark.parametrize("response", [
    Response({"access_token": "invalid"}),
    Response({"not_access_token": fake_token("a")}),
    Response({"access_token": fake_token("a")}),
    Response({"access_token": fake_token("a"), "token_type": "mac"}),
    Response({"access_token": fake_token("a"), "token_type": "Bearer", "resource": "api://different-workload"}),
    Response({"access_token": fake_token("a"), "token_type": "Bearer", "resource": {"value": "api://agenticdome-fixture-workload"}}),
    MetadataResponse(b"", status=500),
])
def test_azure_managed_identity_rejects_invalid_metadata_responses(monkeypatch, response):
    monkeypatch.setattr(federation.requests.Session, "get", lambda *_args, **_options: response)
    with pytest.raises(federation.WorkloadIdentityError):
        federation.azure_managed_identity_token("api://agenticdome-fixture-workload")()


@pytest.mark.parametrize("source", ["compute-engine", "azure-managed-identity"])
def test_rejected_metadata_renewal_cannot_extend_the_cached_identity(monkeypatch, source):
    deployment = str(uuid.uuid4())
    clock = [100.0]
    submitted = []
    proof = fake_token("p")
    monkeypatch.setattr(federation, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    if source == "compute-engine":
        monkeypatch.setattr(federation.requests.Session, "get",
                            lambda *_args, **_options: MetadataResponse(proof.encode("ascii")))
        proof_source = federation.gcp_compute_engine_token("https://workload.example.test/fixture")
    else:
        monkeypatch.setattr(federation.requests.Session, "get",
                            lambda *_args, **_options: Response({"access_token": proof, "token_type": "Bearer"}))
        proof_source = federation.azure_managed_identity_token("api://agenticdome-fixture-workload")

    def exchange(*_args, **options):
        submitted.append(options["headers"]["X-AgenticDome-Workload-Token"])
        if len(submitted) > 1:
            return MetadataResponse(b"", status=401)
        return Response({"access_token": fake_token("a"), "token_type": "Bearer",
                         "expires_in": 30, "deployment_id": deployment})

    monkeypatch.setattr(federation.requests.Session, "post", exchange)
    identity = federation.FederatedIdentity(
        api_base="https://runtime.example.test", tenant_id="fixture-tenant", deployment_id=deployment,
        agent_id="fixture-agent", framework="python", proof=proof_source,
    )
    identity._refresh()
    clock[0] = 125.0
    with pytest.raises(federation.WorkloadIdentityError, match="rejected the workload proof"):
        identity._refresh()
    assert submitted == [proof, proof]
    assert identity.token() == fake_token("a")
    clock[0] = 130.0
    with pytest.raises(federation.WorkloadIdentityError, match="No current workload identity"):
        identity.token()


def test_missing_azure_workload_identity_file_renewal_cannot_extend_cached_identity(tmp_path, monkeypatch):
    deployment = str(uuid.uuid4())
    token_file = tmp_path / "azure-federated-token"
    proof = fake_token("w")
    token_file.write_text(proof)
    monkeypatch.setenv("AGENTICDOME_AZURE_FEDERATED_TOKEN_FILE", str(token_file))
    clock = [100.0]
    submitted = []
    monkeypatch.setattr(federation, "time", SimpleNamespace(monotonic=lambda: clock[0]))

    def exchange(*_args, **options):
        submitted.append(options["headers"]["X-AgenticDome-Workload-Token"])
        return Response({"access_token": fake_token("a"), "token_type": "Bearer",
                         "expires_in": 30, "deployment_id": deployment})

    monkeypatch.setattr(federation.requests.Session, "post", exchange)
    identity = federation.FederatedIdentity(
        api_base="https://runtime.example.test", tenant_id="fixture-tenant", deployment_id=deployment,
        agent_id="fixture-agent", framework="python", proof=federation.azure_workload_identity_token_from_env(),
    )
    identity._refresh()
    token_file.unlink()
    clock[0] = 125.0
    with pytest.raises(federation.WorkloadIdentityError, match="token file is unavailable"):
        identity._refresh()
    assert submitted == [proof]
    assert identity.token() == fake_token("a")
    clock[0] = 130.0
    with pytest.raises(federation.WorkloadIdentityError, match="No current workload identity"):
        identity.token()

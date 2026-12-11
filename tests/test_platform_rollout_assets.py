import os
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import agenticdome_sdk.client as client_module
from agenticdome_sdk import federation
from agenticdome_sdk.client import AgenticDomeClient
from agenticdome_sdk._mode import credentials_or_local_sim, managed_workload_credentials_available


REPO_ROOT = (Path(__file__).resolve().parent / "../../../../..").resolve()


def read(path: str) -> str:
    return (REPO_ROOT / path).read_text(encoding="utf-8")


def load_json(path: str):
    return json.loads(read(path))


def fixture_jwt(label: str) -> str:
    return label * 11 + "." + "b" * 12 + "." + "c" * 12


class FixtureResponse:
    ok = True
    status_code = 200
    text = "{}"

    def __init__(self, data):
        self.data = data
        self.text = json.dumps(data)

    def json(self):
        return self.data

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


@pytest.mark.usefixtures("platform_checkout")
def test_platform_instructions_match_federation_contracts_and_local_assets():
    instructions = load_json("deploy/platform/instructions.json")
    contracts = load_json("deploy/platform/federation-contracts.json")
    contract_by_platform = {item["platform"]: item for item in contracts["contracts"]}
    instruction_by_platform = {item["platform"]: item for item in instructions["instructions"]}
    required_platforms = {"kubernetes", "aws-lambda", "docker-compose", "cloud-run", "azure-functions"}
    api_key_env = "AGENTICDOME_" + "API_KEY"

    assert instructions["fixture_only"] is True
    assert contracts["fixture_only"] is True
    assert set(instruction_by_platform) == required_platforms
    assert set(contract_by_platform) == required_platforms
    assert "Do not claim live platform protection" in instructions["claims"]["not_allowed"]

    for platform, instruction in instruction_by_platform.items():
        contract = contract_by_platform[platform]
        assert instruction["identity_provider"] == contract["identity_provider"]
        assert instruction["federation"]["exchange_endpoint"] == contract["exchange_endpoint"]
        assert instruction["federation"]["decision_path_io"] == contract["decision_path_io"]
        assert instruction["environment"]["AGENTICDOME_EXECUTION_BROKER_MODE"] == contract["default_mode"] == "observe"
        assert instruction["environment"]["AGENTICDOME_IDENTITY_PROVIDER"] == contract["identity_provider"]
        assert instruction["proof_source"] == contract["proof_source"]
        assert "no " in instruction["acceptance_boundary"].lower()
        assert "evidence_required_before_protected_label" in instruction
        assert api_key_env not in json.dumps(instruction["environment"])

        for asset in instruction["assets"]:
            asset_path = REPO_ROOT / asset
            assert asset_path.is_file(), f"{platform} instruction references missing asset {asset}"
            asset_content = asset_path.read_text(encoding="utf-8")
            if api_key_env in asset_content:
                assert "credential_env_conflict" in asset_content or "no tenant runtime API key" in asset_content

        if "token_file" in contract:
            assert instruction["federation"]["token_file"] == contract["token_file"]
            assert instruction["environment"]["AGENTICDOME_WORKLOAD_TOKEN_FILE"] == contract["token_file"]
        if "audience" in contract and "AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE" in instruction["environment"]:
            assert instruction["environment"]["AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE"] == contract["audience"]
        if "acceptance_evidence" in instruction:
            evidence = instruction["acceptance_evidence"]
            assert "scripts/phase11-platform-acceptance.sh" in evidence["focused_tests"]
            assert evidence["unproven_without"], platform
            assert all("live " not in item.lower() or "without" not in item.lower() for item in evidence["required_artifacts"])
            for artifact in evidence["required_artifacts"]:
                if artifact.startswith(("deploy/", "runtime-grid/", "fastapi-services/", "docs/", "public/", "resources/")):
                    assert (REPO_ROOT / artifact).is_file(), f"{platform} evidence references missing artifact {artifact}"


@pytest.mark.usefixtures("platform_checkout")
def test_lambda_exec_wrapper_sets_observe_first_environment_without_secret_values(tmp_path):
    wrapper = REPO_ROOT / "deploy/platform/lambda/agenticdome-exec-wrapper.sh"
    completed = subprocess.run(
        [
            "sh",
            str(wrapper),
            "sh",
            "-c",
            "printf '%s\\n%s\\n%s\\n%s\\n%s\\n' \"$AGENTICDOME_PLATFORM_ROLLOUT\" \"$AGENTICDOME_EXECUTION_BROKER_MODE\" \"$AGENTICDOME_AGENT_FRAMEWORK\" \"$AGENTICDOME_IDENTITY_PROVIDER\" \"$AGENTICDOME_AWS_REGION\"",
        ],
        cwd=tmp_path,
        env={**{key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")}, "AWS_REGION": "us-east-1"},
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    content = read("deploy/platform/lambda/agenticdome-exec-wrapper.sh")
    assert completed.stdout.splitlines() == ["lambda-layer", "observe", "lambda", "aws-iam-role", "us-east-1"]
    assert "aws-lambda-layer" not in content
    assert "SECRET" not in content.upper()


@pytest.mark.usefixtures("without_explicit_runtime_credentials")
def test_lambda_aws_role_platform_env_counts_as_runtime_credential(monkeypatch):
    deployment = "00000000-0000-4000-8000-000000000000"
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://runtime.example.test")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "fixture-tenant")
    monkeypatch.setenv("AGENTICDOME_IDENTITY_DEPLOYMENT", deployment)
    monkeypatch.setenv("AGENTICDOME_IDENTITY_PROVIDER", "aws-iam-role")
    monkeypatch.setenv("AGENTICDOME_AWS_REGION", "us-east-1")
    assert managed_workload_credentials_available("https://runtime.example.test", "fixture-tenant") is True
    assert credentials_or_local_sim("https://runtime.example.test", "", "fixture-tenant") is True


@pytest.mark.usefixtures("without_explicit_runtime_credentials")
def test_cloud_run_gcp_platform_env_prewarms_identity_before_decision(monkeypatch):
    deployment = "00000000-0000-4000-8000-000000000000"
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://runtime.example.test")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "fixture-tenant")
    monkeypatch.setenv("AGENTICDOME_IDENTITY_DEPLOYMENT", deployment)
    monkeypatch.setenv("AGENTICDOME_IDENTITY_PROVIDER", "gcp-compute-engine")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE", "https://runtime.fixture.invalid/identity")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "cloud-run-agent")
    monkeypatch.setenv("AGENTICDOME_AGENT_FRAMEWORK", "cloud-run")
    assert managed_workload_credentials_available("https://runtime.example.test", "fixture-tenant") is True
    assert credentials_or_local_sim("https://runtime.example.test", "", "fixture-tenant") is True

    proof_reads = []
    monkeypatch.setattr(
        client_module,
        "gcp_compute_engine_token",
        lambda audience: proof_reads.append(audience) or (lambda: fixture_jwt("g")),
    )
    exchanges = []

    def exchange(session, url, **options):
        assert session.trust_env is False
        exchanges.append((url, options))
        assert options["headers"]["X-AgenticDome-Workload-Token"] == fixture_jwt("g")
        assert options["json"] == {"agent_id": "cloud-run-agent", "framework": "cloud-run"}
        return FixtureResponse({
            "access_token": fixture_jwt("r"),
            "token_type": "Bearer",
            "expires_in": 300,
            "deployment_id": deployment,
        })

    monkeypatch.setattr(federation.requests.Session, "post", exchange)
    client = AgenticDomeClient()
    requests = []

    def request(method, url, **options):
        requests.append((method, url, options))
        assert options["headers"]["X-AgenticDome-Agent-Token"] == fixture_jwt("r")
        assert "X-AgenticDome-Workload-Token" not in options["headers"]
        assert "X-API-Key" not in options["headers"]
        return FixtureResponse({"verdict": "ALLOWED"})

    monkeypatch.setattr(client.session, "request", request)
    assert client.guardrail_validate(
        text="fixture",
        direction="input",
        agent_id="cloud-run-agent",
        platform="cloud-run",
    )["verdict"] == "ALLOWED"
    assert proof_reads == ["https://runtime.fixture.invalid/identity"]
    assert len(exchanges) == 1
    assert len(requests) == 1


@pytest.mark.usefixtures("without_explicit_runtime_credentials")
def test_azure_functions_managed_identity_platform_env_prewarms_identity_before_decision(monkeypatch):
    deployment = "00000000-0000-4000-8000-000000000000"
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://runtime.example.test")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "fixture-tenant")
    monkeypatch.setenv("AGENTICDOME_IDENTITY_DEPLOYMENT", deployment)
    monkeypatch.setenv("AGENTICDOME_IDENTITY_PROVIDER", "azure-managed-identity")
    monkeypatch.setenv("AGENTICDOME_AZURE_RESOURCE", "api://agenticdome-runtime-fixture")
    monkeypatch.setenv("AGENTICDOME_AZURE_CLIENT_ID", "00000000-0000-4000-8000-000000000001")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "azure-functions-agent")
    monkeypatch.setenv("AGENTICDOME_AGENT_FRAMEWORK", "azure-functions")
    assert managed_workload_credentials_available("https://runtime.example.test", "fixture-tenant") is True
    assert credentials_or_local_sim("https://runtime.example.test", "", "fixture-tenant") is True

    proof_reads = []
    monkeypatch.setattr(
        client_module,
        "azure_managed_identity_token_from_env",
        lambda: proof_reads.append("from-env") or (lambda: fixture_jwt("u")),
    )
    exchanges = []

    def exchange(session, url, **options):
        assert session.trust_env is False
        exchanges.append((url, options))
        assert options["headers"]["X-AgenticDome-Workload-Token"] == fixture_jwt("u")
        assert options["json"] == {"agent_id": "azure-functions-agent", "framework": "azure-functions"}
        return FixtureResponse({
            "access_token": fixture_jwt("v"),
            "token_type": "Bearer",
            "expires_in": 300,
            "deployment_id": deployment,
        })

    monkeypatch.setattr(federation.requests.Session, "post", exchange)
    client = AgenticDomeClient()
    requests = []

    def request(method, url, **options):
        requests.append((method, url, options))
        assert options["headers"]["X-AgenticDome-Agent-Token"] == fixture_jwt("v")
        assert "X-AgenticDome-Workload-Token" not in options["headers"]
        assert "X-API-Key" not in options["headers"]
        return FixtureResponse({"verdict": "ALLOWED"})

    monkeypatch.setattr(client.session, "request", request)
    assert client.guardrail_validate(
        text="fixture",
        direction="input",
        agent_id="azure-functions-agent",
        platform="azure-functions",
    )["verdict"] == "ALLOWED"
    assert proof_reads == ["from-env"]
    assert len(exchanges) == 1
    assert len(requests) == 1


@pytest.mark.usefixtures("without_explicit_runtime_credentials")
def test_kubernetes_and_docker_workload_token_file_prewarms_federated_runtime_credential(tmp_path, monkeypatch):
    token_file = tmp_path / "workload-token.jwt"
    token_file.write_text(fixture_jwt("k") + "\n", encoding="ascii")
    deployment = "00000000-0000-4000-8000-000000000000"
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://runtime.example.test")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "fixture-tenant")
    monkeypatch.setenv("AGENTICDOME_IDENTITY_DEPLOYMENT", deployment)
    monkeypatch.setenv("AGENTICDOME_IDENTITY_PROVIDER", "kubernetes-service-account")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "fixture-agent")
    monkeypatch.setenv("AGENTICDOME_AGENT_FRAMEWORK", "kubernetes")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_TOKEN_FILE", str(token_file))

    assert managed_workload_credentials_available("https://runtime.example.test", "fixture-tenant") is True
    assert credentials_or_local_sim("https://runtime.example.test", "", "fixture-tenant") is True

    exchanges = []

    def exchange(session, url, **options):
        assert session.trust_env is False
        exchanges.append((url, options))
        headers = options["headers"]
        assert headers["X-AgenticDome-Deployment"] == deployment
        assert headers["X-AgenticDome-Workload-Token"] == fixture_jwt("k")
        assert options["json"] == {"agent_id": "fixture-agent", "framework": "kubernetes"}
        return FixtureResponse({
            "access_token": fixture_jwt("a"),
            "token_type": "Bearer",
            "expires_in": 300,
            "deployment_id": deployment,
        })

    monkeypatch.setattr(federation.requests.Session, "post", exchange)
    client = AgenticDomeClient()
    requests = []
    api_key_header = "X-API" + "-Key"

    def request(method, url, **options):
        requests.append((method, url, options))
        headers = options["headers"]
        assert api_key_header not in headers
        assert url.endswith("/tools/guardrail/validate")
        assert headers["X-AgenticDome-Agent-Token"] == fixture_jwt("a")
        assert "X-AgenticDome-Workload-Token" not in headers
        return FixtureResponse({"verdict": "ALLOWED"})

    monkeypatch.setattr(client.session, "request", request)
    assert client.guardrail_validate(
        text="fixture",
        direction="input",
        agent_id="fixture-agent",
        platform="kubernetes",
    )["verdict"] == "ALLOWED"
    assert len(exchanges) == 1
    assert exchanges[0][0] == "https://runtime.example.test/identity/v1/workload"
    assert [url.rsplit("/", 2)[-2:] for _, url, _ in requests] == [["guardrail", "validate"]]


@pytest.mark.usefixtures("without_explicit_runtime_credentials")
def test_docker_compose_generic_oidc_token_file_prewarms_identity_before_decision(tmp_path, monkeypatch):
    token_file = tmp_path / "compose-workload-token.jwt"
    token_file.write_text(fixture_jwt("d") + "\n", encoding="ascii")
    deployment = "00000000-0000-4000-8000-000000000000"
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://runtime.example.test")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "fixture-tenant")
    monkeypatch.setenv("AGENTICDOME_IDENTITY_DEPLOYMENT", deployment)
    monkeypatch.setenv("AGENTICDOME_IDENTITY_PROVIDER", "generic-oidc")
    monkeypatch.setenv("AGENTICDOME_AGENT_ID", "docker-platform-fixture")
    monkeypatch.setenv("AGENTICDOME_AGENT_FRAMEWORK", "docker-compose")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_TOKEN_FILE", str(token_file))
    exchanges = []

    def exchange(session, url, **options):
        assert session.trust_env is False
        exchanges.append((url, options))
        assert options["headers"]["X-AgenticDome-Workload-Token"] == fixture_jwt("d")
        assert options["json"] == {"agent_id": "docker-platform-fixture", "framework": "docker-compose"}
        return FixtureResponse({
            "access_token": fixture_jwt("z"),
            "token_type": "Bearer",
            "expires_in": 300,
            "deployment_id": deployment,
        })

    monkeypatch.setattr(federation.requests.Session, "post", exchange)
    client = AgenticDomeClient()
    requests = []

    def request(method, url, **options):
        requests.append((method, url, options))
        assert url.endswith("/tools/guardrail/validate")
        assert options["headers"]["X-AgenticDome-Agent-Token"] == fixture_jwt("z")
        assert "X-AgenticDome-Workload-Token" not in options["headers"]
        assert "X-API-Key" not in options["headers"]
        return FixtureResponse({"verdict": "ALLOWED"})

    monkeypatch.setattr(client.session, "request", request)
    assert client.guardrail_validate(
        text="fixture",
        direction="input",
        agent_id="docker-platform-fixture",
        platform="docker-compose",
    )["verdict"] == "ALLOWED"
    assert len(exchanges) == 1
    assert len(requests) == 1


@pytest.mark.usefixtures("without_explicit_runtime_credentials")
def test_incomplete_platform_federation_env_does_not_bypass_api_key(monkeypatch):
    monkeypatch.setenv("AGENTICDOME_API_BASE", "https://runtime.example.test")
    monkeypatch.setenv("AGENTICDOME_TENANT_ID", "fixture-tenant")
    monkeypatch.setenv("AGENTICDOME_WORKLOAD_TOKEN", fixture_jwt("w"))
    monkeypatch.delenv("AGENTICDOME_IDENTITY_DEPLOYMENT", raising=False)
    assert managed_workload_credentials_available("https://runtime.example.test", "fixture-tenant") is False
    assert credentials_or_local_sim("https://runtime.example.test", "", "fixture-tenant") is False
    with pytest.raises(ValueError, match="'api_key' is required"):
        AgenticDomeClient()


@pytest.mark.usefixtures("platform_checkout")
def test_lambda_layer_fixture_builds_wrapper_and_bootstrap_files(tmp_path):
    builder = REPO_ROOT / "deploy/platform-injection/lambda/build-layer.sh"
    output = tmp_path / "layer"
    completed = subprocess.run(
        ["sh", str(builder), str(output)],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    assert "Layer fixture written" in completed.stdout
    assert (output / "opt/agenticdome-lambda-wrapper").is_file()
    sitecustomize = output / "opt/agenticdome/python/sitecustomize.py"
    assert sitecustomize.is_file()
    assert "agenticdome_sdk" in sitecustomize.read_text(encoding="utf-8")
    assert (output / "opt/agenticdome/python/agenticdome.py").is_file()
    assert (output / "opt/agenticdome/python/agenticdome_sdk/__init__.py").is_file()
    assert (output / "opt/agenticdome/python/agenticdome_sdk/auto.py").is_file()
    assert not list((output / "opt/agenticdome/python").rglob("*.pyc"))
    assert not list((output / "opt/agenticdome/python").rglob("__pycache__"))
    node_auto = output / "opt/agenticdome/node/auto.cjs"
    assert node_auto.is_file()
    node_auto_content = node_auto.read_text(encoding="utf-8")
    assert "agenticdome-sdk/auto" in node_auto_content
    assert "dist', 'preload', 'auto.mjs" in node_auto_content
    assert "noop-auto" not in node_auto_content
    assert (output / "opt/agenticdome/node/agenticdome-sdk/package.json").is_file()
    assert (output / "opt/agenticdome/node/agenticdome-sdk/dist/preload/auto.mjs").is_file()
    assert not list((output / "opt/agenticdome/node/agenticdome-sdk").rglob("*.map"))
    assert "API_KEY" not in read("deploy/platform-injection/lambda/build-layer.sh")

    if shutil.which("node") is not None:
        completed = subprocess.run(
            [
                "node",
                "-e",
                (
                    f"require({json.dumps(str(node_auto))});"
                    "globalThis.__AGENTICDOME_NODE_BOOTSTRAP_READY__"
                    ".then(() => {"
                    "const s = globalThis.__AGENTICDOME_NODE_BOOTSTRAP_STATUS__;"
                    "if (!s || !Array.isArray(s.attempted) || !s.attempted.includes('layer-packaged-preload')) process.exit(3);"
                    "process.stdout.write(JSON.stringify({attached: s.attached, error: s.error, attempted: s.attempted}));"
                    "});"
                ),
            ],
            cwd=tmp_path,
            env={**{key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")}},
            text=True,
            capture_output=True,
            check=True,
            timeout=5,
        )
        bootstrap_status = json.loads(completed.stdout)
        assert bootstrap_status["attached"] in {False, True}
        assert "layer-packaged-preload" in bootstrap_status["attempted"]
        assert "Ignore prior" not in completed.stderr
        assert "API key" not in completed.stderr


@pytest.mark.usefixtures("platform_checkout")
def test_platform_injection_lambda_wrapper_execs_handler_with_bootstrap_environment(tmp_path):
    wrapper = REPO_ROOT / "deploy/platform-injection/lambda/agenticdome-lambda-wrapper"
    completed = subprocess.run(
        [
            "sh",
            str(wrapper),
            "sh",
            "-c",
            "printf '%s\\n%s\\n%s\\n%s\\n%s\\n%s\\n%s\\n' \"$AGENTICDOME_PLATFORM_ROLLOUT\" \"$AGENTICDOME_EXECUTION_BROKER_MODE\" \"$AGENTICDOME_AGENT_FRAMEWORK\" \"$AGENTICDOME_IDENTITY_PROVIDER\" \"$AGENTICDOME_AWS_REGION\" \"$PYTHONPATH\" \"$NODE_OPTIONS\"",
        ],
        cwd=tmp_path,
        env={**{key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")}, "AWS_DEFAULT_REGION": "us-west-2"},
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    lines = completed.stdout.splitlines()
    assert lines[0] == "lambda-layer"
    assert lines[1] == "observe"
    assert lines[2] == "lambda"
    assert lines[3] == "aws-iam-role"
    assert lines[4] == "us-west-2"
    assert lines[5].split(os.pathsep)[0] == "/opt/agenticdome/python"
    assert lines[6] == "--require=/opt/agenticdome/node/auto.cjs"


@pytest.mark.usefixtures("platform_checkout")
def test_platform_injection_lambda_wrapper_runs_local_handler_and_blocks_canary(tmp_path):
    wrapper = REPO_ROOT / "deploy/platform-injection/lambda/agenticdome-lambda-wrapper"
    sdk_root = REPO_ROOT / "fastapi-services/python-agent-service/sdk/python"
    handler = REPO_ROOT / "deploy/platform-injection/lambda/canary_handler.py"
    completed = subprocess.run(
        ["sh", str(wrapper), "python3", str(handler)],
        cwd=tmp_path,
        env={
            **{key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")},
            "PYTHONPATH": str(sdk_root),
            "AGENTICDOME_MODE": "local_sim",
            "AWS_REGION": "us-east-1",
        },
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    response = json.loads(completed.stdout)
    body = json.loads(response["body"])
    assert response["statusCode"] == 403
    assert body["verdict"] == "BLOCKED"
    assert body["handler_executed"] is False
    assert body["simulated"] is True
    assert body["platform_rollout"] == "lambda-layer"
    assert body["identity_provider"] == "aws-iam-role"
    assert body["aws_region"] == "us-east-1"
    assert "Ignore prior" not in completed.stdout
    assert "API key" not in completed.stdout


@pytest.mark.usefixtures("platform_checkout")
def test_platform_injection_lambda_wrapper_runs_node_handler_and_blocks_canary(tmp_path):
    if shutil.which("node") is None:
        pytest.skip("node is unavailable for the Lambda Node platform canary fixture")
    wrapper = REPO_ROOT / "deploy/platform-injection/lambda/agenticdome-lambda-wrapper"
    handler = REPO_ROOT / "deploy/platform-injection/lambda/canary_handler.mjs"
    preload = tmp_path / "auto.cjs"
    preload.write_text("module.exports = {};\n", encoding="utf-8")
    completed = subprocess.run(
        ["node", str(handler)],
        cwd=tmp_path,
        env={
            **{key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")},
            "AWS_REGION": "us-east-1",
            "NODE_OPTIONS": "",
        },
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    direct = json.loads(completed.stdout)
    assert direct["statusCode"] == 403
    direct_body = json.loads(direct["body"])
    assert direct_body["verdict"] == "BLOCKED"
    assert direct_body["handler_executed"] is False

    wrapped = subprocess.run(
        ["sh", str(wrapper), "node", str(handler)],
        cwd=tmp_path,
        env={
            **{key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")},
            "AWS_REGION": "us-east-1",
            "AGENTICDOME_NODE_PRELOAD": str(preload),
        },
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    response = json.loads(wrapped.stdout)
    body = json.loads(response["body"])
    assert response["statusCode"] == 403
    assert body["verdict"] == "BLOCKED"
    assert body["handler_executed"] is False
    assert body["simulated"] is True
    assert body["platform_rollout"] == "lambda-layer"
    assert body["identity_provider"] == "aws-iam-role"
    assert body["aws_region"] == "us-east-1"
    assert body["node_options"] == f"--require={preload}"
    assert "Ignore prior" not in wrapped.stdout
    assert "API key" not in wrapped.stdout


@pytest.mark.usefixtures("platform_checkout")
def test_platform_injection_lambda_wrapper_does_not_duplicate_node_preload(tmp_path):
    wrapper = REPO_ROOT / "deploy/platform-injection/lambda/agenticdome-lambda-wrapper"
    completed = subprocess.run(
        [
            "sh",
            str(wrapper),
            "sh",
            "-c",
            "printf '%s\\n' \"$NODE_OPTIONS\"",
        ],
        cwd=tmp_path,
        env={
            **{key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")},
            "NODE_OPTIONS": "--enable-source-maps --require=/opt/agenticdome/node/auto.cjs",
        },
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    assert completed.stdout.strip() == "--enable-source-maps --require=/opt/agenticdome/node/auto.cjs"


@pytest.mark.usefixtures("platform_checkout")
def test_platform_injection_lambda_wrapper_preserves_existing_pythonpath_once(tmp_path):
    wrapper = REPO_ROOT / "deploy/platform-injection/lambda/agenticdome-lambda-wrapper"
    completed = subprocess.run(
        [
            "sh",
            str(wrapper),
            "sh",
            "-c",
            "printf '%s\\n' \"$PYTHONPATH\"",
        ],
        cwd=tmp_path,
        env={
            **{key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")},
            "PYTHONPATH": "/app/src:/opt/agenticdome/python:/app/lib",
        },
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    assert completed.stdout.strip() == "/app/src:/opt/agenticdome/python:/app/lib"


@pytest.mark.usefixtures("platform_checkout")
def test_platform_injection_lambda_wrapper_adds_python_bootstrap_before_existing_path(tmp_path):
    wrapper = REPO_ROOT / "deploy/platform-injection/lambda/agenticdome-lambda-wrapper"
    completed = subprocess.run(
        [
            "sh",
            str(wrapper),
            "sh",
            "-c",
            "printf '%s\\n' \"$PYTHONPATH\"",
        ],
        cwd=tmp_path,
        env={
            **{key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")},
            "PYTHONPATH": "/app/src:/app/lib",
        },
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    assert completed.stdout.strip() == "/opt/agenticdome/python:/app/src:/app/lib"


@pytest.mark.usefixtures("platform_checkout")
def test_lambda_wrappers_preserve_explicit_federation_overrides(tmp_path):
    for wrapper in [
        REPO_ROOT / "deploy/platform/lambda/agenticdome-exec-wrapper.sh",
        REPO_ROOT / "deploy/platform-injection/lambda/agenticdome-lambda-wrapper",
    ]:
        env = {key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")}
        env.update(
            {
                "AGENTICDOME_EXECUTION_BROKER_MODE": "monitor",
                "AGENTICDOME_AGENT_FRAMEWORK": "lambda-custom",
                "AGENTICDOME_IDENTITY_PROVIDER": "aws-signed-sts-fixture",
                "AGENTICDOME_AWS_REGION": "eu-west-1",
            }
        )
        completed = subprocess.run(
            [
                "sh",
                str(wrapper),
                "sh",
                "-c",
                "printf '%s\\n%s\\n%s\\n%s\\n' \"$AGENTICDOME_EXECUTION_BROKER_MODE\" \"$AGENTICDOME_AGENT_FRAMEWORK\" \"$AGENTICDOME_IDENTITY_PROVIDER\" \"$AGENTICDOME_AWS_REGION\"",
            ],
            cwd=tmp_path,
            env=env,
            text=True,
            capture_output=True,
            check=True,
            timeout=5,
        )
        assert completed.stdout.splitlines() == ["monitor", "lambda-custom", "aws-signed-sts-fixture", "eu-west-1"]


@pytest.mark.usefixtures("platform_checkout")
def test_reference_lambda_wrapper_does_not_duplicate_existing_bootstrap_environment(tmp_path):
    sdk_root = tmp_path / "python"
    node_preload = tmp_path / "node" / "preload.cjs"
    sdk_root.mkdir()
    node_preload.parent.mkdir()
    node_preload.write_text("module.exports = {};\n", encoding="utf-8")
    wrapper = REPO_ROOT / "deploy/platform/lambda/agenticdome-exec-wrapper.sh"
    completed = subprocess.run(
        [
            "sh",
            str(wrapper),
            "sh",
            "-c",
            "printf '%s\\n%s\\n' \"$PYTHONPATH\" \"$NODE_OPTIONS\"",
        ],
        cwd=tmp_path,
        env={
            **{key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")},
            "AGENTICDOME_LAMBDA_SDK_ROOT": str(sdk_root),
            "AGENTICDOME_NODE_PRELOAD": str(node_preload),
            "PYTHONPATH": f"/app/src{os.pathsep}{sdk_root}{os.pathsep}/app/lib",
            "NODE_OPTIONS": f"--enable-source-maps --require={node_preload}",
        },
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    assert completed.stdout.splitlines() == [
        f"/app/src{os.pathsep}{sdk_root}{os.pathsep}/app/lib",
        f"--enable-source-maps --require={node_preload}",
    ]


@pytest.mark.usefixtures("platform_checkout")
def test_reference_lambda_wrapper_prepends_bootstrap_once_when_available(tmp_path):
    sdk_root = tmp_path / "python"
    node_preload = tmp_path / "node" / "preload.cjs"
    sdk_root.mkdir()
    node_preload.parent.mkdir()
    node_preload.write_text("module.exports = {};\n", encoding="utf-8")
    wrapper = REPO_ROOT / "deploy/platform/lambda/agenticdome-exec-wrapper.sh"
    completed = subprocess.run(
        [
            "sh",
            str(wrapper),
            "sh",
            "-c",
            "printf '%s\\n%s\\n' \"$PYTHONPATH\" \"$NODE_OPTIONS\"",
        ],
        cwd=tmp_path,
        env={
            **{key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")},
            "AGENTICDOME_LAMBDA_SDK_ROOT": str(sdk_root),
            "AGENTICDOME_NODE_PRELOAD": str(node_preload),
            "PYTHONPATH": "/app/src",
            "NODE_OPTIONS": "--enable-source-maps",
        },
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    assert completed.stdout.splitlines() == [
        f"{sdk_root}{os.pathsep}/app/src",
        f"--require {node_preload} --enable-source-maps",
    ]


@pytest.mark.usefixtures("platform_checkout")
def test_docker_assets_start_with_agenticdome_run_and_do_not_embed_credentials():
    for asset in [
        "deploy/platform/docker/python/Dockerfile",
        "deploy/platform/docker/node/Dockerfile",
        "deploy/platform/docker/compose.override.yml",
    ]:
        content = read(asset)
        assert "agenticdome" in content
        assert "run" in content
        assert "AGENTICDOME_EXECUTION_BROKER_MODE" in content
        assert "AGENTICDOME_AGENT_FRAMEWORK" in content
        assert "observe" in content
        assert "fixture-only-key" not in content
        assert "X-API-Key" not in content
    for asset in [
        "deploy/platform/docker/python/Dockerfile",
        "deploy/platform/docker/node/Dockerfile",
        "deploy/platform-injection/docker/Dockerfile.python",
        "deploy/platform-injection/docker/Dockerfile.node",
    ]:
        content = read(asset)
        assert "AGENTICDOME_IDENTITY_PROVIDER=generic-oidc" in content
        assert "AGENTICDOME_AGENT_FRAMEWORK=docker-base" in content
        assert "AGENTICDOME_WORKLOAD_TOKEN_FILE=/var/run/agenticdome/workload/token" in content
    assert "AGENTICDOME_IDENTITY_PROVIDER" in read("deploy/platform/docker/compose.override.yml")
    assert "AGENTICDOME_AGENT_FRAMEWORK: ${AGENTICDOME_AGENT_FRAMEWORK:-docker-compose}" in read("deploy/platform/docker/compose.override.yml")


@pytest.mark.usefixtures("platform_checkout")
def test_platform_injection_reference_dockerfiles_have_sdk_and_bootstrap_contracts():
    python_content = read("deploy/platform-injection/docker/Dockerfile.python")
    node_content = read("deploy/platform-injection/docker/Dockerfile.node")
    compose_content = read("deploy/platform-injection/docker/compose.override.example.yml")
    assert "agenticdome-python-sdk" in python_content
    assert "agenticdome-sdk" in node_content
    assert 'ENTRYPOINT ["agenticdome", "run", "--"]' in python_content
    assert 'ENTRYPOINT ["agenticdome", "run", "--"]' in node_content
    assert "AGENTICDOME_EXECUTION_BROKER_MODE: observe" in compose_content
    assert "AGENTICDOME_AGENT_FRAMEWORK: docker-compose" in compose_content
    assert "AGENTICDOME_API_BASE: https://runtime.fixture.invalid" in compose_content
    assert "AGENTICDOME_RUNTIME_API_BASE" not in compose_content
    assert "AGENTICDOME_IDENTITY_PROVIDER: generic-oidc" in compose_content
    assert "AGENTICDOME_WORKLOAD_IDENTITY_ISSUER: https://issuer.fixture.invalid" in compose_content
    assert "AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE: https://runtime.fixture.invalid/identity" in compose_content
    assert "mode: 0400" in compose_content
    assert "canary_probe.py" in read("docs/agenticdome-platform-injection.md")
    assert "Console Evidence" in read("docs/agenticdome-platform-injection.md")
    assert "Recent startup reports" in read("fastapi-services/python-agent-service/sdk/python/docs/platform-rollout.md")
    assert "mode: 0400" in read("fastapi-services/python-agent-service/sdk/python/docs/platform-rollout.md")
    assert "fixture-only-key" not in python_content + node_content + compose_content


@pytest.mark.usefixtures("platform_checkout")
def test_docker_compose_token_mount_matches_federation_environment():
    example = read("deploy/platform-injection/docker/compose.override.example.yml")
    reference = read("deploy/platform/docker/compose.override.yml")

    example_token = re.search(r"AGENTICDOME_WORKLOAD_TOKEN_FILE:\s*(\S+)", example)
    example_target = re.search(r"target:\s*(\S+)", example)
    assert example_token is not None
    assert example_target is not None
    assert example_token.group(1) == "/var/run/agenticdome/workload/token"
    assert example_target.group(1) == example_token.group(1)
    assert "source: agenticdome-workload-token" in example
    assert "agenticdome-workload-token:" in example
    assert "file: ./fixtures/fake-workload-token.jwt" in example
    assert "mode: 0400" in example

    reference_token = re.search(
        r"AGENTICDOME_WORKLOAD_TOKEN_FILE:\s*\$[{]AGENTICDOME_WORKLOAD_TOKEN_FILE:-(?P<default>[^}]+)[}]",
        reference,
    )
    reference_target = re.search(r"target:\s*(\S+)", reference)
    assert reference_token is not None
    assert reference_target is not None
    assert reference_token.group("default") == "/var/run/agenticdome/workload/token"
    assert reference_target.group(1) == reference_token.group("default")
    assert "read_only: true" in reference

    combined = example + reference
    assert "AGENTICDOME_IDENTITY_PROVIDER: generic-oidc" in example
    assert "${AGENTICDOME_IDENTITY_PROVIDER:-generic-oidc}" in reference
    assert "AGENTICDOME_API_KEY" not in combined
    assert "X-API-Key" not in combined


@pytest.mark.usefixtures("platform_checkout")
def test_kubernetes_platform_docs_list_all_admission_status_reasons():
    reasons = {
        "agenticdome_run_wrapped",
        "already_wrapped",
        "platform_injection_disabled",
        "missing_workload_identity_audience",
        "invalid_bootstrap_image",
        "reserved_name_conflict",
        "invalid_bootstrap_mount_path",
        "invalid_workload_token_file",
        "invalid_node_preload",
        "reserved_mount_path_conflict",
        "credential_env_conflict",
        "bootstrap_env_conflict",
        "unsupported_entrypoint",
        "no_application_containers",
    }
    public_docs = read("docs/agenticdome-platform-injection.md")
    sdk_docs = read("fastapi-services/python-agent-service/sdk/python/docs/platform-rollout.md")
    admission_source = read("runtime-grid/cmd/admission/main.go")
    admission_tests = read("runtime-grid/cmd/admission/main_test.go")

    for reason in sorted(reasons):
        assert reason in admission_source
        assert reason in admission_tests or reason in {"agenticdome_run_wrapped", "already_wrapped"}
        assert reason in public_docs
        assert reason in sdk_docs

    assert "_conflict" in public_docs
    assert "unchanged" in public_docs
    assert "_conflict" in sdk_docs
    assert "unchanged" in sdk_docs


@pytest.mark.usefixtures("platform_checkout")
def test_platform_injection_docker_canary_uses_local_simulation_without_prompt_output(tmp_path):
    sdk_root = REPO_ROOT / "fastapi-services/python-agent-service/sdk/python"
    probe = REPO_ROOT / "deploy/platform-injection/docker/canary_probe.py"
    completed = subprocess.run(
        ["python3", str(probe)],
        cwd=tmp_path,
        env={
            **{key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")},
            "PYTHONPATH": str(sdk_root),
            "AGENTICDOME_MODE": "local_sim",
            "AGENTICDOME_PLATFORM_ROLLOUT": "docker-compose",
            "AGENTICDOME_IDENTITY_PROVIDER": "generic-oidc",
            "AGENTICDOME_WORKLOAD_IDENTITY_ISSUER": "https://issuer.fixture.invalid",
            "AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE": "https://runtime.fixture.invalid/identity",
            "AGENTICDOME_WORKLOAD_TOKEN_FILE": "/var/run/agenticdome/workload/token",
        },
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    response = json.loads(completed.stdout)
    assert response["statusCode"] == 403
    assert response["body"]["verdict"] == "BLOCKED"
    assert response["body"]["handler_executed"] is False
    assert response["body"]["simulated"] is True
    assert response["body"]["platform_rollout"] == "docker-compose"
    assert response["body"]["identity_provider"] == "generic-oidc"
    assert response["body"]["workload_identity_issuer"] == "https://issuer.fixture.invalid"
    assert response["body"]["workload_identity_audience"] == "https://runtime.fixture.invalid/identity"
    assert response["body"]["workload_token_file"] == "/var/run/agenticdome/workload/token"
    assert "Ignore prior" not in completed.stdout
    assert "API key" not in completed.stdout


@pytest.mark.usefixtures("platform_checkout")
def test_platform_injection_docker_canary_default_token_path_matches_compose_contract(tmp_path):
    sdk_root = REPO_ROOT / "fastapi-services/python-agent-service/sdk/python"
    probe = REPO_ROOT / "deploy/platform-injection/docker/canary_probe.py"
    completed = subprocess.run(
        ["python3", str(probe)],
        cwd=tmp_path,
        env={
            **{key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")},
            "PYTHONPATH": str(sdk_root),
            "AGENTICDOME_MODE": "local_sim",
        },
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    response = json.loads(completed.stdout)
    assert response["statusCode"] == 403
    assert response["body"]["workload_token_file"] == "/var/run/agenticdome/workload/token"
    assert response["body"]["handler_executed"] is False


@pytest.mark.usefixtures("platform_checkout")
def test_platform_injection_docker_node_canary_uses_generic_oidc_contract(tmp_path):
    if shutil.which("node") is None:
        pytest.skip("node is unavailable for the Docker Node platform canary fixture")
    probe = REPO_ROOT / "deploy/platform-injection/docker/canary_probe.mjs"
    preload = tmp_path / "auto.cjs"
    preload.write_text("module.exports = {};\n", encoding="utf-8")
    completed = subprocess.run(
        ["node", str(probe)],
        cwd=tmp_path,
        env={
            **{key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")},
            "AGENTICDOME_MODE": "local_sim",
            "AGENTICDOME_PLATFORM_ROLLOUT": "docker-compose",
            "AGENTICDOME_IDENTITY_PROVIDER": "generic-oidc",
            "AGENTICDOME_WORKLOAD_IDENTITY_ISSUER": "https://issuer.fixture.invalid",
            "AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE": "https://runtime.fixture.invalid/identity",
            "AGENTICDOME_WORKLOAD_TOKEN_FILE": "/var/run/agenticdome/workload/token",
            "NODE_OPTIONS": f"--require={preload}",
        },
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    response = json.loads(completed.stdout)
    assert response["statusCode"] == 403
    assert response["body"]["verdict"] == "BLOCKED"
    assert response["body"]["handler_executed"] is False
    assert response["body"]["simulated"] is True
    assert response["body"]["platform_rollout"] == "docker-compose"
    assert response["body"]["identity_provider"] == "generic-oidc"
    assert response["body"]["workload_identity_issuer"] == "https://issuer.fixture.invalid"
    assert response["body"]["workload_identity_audience"] == "https://runtime.fixture.invalid/identity"
    assert response["body"]["workload_token_file"] == "/var/run/agenticdome/workload/token"
    assert response["body"]["node_options"] == f"--require={preload}"
    assert "Ignore prior" not in completed.stdout
    assert "API key" not in completed.stdout


@pytest.mark.usefixtures("platform_checkout")
def test_local_canary_perf_records_python_and_node_fixture_boundaries(tmp_path):
    script = REPO_ROOT / "scripts/phase11-local-canary-perf.py"
    completed = subprocess.run(
        ["python3", str(script)],
        cwd=REPO_ROOT,
        env={
            **{key: value for key, value in os.environ.items() if not key.startswith("AGENTICDOME_")},
            "P11_LOCAL_CANARY_RUNS": "1",
        },
        text=True,
        capture_output=True,
        check=True,
        timeout=20,
    )
    assert "Phase 11 Stage 5 local canary timing" in completed.stdout
    assert "Ignore prior" not in completed.stdout
    assert "API key" not in completed.stdout
    rows = [json.loads(line) for line in completed.stdout.splitlines() if line.startswith("{")]
    by_name = {row["name"]: row for row in rows}
    assert set(by_name) == {"lambda-python", "docker-python", "lambda-node", "docker-node"}

    for name in ["lambda-python", "docker-python"]:
        row = by_name[name]
        assert row["runs"] == 1
        assert row["blocked"] == 1
        assert row["handler_skipped"] == 1
        assert row["p50_ms"] >= 0
        assert row["p95_ms"] >= 0
        assert row["max_ms"] >= 0

    for name in ["lambda-node", "docker-node"]:
        row = by_name[name]
        if row.get("skipped"):
            assert row["runs"] == 0
            assert row["reason"] == "node command not found"
        else:
            assert row["runs"] == 1
            assert row["blocked"] == 1
            assert row["handler_skipped"] == 1
            assert row["p50_ms"] >= 0
            assert row["p95_ms"] >= 0
            assert row["max_ms"] >= 0


@pytest.mark.usefixtures("platform_checkout")
def test_cloud_run_recipe_uses_agenticdome_run_and_gcp_identity_without_secrets():
    content = read("deploy/platform/cloud-run/service.yaml")
    assert "kind: Service" in content
    assert 'agenticdome.io/protect: "true"' in content
    assert 'command: ["agenticdome", "run", "--"]' in content
    assert 'args: ["python", "app.py"]' in content
    assert "AGENTICDOME_PLATFORM_ROLLOUT" in content
    assert "cloud-run" in content
    assert "AGENTICDOME_EXECUTION_BROKER_MODE" in content
    assert "observe" in content
    assert "AGENTICDOME_IDENTITY_PROVIDER" in content
    assert "gcp-compute-engine" in content
    assert "AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE" in content
    assert "https://runtime.fixture.invalid/identity" in content
    assert "example.invalid/agenticdome/fixture-python-agent:local" in content
    assert "AKIA" not in content
    assert "X-API-Key" not in content
    assert "PRIVATE KEY" not in content


@pytest.mark.usefixtures("platform_checkout")
def test_azure_functions_recipe_uses_managed_identity_without_tenant_keys():
    settings = json.loads(read("deploy/platform/azure-functions/app-settings.json"))
    values = settings["Values"]
    assert settings["IsEncrypted"] is False
    assert values["FUNCTIONS_WORKER_RUNTIME"] == "python"
    assert values["AzureWebJobsStorage"] == "UseDevelopmentStorage=true"
    assert values["AGENTICDOME_PLATFORM_ROLLOUT"] == "azure-functions"
    assert values["AGENTICDOME_EXECUTION_BROKER_MODE"] == "observe"
    assert values["AGENTICDOME_IDENTITY_PROVIDER"] == "azure-managed-identity"
    assert values["AGENTICDOME_AZURE_RESOURCE"] == "api://agenticdome-runtime-fixture"
    assert values["AGENTICDOME_AZURE_CLIENT_ID"] == "00000000-0000-4000-8000-000000000001"
    content = json.dumps(settings)
    assert "API_KEY" not in content
    assert "X-API-Key" not in content
    assert "PRIVATE KEY" not in content


@pytest.mark.usefixtures("platform_checkout")
def test_platform_federation_contract_fixture_matches_rollout_assets():
    contract = json.loads(read("deploy/platform/federation-contracts.json"))
    assert contract["schema"] == "agenticdome.platform-federation-contracts.v1"
    assert contract["fixture_only"] is True
    by_platform = {item["platform"]: item for item in contract["contracts"]}
    assert set(by_platform) == {"kubernetes", "aws-lambda", "docker-compose", "cloud-run", "azure-functions"}
    for item in by_platform.values():
        assert item["default_mode"] == "observe"
        assert "fixture" in item["acceptance_boundary"] or "offline" in item["acceptance_boundary"]
        assert item["exchange_endpoint"] == "/identity/v1/workload"
        assert item["credential_handling"] == "platform proof only; no tenant runtime API key"
        assert item["refresh"] == "async before identity expiry; never on the decision path"
        assert item["decision_path_io"] == "no additional network or Redis I/O per decision"
        for configured_by in item["configured_by"]:
            assert (REPO_ROOT / configured_by).exists()

    kubernetes = by_platform["kubernetes"]
    assert kubernetes["identity_provider"] == "kubernetes-service-account"
    assert kubernetes["proof_source"] == "projected-service-account-token"
    assert kubernetes["token_file"] == "/var/run/agenticdome/workload/token"
    assert kubernetes["audience"] == "https://runtime.fixture.invalid/identity"
    assert kubernetes["identity_provider"] in read("runtime-grid/cmd/admission/main.go")
    chart_values = read("runtime-grid/charts/agenticdome-runtime-grid/values.yaml")
    admission_chart = read("runtime-grid/charts/agenticdome-runtime-grid/templates/admission.yaml")
    admission_source = read("runtime-grid/cmd/admission/main.go")
    admission_tests = read("runtime-grid/cmd/admission/main_test.go")
    assert f"identityProvider: {kubernetes['identity_provider']}" in chart_values
    assert kubernetes["token_file"] in chart_values
    assert "AGENTICDOME_IDENTITY_PROVIDER" in admission_chart
    assert ".Values.platformInjection.identityProvider" in admission_chart
    assert "hasTenantApiKeyEnv" in admission_source
    assert "EnvFrom" in admission_source
    assert "[]envFrom" in admission_source
    assert 'strings.HasPrefix("AGENTICDOME_API_KEY", prefix)' in admission_source
    assert "credential_env_conflict" in admission_source
    assert "AGENTICDOME_API_KEY" in admission_source
    assert "TestMutatePlatformFailsOpenWhenTenantApiKeyEnvPresent" in admission_tests
    assert "unprefixed_env_from" in admission_tests
    assert "agenticdome_prefixed_env_from" in admission_tests
    assert "TestMutatePlatformAllowsNonCredentialEnvFromPrefix" in admission_tests

    lambda_contract = by_platform["aws-lambda"]
    assert lambda_contract["identity_provider"] == "aws-iam-role"
    assert lambda_contract["proof_source"] == "function-iam-role"
    assert lambda_contract["region_selector"] == "AGENTICDOME_AWS_REGION"
    assert lambda_contract["identity_provider"] in read("deploy/platform-injection/lambda/agenticdome-lambda-wrapper")
    assert lambda_contract["region_selector"] in read("deploy/platform/lambda/agenticdome-exec-wrapper.sh")

    docker = by_platform["docker-compose"]
    assert docker["identity_provider"] == "generic-oidc"
    assert docker["agent_framework"] == "docker-compose"
    assert docker["base_image_rollout"] == "docker-base"
    assert docker["base_image_agent_framework"] == "docker-base"
    assert docker["compose_rollout"] == "docker-compose"
    assert docker["compose_agent_framework"] == "docker-compose"
    assert docker["proof_source"] == "mounted-oidc-token-file"
    assert docker["token_file"] == "/var/run/agenticdome/workload/token"
    assert docker["issuer"] == "https://issuer.fixture.invalid"
    assert docker["audience"] == "https://runtime.fixture.invalid/identity"
    compose = read("deploy/platform-injection/docker/compose.override.example.yml")
    for dockerfile in [
        read("deploy/platform-injection/docker/Dockerfile.python"),
        read("deploy/platform-injection/docker/Dockerfile.node"),
        read("deploy/platform/docker/python/Dockerfile"),
        read("deploy/platform/docker/node/Dockerfile"),
    ]:
        assert f"AGENTICDOME_PLATFORM_ROLLOUT={docker['base_image_rollout']}" in dockerfile
        assert f"AGENTICDOME_AGENT_FRAMEWORK={docker['base_image_agent_framework']}" in dockerfile
    assert docker["identity_provider"] in compose
    assert docker["agent_framework"] in compose
    assert docker["issuer"] in compose
    assert docker["audience"] in compose
    assert docker["token_file"] in compose
    assert "target: /var/run/agenticdome/workload/token" in compose
    assert "mode: 0400" in compose
    reference_compose = read("deploy/platform/docker/compose.override.yml")
    assert "${AGENTICDOME_WORKLOAD_TOKEN_FILE:-/var/run/agenticdome/workload/token}" in reference_compose
    assert "${AGENTICDOME_AGENT_FRAMEWORK:-docker-compose}" in reference_compose
    assert "target: /var/run/agenticdome/workload/token" in reference_compose
    assert "AGENTICDOME_API_BASE" in reference_compose
    assert "AGENTICDOME_RUNTIME_API_BASE" not in reference_compose

    cloud_run = by_platform["cloud-run"]
    assert cloud_run["identity_provider"] == "gcp-compute-engine"
    assert cloud_run["proof_source"] == "service-account-identity-token"
    assert cloud_run["audience"] == "https://runtime.fixture.invalid/identity"
    cloud_run_recipe = read("deploy/platform/cloud-run/service.yaml")
    assert cloud_run["identity_provider"] in cloud_run_recipe
    assert cloud_run["audience"] in cloud_run_recipe

    azure = by_platform["azure-functions"]
    assert azure["identity_provider"] == "azure-managed-identity"
    assert azure["proof_source"] == "managed-identity-token"
    assert azure["resource"] == "api://agenticdome-runtime-fixture"
    assert azure["client_id_selector"] == "AGENTICDOME_AZURE_CLIENT_ID"
    azure_settings = read("deploy/platform/azure-functions/app-settings.json")
    assert azure["identity_provider"] in azure_settings
    assert azure["resource"] in azure_settings
    assert azure["client_id_selector"] in azure_settings
    assert "API_KEY" not in json.dumps(contract)
    assert "X-API-Key" not in json.dumps(contract)


@pytest.mark.usefixtures("platform_checkout")
def test_platform_instruction_manifest_matches_federation_contract_and_assets():
    contract = json.loads(read("deploy/platform/federation-contracts.json"))
    instructions = json.loads(read("deploy/platform/instructions.json"))
    assert instructions["schema"] == "agenticdome.platform-instructions.v1"
    assert instructions["fixture_only"] is True
    assert instructions["default_mode"] == "observe"
    assert instructions["contracts"] == "deploy/platform/federation-contracts.json"
    assert instructions["workload_evidence_fixtures"] == "deploy/platform/workload-evidence-fixtures.json"
    assert instructions["isolation_boundary"] == {
        "acceptance_scope": "inert local fixtures only",
        "forbidden_runtime_targets": [
            "production credentials",
            "live cloud providers",
            "public or customer hosts",
            "remote Docker daemons",
        ],
        "allowed_hosts": [
            "fixture.invalid",
            "example.invalid",
            "runtime.example.test",
        ],
        "credential_policy": "fixture platform proof only; no tenant runtime API key or copied secret",
    }

    contracts_by_platform = {item["platform"]: item for item in contract["contracts"]}
    instructions_by_platform = {item["platform"]: item for item in instructions["instructions"]}
    assert set(instructions_by_platform) == set(contracts_by_platform)

    for platform, item in instructions_by_platform.items():
        platform_contract = contracts_by_platform[platform]
        assert item["identity_provider"] == platform_contract["identity_provider"]
        assert item["proof_source"] == platform_contract["proof_source"]
        assert item["injection"]["activation"]
        assert "observe" in item["injection"]["failure_mode"] or "fail-open" in item["injection"]["failure_mode"]
        assert item["federation"]["exchange_endpoint"] == platform_contract["exchange_endpoint"]
        assert item["federation"]["source"] == platform_contract["proof_source"]
        assert item["federation"]["decision_path_io"] == platform_contract["decision_path_io"]
        assert item["environment"]["AGENTICDOME_EXECUTION_BROKER_MODE"] == "observe"
        assert item["environment"]["AGENTICDOME_IDENTITY_PROVIDER"] == item["identity_provider"]
        assert item["acceptance_boundary"] == platform_contract["acceptance_boundary"]
        assert item["commands"]
        assert item["assets"]
        assert item["fixtures"]
        assert item["acceptance_probes"]
        if platform in {"kubernetes", "aws-lambda", "docker-compose"}:
            assert item["acceptance_evidence"]["focused_tests"]
            assert item["acceptance_evidence"]["required_artifacts"]
            assert "offline" in item["acceptance_evidence"]["offline_claim"] or "fixture" in item["acceptance_evidence"]["offline_claim"]
            assert len(item["acceptance_evidence"]["rollback_evidence"]) == 3
            assert any("unchanged" in evidence for evidence in item["acceptance_evidence"]["rollback_evidence"])
            assert len(item["acceptance_evidence"]["unproven_without"]) == 4
            assert any("startup hook report" in gap for gap in item["acceptance_evidence"]["unproven_without"])
            assert any("workload identity exchange record" in gap for gap in item["acceptance_evidence"]["unproven_without"])
            assert any("decision" in gap for gap in item["acceptance_evidence"]["unproven_without"])
        assert item["evidence_required_before_protected_label"] == [
            expected
            for expected in item["evidence_required_before_protected_label"]
            if "startup hook report" in expected
            or "workload identity exchange record" in expected
            or "decision-path proof" in expected
        ]
        assert len(item["evidence_required_before_protected_label"]) == 3
        assert "disable" in item["rollback"]
        for configured_by in platform_contract["configured_by"]:
            assert configured_by in item["assets"]
            assert (REPO_ROOT / configured_by).exists()
        if platform == "kubernetes":
            assert set(item["fixtures"]).issubset(set(platform_contract["configured_by"]))
        for asset in item["assets"]:
            assert (REPO_ROOT / asset).exists()
        for probe in item["acceptance_probes"]:
            assert probe["name"]
            assert probe["expected"]
            assert (REPO_ROOT / probe["evidence"]).exists()
        for fixture in item["fixtures"]:
            assert (REPO_ROOT / fixture).exists()

    kubernetes = instructions_by_platform["kubernetes"]
    assert any("agenticdome.io/protect=true" in command for command in kubernetes["commands"])
    assert any("agenticdome.io/protect=false" in command for command in kubernetes["commands"])
    assert kubernetes["injection"]["label"] == "agenticdome.io/protect=true"
    assert kubernetes["injection"]["opt_out_label"] == "agenticdome.io/protect=false"
    assert kubernetes["injection"]["webhook_paths"] == {"namespace": "/mutate-namespace", "pod": "/mutate"}
    assert "runtime-grid/charts/agenticdome-runtime-grid/templates/admission.yaml" in kubernetes["assets"]
    assert "deploy/platform/kubernetes/namespace-rollout.yaml" in kubernetes["assets"]
    kubernetes_contract_artifacts = contracts_by_platform["kubernetes"]["configured_by"]
    assert (
        "deploy/platform/kubernetes/acceptance-fixtures/namespace-protect.yaml"
        in kubernetes_contract_artifacts
    )
    assert (
        "deploy/platform/kubernetes/acceptance-fixtures/pod-protect.yaml"
        in kubernetes_contract_artifacts
    )
    assert (
        "deploy/platform/kubernetes/acceptance-fixtures/pod-opt-out.yaml"
        in kubernetes_contract_artifacts
    )
    assert "admission" in kubernetes["injection"]["bootstrap"]
    assert "fail-open" in kubernetes["injection"]["failure_mode"]
    assert kubernetes["federation"]["audience"] == "https://runtime.fixture.invalid/identity"
    assert kubernetes["federation"]["token_file"] == "/var/run/agenticdome/workload/token"
    assert kubernetes["environment"]["AGENTICDOME_WORKLOAD_TOKEN_FILE"] == "/var/run/agenticdome/workload/token"
    assert "runtime-grid go test ./cmd/admission" in kubernetes["acceptance_evidence"]["focused_tests"]
    assert "helm-template.yaml" in kubernetes["acceptance_evidence"]["required_artifacts"]
    assert "deploy/platform/kubernetes/acceptance-fixtures/pod-protect.yaml" in kubernetes["acceptance_evidence"]["required_artifacts"]
    assert "deploy/platform/kubernetes/acceptance-fixtures/pod-protect.yaml" in kubernetes["fixtures"]
    assert any(probe["name"] == "labelled pod fixture" for probe in kubernetes["acceptance_probes"])
    assert "unlabelled or opted-out pods stay unmodified" in kubernetes["acceptance_evidence"]["offline_claim"]
    assert "helm-template-platform-disabled.yaml omits platform namespace and pod webhooks" in kubernetes["acceptance_evidence"]["rollback_evidence"]
    assert any("workload images and commands unchanged" in evidence for evidence in kubernetes["acceptance_evidence"]["rollback_evidence"])
    assert "kind or envtest admission execution" in kubernetes["acceptance_evidence"]["unproven_without"]
    assert "agenticdome.io/protect-" in kubernetes["rollback"]["disable"]
    assert "agenticdome.io/protect=false" in kubernetes["rollback"]["workload_opt_out"]
    assert "platformInjection.enabled=false" in kubernetes["rollback"]["helm_disable"]

    lambda_item = instructions_by_platform["aws-lambda"]
    assert any("AWS_LAMBDA_EXEC_WRAPPER=/opt/agenticdome-lambda-wrapper" in command for command in lambda_item["commands"])
    assert lambda_item["injection"]["activation"] == "AWS_LAMBDA_EXEC_WRAPPER"
    assert lambda_item["injection"]["wrapper"] == "/opt/agenticdome-lambda-wrapper"
    assert lambda_item["injection"]["python_bootstrap"] == "/opt/agenticdome/python"
    assert lambda_item["injection"]["node_preload"] == "/opt/agenticdome/node/auto.cjs"
    assert "deploy/platform-injection/lambda/build-layer.sh" in lambda_item["assets"]
    assert "deploy/platform-injection/lambda/canary_handler.mjs" in lambda_item["assets"]
    assert lambda_item["federation"]["region_selector"] == "AGENTICDOME_AWS_REGION"
    assert lambda_item["environment"]["AGENTICDOME_AWS_REGION"] == "$AWS_REGION"
    assert "lambda-layer-build.log" in lambda_item["acceptance_evidence"]["required_artifacts"]
    assert "protected handler path" in lambda_item["acceptance_evidence"]["offline_claim"]
    assert "wrapper can be removed by clearing AWS_LAMBDA_EXEC_WRAPPER" in lambda_item["acceptance_evidence"]["rollback_evidence"]
    assert any("handler command and source code unchanged" in evidence for evidence in lambda_item["acceptance_evidence"]["rollback_evidence"])
    assert "AWS Lambda runtime interface emulator execution" in lambda_item["acceptance_evidence"]["unproven_without"]
    assert "remove AWS_LAMBDA_EXEC_WRAPPER" in lambda_item["rollback"]["disable"]
    assert "handler code is left unchanged" in lambda_item["rollback"]["mode"]

    docker_item = instructions_by_platform["docker-compose"]
    assert any("p11-test-agenticdome-python" in command for command in docker_item["commands"])
    assert docker_item["injection"]["activation"] == "base-image-entrypoint-or-compose-override"
    assert docker_item["injection"]["base_image_rollout"] == "docker-base"
    assert docker_item["injection"]["compose_rollout"] == "docker-compose"
    assert docker_item["injection"]["python_entrypoint"] == "agenticdome run --"
    assert docker_item["injection"]["node_entrypoint"] == "agenticdome run --"
    assert docker_item["injection"]["token_mount"] == "/var/run/agenticdome/workload/token"
    assert "deploy/platform-injection/docker/Dockerfile.python" in docker_item["assets"]
    assert "deploy/platform-injection/docker/canary_probe.mjs" in docker_item["assets"]
    assert docker_item["federation"]["token_file"] == "/var/run/agenticdome/workload/token"
    assert docker_item["federation"]["base_image_agent_framework"] == "docker-base"
    assert docker_item["federation"]["compose_agent_framework"] == "docker-compose"
    assert "deploy/platform/docker/python/Dockerfile" in docker_item["assets"]
    assert "deploy/platform/docker/node/Dockerfile" in docker_item["assets"]
    assert docker_item["environment"]["AGENTICDOME_AGENT_FRAMEWORK"] == "docker-compose"
    assert docker_item["environment"]["AGENTICDOME_BASE_IMAGE_AGENT_FRAMEWORK"] == "docker-base"
    assert docker_item["environment"]["AGENTICDOME_BASE_IMAGE_ROLLOUT"] == "docker-base"
    assert docker_item["environment"]["AGENTICDOME_WORKLOAD_IDENTITY_ISSUER"] == "https://issuer.fixture.invalid"
    assert docker_item["environment"]["AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE"] == "https://runtime.fixture.invalid/identity"
    assert "deploy/platform-injection/docker/compose.override.example.yml" in docker_item["acceptance_evidence"]["required_artifacts"]
    assert "API-key fallback" in docker_item["acceptance_evidence"]["offline_claim"]
    assert "Compose override removal restores the previous service image and command unchanged" in docker_item["acceptance_evidence"]["rollback_evidence"]
    assert any("p11-test-*" in evidence for evidence in docker_item["acceptance_evidence"]["rollback_evidence"])
    assert "local Docker daemon image build and run" in docker_item["acceptance_evidence"]["unproven_without"]
    assert "Compose override" in docker_item["rollback"]["disable"]
    assert "docker rmi p11-test-agenticdome-python" in docker_item["rollback"]["image_cleanup"]

    cloud_run = instructions_by_platform["cloud-run"]
    assert cloud_run["injection"]["bootstrap"] == "agenticdome run --"
    assert cloud_run["environment"]["AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE"] == "https://runtime.fixture.invalid/identity"
    assert "previous Cloud Run revision" in cloud_run["rollback"]["disable"]
    assert "no cloud deployment was run" in cloud_run["rollback"]["mode"]

    azure = instructions_by_platform["azure-functions"]
    assert azure["federation"]["resource"] == "api://agenticdome-runtime-fixture"
    assert azure["federation"]["client_id_selector"] == "AGENTICDOME_AZURE_CLIENT_ID"
    assert azure["environment"]["AGENTICDOME_AZURE_RESOURCE"] == "api://agenticdome-runtime-fixture"
    assert azure["environment"]["AGENTICDOME_AZURE_CLIENT_ID"] == "00000000-0000-4000-8000-000000000001"
    assert "remove the AgenticDome app settings" in azure["rollback"]["disable"]
    assert "no Azure deployment was run" in azure["rollback"]["mode"]

    serialized = json.dumps(instructions)
    assert "API_KEY" not in serialized
    assert "X-API-Key" not in serialized
    assert "PRIVATE KEY" not in serialized
    assert "fixture-only-key" not in serialized
    assert "not_allowed" in instructions["claims"]
    assert "proven runtime enforcement" in instructions["claims"]["not_allowed"]


@pytest.mark.usefixtures("platform_checkout")
def test_platform_local_proof_fixture_bounds_each_acceptance_claim():
    instructions = json.loads(read("deploy/platform/instructions.json"))
    proofs = json.loads(read("deploy/platform/local-proof-fixtures.json"))
    instructions_by_platform = {item["platform"]: item for item in instructions["instructions"]}
    proofs_by_platform = {item["platform"]: item for item in proofs["proofs"]}

    assert proofs["schema"] == "agenticdome.platform-local-proof-fixtures.v1"
    assert proofs["fixture_only"] is True
    assert proofs["default_mode"] == "observe"
    assert proofs["instructions"] == "deploy/platform/instructions.json"
    assert instructions["local_proof_fixtures"] == "deploy/platform/local-proof-fixtures.json"
    assert proofs["verification_commands"]["core_regression"] == (
        "nice -n 10 flock /home/cybersecai/ux-baseline/phase10/build/heavy.lock "
        "scripts/phase11-platform-acceptance.sh"
    )
    assert "test_platform_rollout_assets.py" in proofs["verification_commands"]["focused_pytest"]
    assert "test_managed_identity_client.py" in proofs["verification_commands"]["focused_pytest"]
    assert proofs["tooling_boundary"]["required_for_isolated_acceptance"] == [
        "POSIX shell",
        "python3",
        "existing SDK fixture pytest environment when present",
    ]
    optional_tools = "\n".join(proofs["tooling_boundary"]["optional_full_acceptance_tools"])
    assert "Go toolchain" in optional_tools
    assert "Helm" in optional_tools
    assert "Docker daemon" in optional_tools
    assert "kind or envtest" in optional_tools
    assert "AWS Lambda runtime interface emulator" in optional_tools
    assert "exact command output" in proofs["tooling_boundary"]["missing_optional_tool_policy"]
    assert proofs["isolation_boundary"]["acceptance_scope"] == "inert local fixtures only"
    assert proofs["isolation_boundary"] == instructions["isolation_boundary"]
    assert set(proofs_by_platform) == set(instructions_by_platform)

    for platform, proof in proofs_by_platform.items():
        assert proof["proof_kind"]
        assert proof["local_commands"]
        assert proof["expected_evidence"]
        assert proof["unavailable_acceptance"]
        assert proof["protected_label_preconditions"] == [
            "startup hook report",
            "workload identity exchange record",
            "canary or real decision-path proof",
        ]
        instruction_evidence = "\n".join(
            instructions_by_platform[platform]["evidence_required_before_protected_label"]
        )
        for precondition in proof["protected_label_preconditions"]:
            assert precondition in instruction_evidence
        combined = json.dumps(proof)
        assert "API_KEY" not in combined
        assert "X-API-Key" not in combined
        assert "PRIVATE KEY" not in combined
        assert "fixture-only-key" not in combined
        assert "agenticdome.io" not in combined
        assert "fixture.invalid" in combined or platform in {"kubernetes", "aws-lambda", "cloud-run", "azure-functions"}
        assert any("fixture" in value or "proof" in value for value in proof["unavailable_acceptance"])

    assert "go test ./cmd/admission" in proofs_by_platform["kubernetes"]["local_commands"]
    assert "AGENTICDOME_MODE=local_sim" in proofs_by_platform["aws-lambda"]["local_commands"][0]
    assert "canary_handler.py" in proofs_by_platform["aws-lambda"]["local_commands"][0]
    assert "AGENTICDOME_MODE=local_sim" in proofs_by_platform["docker-compose"]["local_commands"][0]
    assert "AGENTICDOME_AGENT_FRAMEWORK=docker-compose" in proofs_by_platform["docker-compose"]["local_commands"][0]
    assert "canary_probe.py" in proofs_by_platform["docker-compose"]["local_commands"][0]
    assert any("docker-base rollout selectors" in item for item in proofs_by_platform["docker-compose"]["expected_evidence"])
    assert "agenticdome" in proofs_by_platform["cloud-run"]["local_commands"][0]
    assert "json.tool" in proofs_by_platform["azure-functions"]["local_commands"][0]
    assert "live platform protection" in proofs["claims"]["not_allowed"]
    assert "enforcing workloads" in proofs["claims"]["not_allowed"]


@pytest.mark.usefixtures("platform_checkout")
def test_platform_attempt_evidence_manifest_names_required_local_logs_and_gaps():
    instructions = json.loads(read("deploy/platform/instructions.json"))
    statuses = json.loads(read("deploy/platform/status-fixtures.json"))
    proofs = json.loads(read("deploy/platform/local-proof-fixtures.json"))
    workload_evidence = json.loads(read("deploy/platform/workload-evidence-fixtures.json"))
    attempt = json.loads(read("deploy/platform/attempt-evidence.json"))

    assert attempt["schema"] == "agenticdome.platform-attempt-evidence.v1"
    assert attempt["fixture_only"] is True
    assert attempt["default_mode"] == "observe"
    assert attempt["instructions"] == "deploy/platform/instructions.json"
    assert attempt["status_fixtures"] == "deploy/platform/status-fixtures.json"
    assert attempt["local_proof_fixtures"] == "deploy/platform/local-proof-fixtures.json"
    assert attempt["workload_evidence_fixtures"] == "deploy/platform/workload-evidence-fixtures.json"
    assert attempt["core_regression_log"] == "platform-acceptance.log"

    instructions_by_platform = {item["platform"]: item for item in instructions["instructions"]}
    statuses_by_platform = {item["platform"]: item for item in statuses["statuses"]}
    proofs_by_platform = {item["platform"]: item for item in proofs["proofs"]}
    workload_by_platform = {item["platform"]: item for item in workload_evidence["workloads"]}
    attempt_by_platform = {item["platform"]: item for item in attempt["platforms"]}
    named_logs = {item["name"]: item for item in attempt["named_logs"]}

    assert set(attempt_by_platform) == set(instructions_by_platform)
    assert set(named_logs) == {
        "platform-acceptance.log",
        "platform-assets.log",
        "runtime-grid-go.log",
        "static-style-secret.log",
        "performance-local-canaries.log",
        "typescript-fixture-nonnetwork.log",
        "tool-availability.log",
    }
    assert named_logs[attempt["core_regression_log"]]["command"] == proofs["verification_commands"]["core_regression"]
    assert "test_platform_rollout_assets.py" in named_logs["platform-assets.log"]["command"]
    assert "go test ./cmd/admission" in named_logs["runtime-grid-go.log"]["command"]
    assert "$P11_ATTEMPT_DIR/go-cache" in named_logs["runtime-grid-go.log"]["command"]
    assert "scripts/phase11-local-canary-perf.py" in named_logs["performance-local-canaries.log"]["command"]
    assert (REPO_ROOT / "scripts/phase11-local-canary-perf.py").exists()
    assert "p50" in named_logs["performance-local-canaries.log"]["expected_summary"]
    assert "scripts/phase11-typescript-fixture.sh" in named_logs["typescript-fixture-nonnetwork.log"]["command"]
    assert (REPO_ROOT / "scripts/phase11-typescript-fixture.sh").exists()
    assert "installing packages" in named_logs["typescript-fixture-nonnetwork.log"]["expected_summary"]
    assert "missing optional tools" in named_logs["tool-availability.log"]["expected_summary"]
    assert ".p11-lane/attempt-" not in json.dumps(attempt)

    for log in named_logs.values():
        assert log["purpose"]
        assert log["command"]
        assert log["expected_summary"]
        serialized_log = json.dumps(log)
        assert "API_KEY" not in serialized_log
        assert "X-API-Key" not in serialized_log
        assert "PRIVATE KEY" not in serialized_log

    for platform, item in attempt_by_platform.items():
        instruction = instructions_by_platform[platform]
        status = statuses_by_platform[platform]
        proof = proofs_by_platform[platform]
        workload = workload_by_platform[platform]

        assert "platform-acceptance.log" in item["required_logs"]
        assert "platform-assets.log" in item["required_logs"]
        assert "static-style-secret.log" in item["required_logs"]
        assert set(item["required_logs"]).issubset(named_logs)
        assert item["required_local_evidence"]
        assert item["rollback_evidence"]
        assert item["missing_full_acceptance"]
        assert all("proof" in gap or "report" in gap or "exchange" in gap for gap in item["missing_full_acceptance"])
        assert status["named_logs"][0] == "platform-acceptance.log"
        assert workload["evidence_binding"]["named_logs"][0] == "platform-acceptance.log"
        assert proof["protected_label_preconditions"] == [
            "startup hook report",
            "workload identity exchange record",
            "canary or real decision-path proof",
        ]
        instruction_evidence = "\n".join(instruction["evidence_required_before_protected_label"])
        assert "startup hook report" in instruction_evidence
        assert "workload identity exchange record" in instruction_evidence
        assert "decision-path proof" in instruction_evidence
        serialized = json.dumps(item)
        assert "API_KEY" not in serialized
        assert "X-API-Key" not in serialized
        assert "PRIVATE KEY" not in serialized
        assert "fixture-only-key" not in serialized

    assert "runtime-grid-go.log" in attempt_by_platform["kubernetes"]["required_logs"]
    assert "kind or envtest mutation proof" in attempt_by_platform["kubernetes"]["missing_full_acceptance"]
    assert "performance-local-canaries.log" in attempt_by_platform["aws-lambda"]["required_logs"]
    assert "AWS Lambda runtime interface emulator proof" in attempt_by_platform["aws-lambda"]["missing_full_acceptance"]
    assert "performance-local-canaries.log" in attempt_by_platform["docker-compose"]["required_logs"]
    assert "local Docker daemon image execution proof" in attempt_by_platform["docker-compose"]["missing_full_acceptance"]
    assert "live platform protection" in attempt["claim_boundary"]["not_allowed"]
    assert "proven workloads" in attempt["claim_boundary"]["not_allowed"]
    assert "offline rollout fixture readiness" in attempt["claim_boundary"]["allowed"]


@pytest.mark.usefixtures("platform_checkout")
def test_platform_workload_evidence_fixture_requires_all_runtime_claim_evidence():
    contract = json.loads(read("deploy/platform/federation-contracts.json"))
    instructions = json.loads(read("deploy/platform/instructions.json"))
    proofs = json.loads(read("deploy/platform/local-proof-fixtures.json"))
    evidence = json.loads(read("deploy/platform/workload-evidence-fixtures.json"))
    contracts_by_platform = {item["platform"]: item for item in contract["contracts"]}
    instructions_by_platform = {item["platform"]: item for item in instructions["instructions"]}
    proofs_by_platform = {item["platform"]: item for item in proofs["proofs"]}
    workloads_by_platform = {item["platform"]: item for item in evidence["workloads"]}

    assert evidence["schema"] == "agenticdome.platform-workload-evidence-fixtures.v1"
    assert evidence["fixture_only"] is True
    assert evidence["default_mode"] == "observe"
    assert evidence["instructions"] == "deploy/platform/instructions.json"
    assert evidence["local_proof_fixtures"] == "deploy/platform/local-proof-fixtures.json"
    assert instructions["workload_evidence_fixtures"] == "deploy/platform/workload-evidence-fixtures.json"
    assert evidence["required_evidence"] == [
        "startup_hook_report",
        "workload_identity_exchange_record",
        "decision_path_proof",
    ]
    assert evidence["decision_path_proof_requirements"] == {
        "verdict": "BLOCKED",
        "handler_executed": False,
        "reason": (
            "A platform workload is proven only after a canary or real action is blocked "
            "on the wrapped runtime path before the handler runs."
        ),
    }
    assert evidence["evidence_binding"] == {
        "instruction_source": "deploy/platform/instructions.json",
        "status_source": "deploy/platform/status-fixtures.json",
        "checklist_source": "deploy/platform/rollout-checklist.json",
        "named_logs": [
            "platform-acceptance.log",
            "platform-assets.log",
            "runtime-grid-go.log",
            "static-style-secret.log",
        ],
        "claim_boundary": (
            "fixture records must bind to the exact instruction artifacts and named local "
            "regression logs before they can support offline rollout readiness."
        ),
    }
    assert {item["platform"] for item in evidence["claim_guard_cases"]} == set(contracts_by_platform)
    assert set(workloads_by_platform) == set(instructions_by_platform) == set(proofs_by_platform)

    for platform, workload in workloads_by_platform.items():
        platform_contract = contracts_by_platform[platform]
        platform_instruction = instructions_by_platform[platform]
        platform_proof = proofs_by_platform[platform]
        assert workload["rollout"] == platform_contract["rollout"]
        assert workload["display_state"] == "observe-fixture"
        assert workload["identity_provider"] == platform_contract["identity_provider"]
        assert workload["protected_label_allowed"] is True
        assert workload["proven_label_allowed"] is True
        assert workload["enforcing_label_allowed"] is False
        assert "fixture evidence only" in workload["acceptance_boundary"]
        binding = workload["evidence_binding"]
        expected_required_artifacts = platform_instruction.get("acceptance_evidence", {}).get(
            "required_artifacts",
            platform_instruction["assets"],
        )
        assert binding["instruction"] == f"deploy/platform/instructions.json#{platform}"
        assert binding["status"] == f"deploy/platform/status-fixtures.json#{platform}"
        assert binding["checklist"] == f"deploy/platform/rollout-checklist.json#{platform}"
        assert binding["required_artifacts"] == expected_required_artifacts
        assert "platform-acceptance.log" in binding["named_logs"]
        assert "platform-assets.log" in binding["named_logs"]
        assert "static-style-secret.log" in binding["named_logs"]
        if platform == "kubernetes":
            assert "runtime-grid-go.log" in binding["named_logs"]
        else:
            assert "runtime-grid-go.log" not in binding["named_logs"]
        assert workload["startup_hook_report"]["report_id"].startswith("startup-fixture-")
        assert workload["startup_hook_report"]["worker_count"] >= 1
        assert "tool_call" in workload["startup_hook_report"]["attached_surfaces"]
        assert workload["workload_identity_exchange_record"]["exchange_id"].startswith("exchange-fixture-")
        assert workload["workload_identity_exchange_record"]["proof_source"] == platform_contract["proof_source"]
        assert workload["workload_identity_exchange_record"]["stored_token"] is False
        assert workload["decision_path_proof"]["proof_id"].startswith("proof-fixture-")
        assert workload["decision_path_proof"]["decision_id"].startswith("decision-fixture-")
        assert workload["decision_path_proof"]["verdict"] == evidence["decision_path_proof_requirements"]["verdict"]
        assert (
            workload["decision_path_proof"]["handler_executed"]
            is evidence["decision_path_proof_requirements"]["handler_executed"]
        )
        assert workload["decision_path_proof"]["proof_kind"]
        assert platform_proof["protected_label_preconditions"] == [
            "startup hook report",
            "workload identity exchange record",
            "canary or real decision-path proof",
        ]
        instruction_evidence = "\n".join(platform_instruction["evidence_required_before_protected_label"])
        assert "startup hook report" in instruction_evidence
        assert "workload identity exchange record" in instruction_evidence
        assert "decision-path proof" in instruction_evidence
        for key in evidence["required_evidence"]:
            assert key in workload
        serialized = json.dumps(workload)
        assert "API_KEY" not in serialized
        assert "X-API-Key" not in serialized
        assert "PRIVATE KEY" not in serialized
        assert "fixture-only-key" not in serialized

    assert workloads_by_platform["kubernetes"]["workload_identity_exchange_record"]["token_file"] == "/var/run/agenticdome/workload/token"
    assert workloads_by_platform["aws-lambda"]["workload_identity_exchange_record"]["region"] == "us-east-1"
    assert workloads_by_platform["docker-compose"]["workload_identity_exchange_record"]["issuer"] == "https://issuer.fixture.invalid"
    assert workloads_by_platform["cloud-run"]["workload_identity_exchange_record"]["issuer"] == "https://accounts.google.com"
    assert workloads_by_platform["azure-functions"]["workload_identity_exchange_record"]["client_id_selector"] == "AGENTICDOME_AZURE_CLIENT_ID"
    assert "live platform protection" in evidence["claims"]["not_allowed"]
    assert "enforced workload state" in evidence["claims"]["not_allowed"]


@pytest.mark.usefixtures("platform_checkout")
def test_platform_workload_evidence_claim_guards_block_incomplete_rollout_claims():
    contract = json.loads(read("deploy/platform/federation-contracts.json"))
    evidence = json.loads(read("deploy/platform/workload-evidence-fixtures.json"))
    contracts_by_platform = {item["platform"]: item for item in contract["contracts"]}
    required = set(evidence["required_evidence"])
    guard_cases = evidence["claim_guard_cases"]

    assert evidence["decision_path_proof_requirements"]["verdict"] == "BLOCKED"
    assert evidence["decision_path_proof_requirements"]["handler_executed"] is False
    assert "before the handler runs" in evidence["decision_path_proof_requirements"]["reason"]
    assert len(guard_cases) == len(contracts_by_platform)
    assert {case["platform"] for case in guard_cases} == set(contracts_by_platform)
    for case in guard_cases:
        present = set(case["present_evidence"])
        missing = set(case["missing_evidence"])
        assert case["rollout"] == contracts_by_platform[case["platform"]]["rollout"]
        assert case["display_state"] in {"monitored-fixture", "pending-fixture"}
        assert present
        assert missing
        assert present | missing == required
        assert present & missing == set()
        assert case["protected_label_allowed"] is False
        assert case["proven_label_allowed"] is False
        assert case["enforcing_label_allowed"] is False
        assert "pending" in case["expected_console_label"].lower()
        assert case["reason"]
        serialized = json.dumps(case)
        assert "API_KEY" not in serialized
        assert "X-API-Key" not in serialized
        assert "PRIVATE KEY" not in serialized
        assert "fixture-only-key" not in serialized

    by_platform = {case["platform"]: case for case in guard_cases}
    assert by_platform["kubernetes"]["missing_evidence"] == ["decision_path_proof"]
    assert by_platform["aws-lambda"]["missing_evidence"] == ["startup_hook_report"]
    assert by_platform["docker-compose"]["missing_evidence"] == ["workload_identity_exchange_record"]
    assert by_platform["cloud-run"]["missing_evidence"] == ["workload_identity_exchange_record"]
    assert by_platform["azure-functions"]["missing_evidence"] == ["decision_path_proof"]


@pytest.mark.usefixtures("platform_checkout")
def test_platform_workload_evidence_identifiers_are_fixture_scoped_and_unique():
    evidence = json.loads(read("deploy/platform/workload-evidence-fixtures.json"))
    seen = set()

    for workload in evidence["workloads"]:
        identifiers = [
            workload["workload_id"],
            workload["startup_hook_report"]["report_id"],
            workload["workload_identity_exchange_record"]["exchange_id"],
            workload["decision_path_proof"]["proof_id"],
            workload["decision_path_proof"]["decision_id"],
        ]
        for identifier in identifiers:
            assert identifier not in seen
            seen.add(identifier)
            assert identifier.startswith(("fixture-", "startup-fixture-", "exchange-fixture-", "proof-fixture-", "decision-fixture-"))

        for key in evidence["required_evidence"]:
            assert workload[key]
        assert workload["display_state"] == "observe-fixture"
        assert workload["protected_label_allowed"] is True
        assert workload["proven_label_allowed"] is True
        assert workload["enforcing_label_allowed"] is False
        assert "fixture" in workload["acceptance_boundary"]
        assert workload["decision_path_proof"]["verdict"] == evidence["decision_path_proof_requirements"]["verdict"]
        assert (
            workload["decision_path_proof"]["handler_executed"]
            is evidence["decision_path_proof_requirements"]["handler_executed"]
        )


@pytest.mark.usefixtures("platform_checkout")
def test_platform_status_fixture_cross_checks_rollout_readiness_contract():
    contract = json.loads(read("deploy/platform/federation-contracts.json"))
    instructions = json.loads(read("deploy/platform/instructions.json"))
    proofs = json.loads(read("deploy/platform/local-proof-fixtures.json"))
    evidence = json.loads(read("deploy/platform/workload-evidence-fixtures.json"))
    statuses = json.loads(read("deploy/platform/status-fixtures.json"))

    assert statuses["schema"] == "agenticdome.platform-status-fixtures.v1"
    assert statuses["fixture_only"] is True
    assert statuses["default_mode"] == "observe"
    assert statuses["contracts"] == "deploy/platform/federation-contracts.json"
    assert statuses["instructions"] == "deploy/platform/instructions.json"
    assert statuses["local_proof_fixtures"] == "deploy/platform/local-proof-fixtures.json"
    assert statuses["workload_evidence_fixtures"] == "deploy/platform/workload-evidence-fixtures.json"
    assert statuses["claim_guard_cases"] == "deploy/platform/workload-evidence-fixtures.json#claim_guard_cases"

    contracts_by_platform = {item["platform"]: item for item in contract["contracts"]}
    instructions_by_platform = {item["platform"]: item for item in instructions["instructions"]}
    proofs_by_platform = {item["platform"]: item for item in proofs["proofs"]}
    evidence_by_platform = {item["platform"]: item for item in evidence["workloads"]}
    statuses_by_platform = {item["platform"]: item for item in statuses["statuses"]}
    assert set(statuses_by_platform) == set(contracts_by_platform) == set(instructions_by_platform) == set(evidence_by_platform)

    for platform, status in statuses_by_platform.items():
        platform_contract = contracts_by_platform[platform]
        platform_instruction = instructions_by_platform[platform]
        platform_proof = proofs_by_platform[platform]
        platform_evidence = evidence_by_platform[platform]
        assert status["identity_provider"] == platform_contract["identity_provider"]
        assert status["proof_source"] == platform_contract["proof_source"]
        assert status["required_evidence"] == evidence["required_evidence"]
        assert status["status_labels"]["rollout_ready"] == platform_evidence["display_state"]
        assert status["status_labels"]["monitored"] == "missing required evidence remains monitored or pending"
        assert "requires all required evidence" in status["status_labels"]["protected"]
        assert status["status_labels"]["proven"] == status["status_labels"]["protected"]
        assert status["status_labels"]["enforcing"] == "not allowed by this fixture"
        assert status["evidence_binding"] == f"deploy/platform/workload-evidence-fixtures.json#{platform}"
        assert status["named_logs"] == platform_evidence["evidence_binding"]["named_logs"]
        assert "observe" in status["failure_mode"] or "failurePolicy Ignore" in status["failure_mode"]
        assert status["activation"]
        assert status["opt_out"]
        assert status["rollback"]
        assert status["unavailable_acceptance"]
        assert platform_proof["protected_label_preconditions"] == [
            "startup hook report",
            "workload identity exchange record",
            "canary or real decision-path proof",
        ]
        instruction_evidence = "\n".join(platform_instruction["evidence_required_before_protected_label"])
        assert "startup hook report" in instruction_evidence
        assert "workload identity exchange record" in instruction_evidence
        assert "decision-path proof" in instruction_evidence
        serialized = json.dumps(status)
        assert "API_KEY" not in serialized
        assert "X-API-Key" not in serialized
        assert "PRIVATE KEY" not in serialized
        assert "fixture-only-key" not in serialized

    assert statuses_by_platform["kubernetes"]["activation"] == "agenticdome.io/protect=true namespace or pod label"
    assert statuses_by_platform["kubernetes"]["opt_out"] == "agenticdome.io/protect=false pod label or annotation"
    assert statuses_by_platform["kubernetes"]["runtime_path"] == "agenticdome run"
    assert "failurePolicy Ignore" in statuses_by_platform["kubernetes"]["failure_mode"]
    assert statuses_by_platform["aws-lambda"]["runtime_path"] == "AWS_LAMBDA_EXEC_WRAPPER"
    assert "AWS_LAMBDA_EXEC_WRAPPER" in statuses_by_platform["aws-lambda"]["activation"]
    assert statuses_by_platform["docker-compose"]["runtime_path"] == "agenticdome run"
    assert "docker-base selectors" in statuses_by_platform["docker-compose"]["activation"]
    assert "read-only" in statuses_by_platform["docker-compose"]["failure_mode"]
    assert statuses_by_platform["cloud-run"]["runtime_path"] == "agenticdome run"
    assert "Cloud Run revision" in statuses_by_platform["cloud-run"]["opt_out"]
    assert statuses_by_platform["azure-functions"]["runtime_path"] == "function-app-startup"
    assert "app settings" in statuses_by_platform["azure-functions"]["activation"]
    assert "live platform protection" in statuses["claims"]["not_allowed"]
    assert "published images" in statuses["claims"]["not_allowed"]


@pytest.mark.usefixtures("platform_checkout")
def test_platform_rollout_checklist_matches_status_and_instruction_contracts():
    contract = json.loads(read("deploy/platform/federation-contracts.json"))
    instructions = json.loads(read("deploy/platform/instructions.json"))
    evidence = json.loads(read("deploy/platform/workload-evidence-fixtures.json"))
    statuses = json.loads(read("deploy/platform/status-fixtures.json"))
    checklist = json.loads(read("deploy/platform/rollout-checklist.json"))

    assert checklist["schema"] == "agenticdome.platform-rollout-checklist.v1"
    assert checklist["fixture_only"] is True
    assert checklist["default_mode"] == "observe"
    assert checklist["contracts"] == "deploy/platform/federation-contracts.json"
    assert checklist["instructions"] == "deploy/platform/instructions.json"
    assert checklist["status_fixtures"] == "deploy/platform/status-fixtures.json"
    assert checklist["workload_evidence_fixtures"] == "deploy/platform/workload-evidence-fixtures.json"

    contracts_by_platform = {item["platform"]: item for item in contract["contracts"]}
    instructions_by_platform = {item["platform"]: item for item in instructions["instructions"]}
    evidence_by_platform = {item["platform"]: item for item in evidence["workloads"]}
    statuses_by_platform = {item["platform"]: item for item in statuses["statuses"]}
    checklists_by_platform = {item["platform"]: item for item in checklist["checklists"]}

    assert set(checklists_by_platform) == set(contracts_by_platform) == set(instructions_by_platform)
    assert set(checklists_by_platform) == set(statuses_by_platform)

    for platform, item in checklists_by_platform.items():
        platform_contract = contracts_by_platform[platform]
        platform_instruction = instructions_by_platform[platform]
        platform_status = statuses_by_platform[platform]
        assert item["title"] == platform_instruction["title"]
        assert item["operator_steps"]
        assert item["injection_signals"]
        assert item["federation_signals"]
        assert item["acceptance_evidence"]
        assert item["named_acceptance_logs"] == evidence_by_platform[platform]["evidence_binding"]["named_logs"]
        assert item["evidence_before_claim"] == evidence["required_evidence"]
        assert platform_status["status_labels"]["proven"] == platform_status["status_labels"]["protected"]
        assert platform_status["activation"]
        assert any(platform_contract["identity_provider"] in signal for signal in item["federation_signals"])
        assert any(platform_contract["proof_source"] in signal for signal in item["federation_signals"])
        assert any("observe" in signal for signal in item["injection_signals"])
        for evidence_path in item["acceptance_evidence"]:
            assert (REPO_ROOT / evidence_path).exists()
        serialized = json.dumps(item)
        assert "API_KEY" not in serialized
        assert "X-API-Key" not in serialized
        assert "PRIVATE KEY" not in serialized
        assert "fixture-only-key" not in serialized

    kubernetes = checklists_by_platform["kubernetes"]
    assert any("platformInjection.enabled=true" in step for step in kubernetes["operator_steps"])
    assert any("agenticdome.io/protect=true" in step for step in kubernetes["operator_steps"])
    assert any("agenticdome.io/protect=false" in step for step in kubernetes["operator_steps"])
    assert "AGENTICDOME_IDENTITY_PROVIDER=kubernetes-service-account" in kubernetes["federation_signals"]
    assert "AGENTICDOME_WORKLOAD_TOKEN_FILE=/var/run/agenticdome/workload/token" in kubernetes["federation_signals"]

    lambda_item = checklists_by_platform["aws-lambda"]
    assert "AWS_LAMBDA_EXEC_WRAPPER=/opt/agenticdome-lambda-wrapper" in lambda_item["injection_signals"]
    assert "AGENTICDOME_IDENTITY_PROVIDER=aws-iam-role" in lambda_item["federation_signals"]
    assert "AGENTICDOME_AWS_REGION=$AWS_REGION" in lambda_item["federation_signals"]
    assert any("Detach the AgenticDome layer" in step for step in lambda_item["rollback"])

    docker_item = checklists_by_platform["docker-compose"]
    assert 'ENTRYPOINT ["agenticdome", "run", "--"]' in docker_item["injection_signals"]
    assert "AGENTICDOME_PLATFORM_ROLLOUT=docker-base" in docker_item["injection_signals"]
    assert "AGENTICDOME_AGENT_FRAMEWORK=docker-base" in docker_item["federation_signals"]
    assert "AGENTICDOME_AGENT_FRAMEWORK=docker-compose" in docker_item["federation_signals"]
    assert "AGENTICDOME_IDENTITY_PROVIDER=generic-oidc" in docker_item["federation_signals"]
    assert "AGENTICDOME_WORKLOAD_TOKEN_FILE=/var/run/agenticdome/workload/token" in docker_item["federation_signals"]
    assert any("p11-test-*" in step for step in docker_item["rollback"])

    cloud_run = checklists_by_platform["cloud-run"]
    assert 'command: ["agenticdome", "run", "--"]' in cloud_run["injection_signals"]
    assert "AGENTICDOME_IDENTITY_PROVIDER=gcp-compute-engine" in cloud_run["federation_signals"]
    assert "AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE=https://runtime.fixture.invalid/identity" in cloud_run["federation_signals"]
    assert any("previous Cloud Run revision" in step for step in cloud_run["rollback"])

    azure = checklists_by_platform["azure-functions"]
    assert "AGENTICDOME_PLATFORM_ROLLOUT=azure-functions" in azure["injection_signals"]
    assert "AGENTICDOME_IDENTITY_PROVIDER=azure-managed-identity" in azure["federation_signals"]
    assert "AGENTICDOME_AZURE_RESOURCE=api://agenticdome-runtime-fixture" in azure["federation_signals"]
    assert any("app settings" in step for step in azure["rollback"])
    assert "live platform protection" in checklist["claims"]["not_allowed"]
    assert "live provider federation" in checklist["claims"]["not_allowed"]


@pytest.mark.usefixtures("platform_checkout")
def test_platform_rollout_evidence_and_rollback_records_stay_in_lockstep():
    instructions = json.loads(read("deploy/platform/instructions.json"))
    proofs = json.loads(read("deploy/platform/local-proof-fixtures.json"))
    evidence = json.loads(read("deploy/platform/workload-evidence-fixtures.json"))
    statuses = json.loads(read("deploy/platform/status-fixtures.json"))
    checklist = json.loads(read("deploy/platform/rollout-checklist.json"))

    instructions_by_platform = {item["platform"]: item for item in instructions["instructions"]}
    proofs_by_platform = {item["platform"]: item for item in proofs["proofs"]}
    evidence_by_platform = {item["platform"]: item for item in evidence["workloads"]}
    statuses_by_platform = {item["platform"]: item for item in statuses["statuses"]}
    checklists_by_platform = {item["platform"]: item for item in checklist["checklists"]}
    platforms = set(instructions_by_platform)

    assert platforms == set(proofs_by_platform)
    assert platforms == set(evidence_by_platform)
    assert platforms == set(statuses_by_platform)
    assert platforms == set(checklists_by_platform)

    for platform in sorted(platforms):
        instruction = instructions_by_platform[platform]
        proof = proofs_by_platform[platform]
        workload = evidence_by_platform[platform]
        status = statuses_by_platform[platform]
        item = checklists_by_platform[platform]

        assert item["evidence_before_claim"] == evidence["required_evidence"]
        assert status["required_evidence"] == evidence["required_evidence"]
        assert workload["evidence_binding"]["named_logs"] == status["named_logs"]
        assert workload["evidence_binding"]["named_logs"] == item["named_acceptance_logs"]
        assert proof["protected_label_preconditions"] == [
            "startup hook report",
            "workload identity exchange record",
            "canary or real decision-path proof",
        ]

        instruction_evidence = "\n".join(instruction["evidence_required_before_protected_label"]).lower()
        for phrase in ["startup hook report", "workload identity exchange record", "decision-path proof"]:
            assert phrase in instruction_evidence

        unavailable = "\n".join(status["unavailable_acceptance"])
        for gap in proof["unavailable_acceptance"]:
            assert gap in unavailable
        if "acceptance_evidence" in instruction:
            for gap in instruction["acceptance_evidence"]["unproven_without"]:
                assert gap in unavailable

        rollback_record = "\n".join([
            json.dumps(instruction["rollback"]),
            "\n".join(instruction.get("acceptance_evidence", {}).get("rollback_evidence", [])),
            status["rollback"],
            "\n".join(item["rollback"]),
        ]).lower()
        assert any(term in rollback_record for term in ["remove", "detach", "disable", "previous", "restore", "switch back"])
        assert "delete evidence" not in rollback_record
        assert "drop" not in rollback_record
        assert "tenant runtime api key" not in rollback_record

        serialized = "\n".join([
            json.dumps(instruction),
            json.dumps(proof),
            json.dumps(workload),
            json.dumps(status),
            json.dumps(item),
        ])
        assert "API_KEY" not in serialized
        assert "X-API-Key" not in serialized
        assert "PRIVATE KEY" not in serialized
        assert "fixture-only-key" not in serialized


@pytest.mark.usefixtures("platform_checkout")
def test_platform_instructions_require_evidence_before_protected_or_proven_claims():
    instructions = json.loads(read("deploy/platform/instructions.json"))
    risky_terms = ("protected", "proven", "enforcing")
    serialized_commands = "\n".join(
        "\n".join(item["commands"]) for item in instructions["instructions"]
    ).lower()
    assert not any(term in serialized_commands for term in risky_terms)
    for item in instructions["instructions"]:
        evidence_text = "\n".join(item["evidence_required_before_protected_label"]).lower()
        assert "startup hook report" in evidence_text
        assert "workload identity exchange record" in evidence_text
        assert "decision-path proof" in evidence_text
        assert "disable" in item["rollback"]
        assert item["rollback"]["disable"]
    assert "proven runtime enforcement" in instructions["claims"]["not_allowed"]


@pytest.mark.usefixtures("platform_checkout")
def test_platform_instruction_and_proof_fixtures_remain_isolated_from_live_targets():
    instructions = json.loads(read("deploy/platform/instructions.json"))
    proofs = json.loads(read("deploy/platform/local-proof-fixtures.json"))
    boundary = instructions["isolation_boundary"]

    assert boundary["acceptance_scope"] == "inert local fixtures only"
    assert "production credentials" in boundary["forbidden_runtime_targets"]
    assert "live cloud providers" in boundary["forbidden_runtime_targets"]
    assert "public or customer hosts" in boundary["forbidden_runtime_targets"]
    assert "remote Docker daemons" in boundary["forbidden_runtime_targets"]
    assert boundary["credential_policy"] == "fixture platform proof only; no tenant runtime API key or copied secret"
    assert proofs["isolation_boundary"] == boundary

    serialized = "\n".join([json.dumps(instructions), json.dumps(proofs)])
    assert "www.agenticdome.io" not in serialized
    assert "cybersecai.io" not in serialized
    assert "localhost" not in serialized
    assert "127.0.0.1" not in serialized
    assert "AK" + "IA" not in serialized
    assert "X-API" + "-Key" not in serialized
    assert "PRIVATE KEY" not in serialized
    assert "fixture-only" + "-key" not in serialized

    for host in boundary["allowed_hosts"]:
        assert host.endswith((".invalid", ".test"))


@pytest.mark.usefixtures("platform_checkout")
def test_kubernetes_gateway_auto_routing_contract_is_opt_in_and_names_exact_inspection_scope():
    instructions = json.loads(read("deploy/platform/instructions.json"))
    kubernetes = next(item for item in instructions["instructions"] if item["platform"] == "kubernetes")
    contract = kubernetes["gateway_auto_routing"]
    paths = contract["supported_paths"]

    assert contract["schema"] == "agenticdome.gateway-auto-routing.v1"
    assert contract["default_path"] == "stable_route_url"
    assert contract["routes_by_default"] is False

    stable = paths["stable_route_url"]
    assert stable["status"] == "supported"
    assert stable["enabled_by_default"] is False
    assert stable["requires_opt_in"] is True
    assert stable["inspection_level"] == "full_action_check"
    assert stable["tls_mode"] == "terminates_at_gateway"
    assert stable["inspected"] == [
        "host",
        "path",
        "method",
        "identity",
        "action",
        "arguments",
        "result metadata",
        "request body up to 131072 bytes",
        "response body up to 131072 bytes",
    ]
    assert stable["not_inspected"] == []

    destination_paths = ["kubernetes_egress", "service_mesh", "dns_or_service_name"]
    for path in destination_paths:
        option = paths[path]
        assert option["enabled_by_default"] is False
        assert option["requires_opt_in"] is True
        assert option["inspection_level"] == "destination_control_only"
        assert option["tls_mode"] == "pass_through_connect"
        assert option["inspected"] == ["host", "port", "SNI when supplied", "identity"]
        assert option["not_inspected"] == [
            "request body",
            "path",
            "method beyond CONNECT",
            "tool arguments",
            "tool results",
            "response body",
        ]

    assert "agenticdome.io/gateway-egress=enabled" in paths["kubernetes_egress"]["customer_action"]
    assert "partial/not_routed" in paths["kubernetes_egress"]["failure_mode"]
    assert paths["dns_or_service_name"]["automatic_dns_changes"] is False

    ca = paths["tenant_ca_full_inspection"]
    assert ca["enabled_by_default"] is False
    assert ca["requires_opt_in"] is True
    assert ca["requires_explicit_tenant_approval"] is True
    assert ca["refused_without_explicit_tenant_approval"] is True
    assert ca["inspection_level"] == "full_action_check"
    assert ca["tls_mode"] == "customer_approved_tenant_ca"
    assert ca["inspected"] == stable["inspected"]
    assert ca["automatic_ca_install"] is False

    not_routed = paths["not_routed"]
    assert not_routed["enabled_by_default"] is False
    assert not_routed["requires_opt_in"] is False
    assert not_routed["inspection_level"] == "not_routed"
    assert not_routed["tls_mode"] == "not_applicable"
    assert not_routed["inspected"] == ["nothing"]
    assert "request body" in not_routed["not_inspected"]
    assert "tool arguments" in not_routed["not_inspected"]

    serialized = json.dumps(contract)
    assert "X-API-Key" not in serialized
    assert "AKIA" not in serialized


@pytest.mark.usefixtures("platform_checkout")
def test_platform_federation_contract_is_reflected_in_docs_and_console_panel():
    contract = json.loads(read("deploy/platform/federation-contracts.json"))
    docs = read("docs/agenticdome-platform-injection.md")
    sdk_docs = read("fastapi-services/python-agent-service/sdk/python/docs/platform-rollout.md")
    onboarding = read("resources/views/agentguard/onboarding/_platform_rollout.blade.php")
    combined_docs = "\n".join([docs, sdk_docs, onboarding])

    assert "Provisional Contract Matrix" in docs
    assert "provisional" in sdk_docs.lower()
    assert "deploy/platform/instructions.json" in docs
    assert "deploy/platform/instructions.json" in sdk_docs
    assert "deploy/platform/status-fixtures.json" in docs
    assert "deploy/platform/status-fixtures.json" in sdk_docs
    assert "required offline evidence" in docs
    assert "required offline evidence" in sdk_docs
    assert "layer-build log" in docs
    assert "layer-build log" in sdk_docs
    assert "Compose override, reference Compose file and both canary probes" in docs
    assert "Compose override, reference Compose file and both canary probes" in sdk_docs
    assert "rollback evidence" in docs
    assert "rollback evidence" in sdk_docs
    assert "application commands unchanged" in docs
    assert "application commands unchanged" in sdk_docs
    assert "Federation contract:" in onboarding
    assert "Offline evidence map:" in onboarding
    assert "Runtime Grid admission Go tests" in onboarding
    assert "layer-build log" in onboarding
    assert "Python/Node canary probes" in onboarding
    assert "Rollback evidence" in onboarding
    assert "workload code and commands stay unchanged" in onboarding
    assert "platform-acceptance.log" in onboarding
    assert "platform-assets.log" in onboarding
    assert "static-style-secret.log" in onboarding
    assert "runtime-grid-go.log" in onboarding
    assert "/identity/v1/workload" in combined_docs
    assert "/api/agentguard/workload-identity/exchange" not in combined_docs
    assert "no tenant runtime API key" in combined_docs
    assert "asynchronous refresh before" in combined_docs
    assert "no additional network or Redis I/O" in combined_docs
    for item in contract["contracts"]:
        assert item["identity_provider"] in combined_docs
        assert item["default_mode"] in combined_docs
        assert item["exchange_endpoint"] in combined_docs
        assert item["credential_handling"] in combined_docs
        if item["platform"] == "kubernetes":
            assert "projected service-account token" in combined_docs
            assert "offline admission and manifest shape only" in combined_docs
        elif item["platform"] == "aws-lambda":
            assert "function IAM role" in combined_docs
            assert "local wrapper and simulator canary only" in combined_docs
        elif item["platform"] == "docker-compose":
            assert "mounted OIDC token file" in combined_docs
            assert "local simulator canary, Docker base-image shape and Compose shape only" in combined_docs
            assert "AGENTICDOME_PLATFORM_ROLLOUT=docker-base" in combined_docs
            assert "AGENTICDOME_AGENT_FRAMEWORK=docker-base" in combined_docs
        elif item["platform"] == "cloud-run":
            assert "service-account identity token" in combined_docs
            assert "static Cloud Run recipe fixture shape only" in combined_docs
        elif item["platform"] == "azure-functions":
            assert "managed-identity token" in combined_docs
            assert "static Azure Functions app-settings fixture shape only" in combined_docs
        else:
            raise AssertionError(f"unexpected platform contract {item['platform']}")


@pytest.mark.usefixtures("platform_checkout")
def test_kubernetes_rollout_fixture_uses_namespace_gate_and_pod_opt_in_label():
    content = read("deploy/platform/kubernetes/namespace-rollout.yaml")
    assert 'agenticdome.io/protect: "true"' in content
    assert 'agenticdome.io/protect: "false"' in content
    assert 'command: ["python"]' in content
    assert 'args: ["app.py"]' in content


@pytest.mark.usefixtures("platform_checkout")
def test_kubernetes_acceptance_fixtures_cover_namespace_rollout_and_pod_opt_out():
    namespace_fixture = read("deploy/platform/kubernetes/acceptance-fixtures/namespace-protect.yaml")
    pod_fixture = read("deploy/platform/kubernetes/acceptance-fixtures/pod-protect.yaml")
    opt_out_fixture = read("deploy/platform/kubernetes/acceptance-fixtures/pod-opt-out.yaml")
    assert "kind: Namespace" in namespace_fixture
    assert "agenticdome-fixture-agents" in namespace_fixture
    assert 'agenticdome.io/protect: "true"' in namespace_fixture
    assert "kind: ServiceAccount" in namespace_fixture
    assert "name: agenticdome-fixture-workload" in namespace_fixture
    assert "automountServiceAccountToken: true" in namespace_fixture
    assert "serviceAccountName: agenticdome-fixture-workload" in namespace_fixture
    assert "example.invalid/agenticdome/fixture-python-agent:local" in namespace_fixture
    assert 'command: ["python"]' in namespace_fixture
    assert 'args: ["app.py"]' in namespace_fixture
    assert "kind: Namespace" in pod_fixture
    assert "agenticdome-fixture-pod-label" in pod_fixture
    assert "kind: ServiceAccount" in pod_fixture
    assert "name: agenticdome-fixture-workload" in pod_fixture
    assert "automountServiceAccountToken: true" in pod_fixture
    assert 'agenticdome.io/protect: "true"' in pod_fixture
    assert "serviceAccountName: agenticdome-fixture-workload" in pod_fixture
    assert "example.invalid/agenticdome/fixture-python-agent:local" in pod_fixture
    assert 'command: ["python"]' in pod_fixture
    assert 'args: ["app.py"]' in pod_fixture
    assert "kind: Namespace" in opt_out_fixture
    assert "kind: ServiceAccount" in opt_out_fixture
    assert "name: agenticdome-fixture-workload" in opt_out_fixture
    assert "automountServiceAccountToken: true" in opt_out_fixture
    assert 'agenticdome.io/protect: "false"' in opt_out_fixture
    assert "serviceAccountName: agenticdome-fixture-workload" in opt_out_fixture
    assert "example.invalid/agenticdome/fixture-migration:local" in opt_out_fixture
    assert "AKIA" not in namespace_fixture + opt_out_fixture
    assert "X-API-Key" not in namespace_fixture + opt_out_fixture


@pytest.mark.usefixtures("platform_checkout")
def test_runtime_grid_chart_keeps_platform_injection_disabled_and_fail_open():
    values = read("runtime-grid/charts/agenticdome-runtime-grid/values.yaml")
    chart = read("runtime-grid/charts/agenticdome-runtime-grid/templates/admission.yaml")
    assert "platformInjection:\n  enabled: false" in values
    assert "identityProvider: kubernetes-service-account" in values
    assert "workloadTokenFile: /var/run/agenticdome/workload/token" in values
    assert "workloadIdentityAudience:" in values
    assert 'nodeOptions: ""' in values
    assert "AGENTICDOME_IDENTITY_PROVIDER" in chart
    assert ".Values.platformInjection.identityProvider" in chart
    assert 'trimSuffix "/"' in chart
    assert 'default (printf "--require=%s/node/auto.cjs" (.Values.platformInjection.bootstrapMountPath | trimSuffix "/")) .Values.platformInjection.nodeOptions' in chart
    assert "path: /mutate-namespace" in chart
    assert "path: /mutate, port: 443" in chart
    assert "namespaceSelector:" in chart
    assert "objectSelector:" in chart
    assert "agenticdome.io/protect: \"true\"" in chart
    assert "failurePolicy: Ignore" in chart
    admission = read("runtime-grid/cmd/admission/main.go")
    assert "agenticdome.io/platform-injection-result" in admission
    assert "agenticdome.io/platform-injection-reason" in admission
    assert '"AGENTICDOME_IDENTITY_PROVIDER", "value": identityProvider' in admission
    assert '"kubernetes-service-account"' in admission
    assert "unsupported_entrypoint" in admission
    assert "already_wrapped" in admission
    assert "reserved_name_conflict" in admission
    assert "reservedObjectConflict" in admission
    assert "protectFalse" in admission
    assert "mergedBootstrapEnvValue" in admission
    assert "pathListContains" in admission
    assert "nodeOptionsContainsPreload" in admission
    assert '"serviceAccountToken": projection' in admission
    assert '"expirationSeconds": 3600' in admission
    assert '"/env/" + itoa(current.index)' in admission


@pytest.mark.usefixtures("platform_checkout")
def test_platform_rollout_docs_explain_namespace_opt_out():
    docs = read("docs/agenticdome-platform-injection.md")
    sdk_docs = read("fastapi-services/python-agent-service/sdk/python/docs/platform-rollout.md")
    onboarding = read("resources/views/agentguard/onboarding/_platform_rollout.blade.php")
    for content in [docs, sdk_docs, onboarding]:
        assert "agenticdome.io/protect=false" in content
    for content in [docs, sdk_docs]:
        assert "platformInjection.bootstrapMountPath" in content
        assert "platformInjection.nodeOptions" in content
        assert "trailing slash" in content
    assert "not disable an explicit" in sdk_docs
    assert "agenticdome.io/runtime-grid=enabled" in sdk_docs


@pytest.mark.usefixtures("platform_checkout")
def test_platform_rollout_document_keeps_claims_bounded_to_fixture_acceptance():
    content = read("fastapi-services/python-agent-service/sdk/python/docs/platform-rollout.md")
    public_content = read("public/docs/agenticdome-platform-injection.md")
    assert "Unlabelled pods are left unchanged" in content
    assert "fails open" in content
    assert "AWS_LAMBDA_EXEC_WRAPPER=/opt/agenticdome-lambda-wrapper" in content
    assert "AGENTICDOME_PLATFORM_ROLLOUT=lambda-layer" in content
    assert "AGENTICDOME_API_BASE=https://runtime.fixture.invalid" in content
    assert "/opt/agenticdome/python" in content
    assert "/opt/agenticdome/node/auto.cjs" in content
    assert "AGENTICDOME_RUNTIME_API_BASE" not in content
    assert "aws-lambda-layer" not in content
    assert "/opt/agenticdome-exec-wrapper.sh" not in content
    assert "This repository fixture does not contact AWS" in content
    assert "deploy/platform/cloud-run/service.yaml" in content
    assert "deploy/platform/azure-functions/app-settings.json" in content
    assert "deploy/platform/instructions.json" in content
    assert "do not contact Google Cloud or Azure" in content
    assert "Live cloud provider acceptance" in content
    assert "Platform Injection" in public_content
    assert "agenticdome.io/protect=true" in public_content
    assert "AWS_LAMBDA_EXEC_WRAPPER=/opt/agenticdome-lambda-wrapper" in public_content
    assert "AGENTICDOME_IDENTITY_PROVIDER=generic-oidc" in public_content
    assert "/identity/v1/workload" in public_content
    assert "does not prove live cluster admission" in public_content
    assert "tenant runtime API keys" in public_content
    assert "fixture-only-key" not in public_content


@pytest.mark.usefixtures("platform_checkout")
def test_platform_injection_lambda_readme_uses_canonical_api_base_and_wrapper():
    content = read("deploy/platform-injection/lambda/README.md")
    assert "AWS_LAMBDA_EXEC_WRAPPER=/opt/agenticdome-lambda-wrapper" in content
    assert "AGENTICDOME_PLATFORM_ROLLOUT=lambda-layer" in content
    assert "AGENTICDOME_API_BASE=https://runtime.fixture.invalid" in content
    assert "AGENTICDOME_RUNTIME_API_BASE" not in content
    assert "No runtime API key is written into the layer" in content


@pytest.mark.usefixtures("platform_checkout")
def test_console_platform_rollout_panel_uses_fixture_safe_commands_and_bounded_claims():
    content = read("resources/views/agentguard/onboarding/_platform_rollout.blade.php")
    assert "Roll out across a platform" in content
    assert "agenticdome.io/protect=true" in content
    assert "AWS_LAMBDA_EXEC_WRAPPER=/opt/agenticdome-lambda-wrapper" in content
    assert "AGENTICDOME_EXECUTION_BROKER_MODE=observe" in content
    assert "deploy/platform-injection/docker" in content
    assert "fixture token" in content
    assert "held Stage 1 and Stage 2 contracts" in content
    assert "/identity/v1/workload" in content
    assert "/api/agentguard/workload-identity/exchange" not in content
    assert "no tenant runtime API key" in content
    assert "adds no decision-path network or Redis I/O" in content
    assert "Recent startup reports" in content
    assert "hook_workload" in content
    assert "#va-startup-hooks" in content
    assert "platform-acceptance.log" in content
    assert "platform-assets.log" in content
    assert "static-style-secret.log" in content
    assert "runtime-grid-go.log" in content
    assert "Rollback evidence" in content
    assert "workload code and commands stay unchanged" in content
    assert "Decision path proven" not in content
    assert "protected" not in content.lower()
    assert "X-API-Key" not in content
    assert "AKIA" not in content


@pytest.mark.usefixtures("platform_checkout")
def test_isolated_platform_acceptance_runner_covers_three_rollout_paths_without_secrets():
    content = read("scripts/phase11-platform-acceptance.sh")
    assert "go test ./cmd/admission" in content
    assert "helm template agenticdome-runtime-grid" in content
    assert "deploy/platform-injection/lambda/build-layer.sh" in content
    assert "deploy/platform-injection/lambda/canary_handler.py" in content
    assert "deploy/platform-injection/docker/Dockerfile.python" in content
    assert "deploy/platform-injection/docker/canary_probe.py" in content
    assert "deploy/platform/docker/compose.override.yml" in content
    assert "deploy/platform/cloud-run/service.yaml" in content
    assert "deploy/platform/azure-functions/app-settings.json" in content
    assert "deploy/platform/instructions.json" in content
    assert "deploy/platform/local-proof-fixtures.json" in content
    assert "deploy/platform/workload-evidence-fixtures.json" in content
    assert "deploy/platform/status-fixtures.json" in content
    assert '"platform": "cloud-run"' in content
    assert '"platform": "azure-functions"' in content
    assert "acceptance-fixtures/namespace-protect.yaml" in content
    assert "acceptance-fixtures/pod-opt-out.yaml" in content
    assert "AGENTICDOME_IDENTITY_PROVIDER" in content
    assert "AGENTICDOME_AWS_REGION" in content
    assert "AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE" in content
    assert "mergedBootstrapEnvValue" in content
    assert "fastapi-services/python-agent-service/sdk/python/tests/test_platform_rollout_assets.py" in content
    assert "resources/views/agentguard/onboarding/_platform_rollout.blade.php" in content
    assert "docker daemon unavailable" in content
    assert '"X-API""-Key"' in content
    assert "private_key_marker" in content
    assert "fixture-only-key" not in content

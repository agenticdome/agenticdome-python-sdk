import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

import pytest

from agenticdome_sdk import gateway
from agenticdome_sdk.onboarding_cli import main


def fixture_public_key_b64():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(public).decode()


@pytest.fixture
def fake_gateway(monkeypatch):
    docker, requests = [], []
    current = {"digest": "a", "enrollment": 0, "ready": True, "status": "healthy"}
    heartbeats = []
    session_roots = []
    tenant = "fixture-tenant"
    portal = "https://portal.example"
    token = "fixture-login-only"
    service = "fixture-service-token_" * 2
    signer = fixture_public_key_b64()
    monkeypatch.setattr(gateway.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(gateway.platform, "freedesktop_os_release", lambda: {
        "ID": "ubuntu", "VERSION_ID": "24.04", "VERSION_CODENAME": "noble",
    })
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        session_roots.append(root)
        return {
            "portal": current.get("portal", portal),
            "tenant_id": current.get("tenant", tenant),
            "access_token": current.get("login_token", token),
        }

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        SCOPES=("gateway:deploy",), read_login_session=read_login_session,
    ))

    real_run = subprocess.run

    def run(argv, **kwargs):
        if argv[0] != "docker":
            return real_run(argv, **kwargs)
        docker.append(argv)
        if argv[1] == "context":
            return SimpleNamespace(stdout="unix:///var/run/docker.sock\n")
        assert argv[1:3] == ["--host", "unix:///var/run/docker.sock"]
        if argv[3] == "version":
            return SimpleNamespace(stdout="24.0.1\n")
        if argv[3:5] == ["compose", "version"]:
            return SimpleNamespace(stdout="v2.20.1\n")
        if argv[-2:] == ["config", "--quiet"] and current.get("invalid_config"):
            raise gateway.subprocess.CalledProcessError(1, argv)
        if argv[-5:] == ["up", "-d", "--no-build", "--pull", "never"]:
            if current.pop("fail_compose_up", False):
                raise gateway.subprocess.CalledProcessError(1, argv)
            directory = Path(argv[argv.index("--project-directory") + 1])
            current["directory"] = directory
            if current.get("heartbeat_from_compose"):
                runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
                state = json.loads((directory / "installation.json").read_text())
                heartbeats.append({
                    "deployment_id": runtime["SIDECAR_RUNTIME_INSTANCE_ID"],
                    "installation_key": (directory / "installation.key").read_text(),
                    "tenant_id": current.get("heartbeat_tenant", runtime["TENANT_ID"]),
                    "release_id": runtime["AGENTICDOME_RELEASE_ID"],
                    "runtime_public_key_b64": current.get(
                        "heartbeat_runtime_public_key_b64", runtime["A2A_DECISION_PUBLIC_KEY_B64"],
                    ),
                    "generation": current.get("heartbeat_generation", runtime["SIDECAR_DEPLOYMENT_GENERATION"]),
                    "service_token": current.get("heartbeat_service_token", runtime["SERVICE_SECRET"]),
                    "state_deployment_id": state["deployment_id"],
                })
        return SimpleNamespace(stdout="")

    def response(url, token, data):
        requests.append((url, token, data))
        if url.startswith(portal):
            assert token == current.get("login_token", "fixture-login-only")
        if url.endswith("/prepare"):
            if current.get("oversized_prepare"):
                return {"padding": "x" * 70000}
            current["enrollment"] += 1
            current["id"] = data["deployment_id"]
            current["prepared"] = {
                "deployment_id": data["deployment_id"],
                "release_id": f"fixture-{current['digest']}",
                "sidecar_image": current.get("image", f"ghcr.io/fixture/sidecar@sha256:{current['digest'] * 64}"),
                "redis_image": f"docker.io/library/redis@sha256:{'b' * 64}",
            }
            return {**current["prepared"], "enrollment_code": f"{current['enrollment']:064x}"}
        if url.endswith("/redeem"):
            assert data["enrollment_code"] == f"{current['enrollment']:064x}"
            assert base64.b64decode(data["runtime_public_key_b64"]).startswith(b"-----BEGIN PUBLIC KEY-----")
            current["runtime_public_key_b64"] = data["runtime_public_key_b64"]
            service_token = data["installation_key"] if current.get("service_token_from_installation_key") else service
            return {
                **current["prepared"], "tenant_id": tenant, "sidecar_id": f"gateway-{current['id']}",
                "service_token": service_token,
                "control_plane_id": "fixture-plane", "control_plane_public_key_b64": signer,
                **current.get("receipt_override", {}),
            }
        if url.endswith("/status"):
            assert data["deployment_id"] == current["id"]
            assert data["installation_key"]
            expected_release = current.get("status_release") or current["prepared"]["release_id"]
            expected_generation = hashlib.sha256("\n".join((
                expected_release, current["prepared"]["sidecar_image"], current["prepared"]["redis_image"],
            )).encode()).hexdigest()
            deployment_generation = current.get("status_generation", expected_generation)
            if current.get("heartbeat_required"):
                match = next((
                    heartbeat for heartbeat in reversed(heartbeats)
                    if heartbeat["deployment_id"] == data["deployment_id"]
                    and heartbeat["state_deployment_id"] == data["deployment_id"]
                    and heartbeat["installation_key"] == data["installation_key"]
                    and heartbeat["release_id"] == expected_release
                    and heartbeat["generation"] == expected_generation
                    and heartbeat["tenant_id"] == tenant
                    and heartbeat["service_token"] == service
                    and heartbeat["runtime_public_key_b64"] == current["runtime_public_key_b64"]
                    and base64.b64decode(heartbeat["runtime_public_key_b64"]).startswith(b"-----BEGIN PUBLIC KEY-----")
                ), None)
                if match is None:
                    return {
                        **current["prepared"], "tenant_id": current.get("status_tenant", tenant),
                        "sidecar_id": current.get("status_sidecar_id", f"gateway-{current['id']}"),
                        "deployment_generation": deployment_generation, "state": "waiting",
                        **current.get("status_override", {}),
                    }
                return {
                    **current["prepared"], "tenant_id": tenant,
                    "sidecar_id": current.get("status_sidecar_id", f"gateway-{current['id']}"),
                    "deployment_generation": deployment_generation, "state": "healthy",
                }
            return {
                **current["prepared"], "tenant_id": current.get("status_tenant", tenant),
                "sidecar_id": current.get("status_sidecar_id", f"gateway-{current['id']}"),
                "deployment_generation": deployment_generation, "state": current["status"],
                **current.get("status_override", {}),
            }
        if "/gateway/v1/selftest/" in url:
            assert token == service
            assert data and re.fullmatch(r"[a-f0-9]{64}", data["nonce"])
            gateway_id = url.rsplit("/", 1)[-1]
            if current.get("selftest_invalid"):
                return {"schema": "agenticdome.gateway-selftest-proof.v1", "proof": "fixture-proof", "claims": {"gateway_id": gateway_id}}
            claims = {
                "iss": current.get("selftest_issuer", "agenticdome-action-gateway"),
                "aud": current.get("selftest_audience", "agenticdome-control-plane"),
                "schema": "agenticdome.gateway-selftest-proof.v1",
                "tenant_id": tenant,
                "gateway_id": gateway_id,
                "sidecar_id": gateway_id,
                "route_id": "agenticdome.selftest",
                "config_sha256": current.get("selftest_config_sha256", "c" * 64),
                "nonce": data["nonce"],
                "internal_only": True,
                "excluded_from_metrics": True,
                "excluded_from_siem": True,
                "upstream_requests_sent": 0,
            }
            if not current.get("selftest_missing_internal_echo_requests"):
                claims["internal_echo_requests"] = current.get("selftest_internal_echo_requests", 1)
            decision_id = {} if current.get("selftest_missing_decision_id") else {
                "allow": {
                    "decision_id": gateway._selftest_decision_id("selftest.allow", claims),
                    "route_id": "agenticdome.selftest",
                    "retained_decision_id": "selftest-allow",
                },
                "block": {
                    "decision_id": gateway._selftest_decision_id("selftest.block", claims),
                    "route_id": "agenticdome.selftest",
                    "retained_decision_id": "selftest-block",
                },
            }
            if current.get("selftest_reused_retained_decision_id"):
                decision_id["allow"]["retained_decision_id"] = "selftest-reused"
                decision_id["block"]["retained_decision_id"] = "selftest-reused"
            claims["decisions"] = [
                {"name": "selftest.allow", "actual": "ALLOWED", **decision_id.get("allow", {})},
                {"name": "selftest.block", "actual": "BLOCKED", **decision_id.get("block", {})},
            ]
            proof = _fixture_jwt(claims, current["directory"] / "runtime-signing.pem")
            if current.get("selftest_tampered_proof"):
                proof = proof.rsplit(".", 1)[0] + "." + "A" * 86
            return {
                "schema": "agenticdome.gateway-selftest-proof.v1",
                "proof": proof,
                "claims": claims,
            }
        assert url == "http://127.0.0.1:8792/health/readiness"
        assert token == ""
        return {"ready": current["ready"], "runtime_instance_id": current.get("reported_id", current["id"])}

    def fake_open(request, timeout):
        authorization = request.get_header("Authorization", "")
        token = authorization.removeprefix("Bearer ")
        data = json.loads(request.data) if request.data else None
        error = None
        if request.full_url.endswith("/prepare") and current.get("prepare_http_error"):
            error = current["prepare_http_error"]
        if request.full_url.endswith("/status") and current.get("status_http_error"):
            error = current["status_http_error"]
        if request.full_url.endswith("/health/readiness") and current.get("health_http_error"):
            error = current["health_http_error"]
        if error:
            body = json.dumps({"message": error["message"]}).encode()
            raise gateway.urllib.error.HTTPError(
                request.full_url, error["code"], "Gateway fixture error", {}, io.BytesIO(body),
            )
        return io.BytesIO(json.dumps(response(request.full_url, token, data)).encode())

    monkeypatch.setattr(gateway.subprocess, "run", run)
    monkeypatch.setattr(gateway.urllib.request, "build_opener", lambda *handlers: SimpleNamespace(open=fake_open))
    return SimpleNamespace(
        docker=docker, requests=requests, current=current, token=token, service=service,
        roots=session_roots, heartbeats=heartbeats,
    )


def _b64url(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _fixture_jwt(claims, private_key_path):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    header = {"alg": "RS256", "typ": "JWT"}
    encoded_header = _b64url(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    encoded_payload = _b64url(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    private_key = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    signature = private_key.sign(f"{encoded_header}.{encoded_payload}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{encoded_header}.{encoded_payload}.{_b64url(signature)}"


def test_gateway_up_requires_browser_approved_deploy_scope_before_portal_or_identity(
    tmp_path, fake_gateway, monkeypatch,
):
    def read_login_session(root, *, required_scope):
        assert root == tmp_path
        assert required_scope == "gateway:deploy"
        raise RuntimeError("missing approved deploy scope")

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        SCOPES=("gateway:deploy",), read_login_session=read_login_session,
    ))

    with pytest.raises(SystemExit, match="Run agenticdome login --scope gateway:deploy"):
        main(["--path", str(tmp_path), "gateway", "up"])

    assert fake_gateway.requests == []
    assert not (tmp_path / ".agenticdome" / "gateway" / "installation.key").exists()


def test_uninterrupted_browser_login_to_docker_reaches_tenant_bound_signed_status(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = fake_gateway.token
        approved[root] = session
        return {key: session[key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError,
        SCOPES=("gateway:deploy",),
        run_login=run_login,
        read_login_session=read_login_session,
    ))
    fake_gateway.current.update(heartbeat_from_compose=True, heartbeat_required=True)

    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    assert fake_gateway.token not in capsys.readouterr().out
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    runtime_text = (directory / "runtime.env").read_text()
    runtime = dict(line.split("=", 1) for line in runtime_text.splitlines())
    prepare, redeem, *statuses = [
        body for url, _, body in fake_gateway.requests if url.startswith("https://portal.example/api/")
    ]
    assert [
        url.rsplit("/", 1)[-1]
        for url, _, _ in fake_gateway.requests
        if url.startswith("https://portal.example/api/")
    ] == [
        "prepare", "redeem", "status", "status",
    ]
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["SERVICE_SECRET"] == fake_gateway.service
    assert runtime["SERVICE_SECRET"] != fake_gateway.token
    assert prepare["deployment_id"] == state["deployment_id"]
    assert redeem["deployment_id"] == state["deployment_id"]
    assert redeem["installation_key"] == (directory / "installation.key").read_text()
    assert redeem["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert {status["deployment_id"] for status in statuses} == {state["deployment_id"]}
    assert {status["installation_key"] for status in statuses} == {redeem["installation_key"]}
    assert fake_gateway.heartbeats[-1]["tenant_id"] == "fixture-tenant"
    assert fake_gateway.heartbeats[-1]["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert fake_gateway.token not in runtime_text
    assert fake_gateway.token not in capsys.readouterr().out
    assert any(command[-5:] == ["up", "-d", "--no-build", "--pull", "never"] for command in fake_gateway.docker)
    preserved_files = {path.name: path.read_bytes() for path in directory.iterdir()}
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert main([*root_args, "gateway", "down"]) == 0
    assert fake_gateway.docker[-1][-1] == "down"
    assert {path.name: path.read_bytes() for path in directory.iterdir()} == preserved_files
    assert fake_gateway.token not in capsys.readouterr().out

    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    rerun_output = capsys.readouterr().out
    rerun_state = json.loads((directory / "installation.json").read_text())
    rerun_runtime_text = (directory / "runtime.env").read_text()
    rerun_runtime = dict(line.split("=", 1) for line in rerun_runtime_text.splitlines())
    assert rerun_state == state
    assert (directory / "installation.key").read_text() == redeem["installation_key"]
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert rerun_runtime["TENANT_ID"] == "fixture-tenant"
    assert rerun_runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert rerun_runtime["A2A_DECISION_PUBLIC_KEY_B64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert fake_gateway.heartbeats[-1]["deployment_id"] == state["deployment_id"]
    assert fake_gateway.heartbeats[-1]["installation_key"] == redeem["installation_key"]
    assert fake_gateway.heartbeats[-1]["tenant_id"] == "fixture-tenant"
    assert fake_gateway.heartbeats[-1]["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert fake_gateway.token not in rerun_runtime_text
    assert fake_gateway.token not in rerun_output
    all_redeems = [body for url, _, body in fake_gateway.requests if url.endswith("/redeem")]
    all_statuses = [body for url, _, body in fake_gateway.requests if url.endswith("/status")]
    assert len(all_redeems) == 2
    assert {body["deployment_id"] for body in all_redeems + all_statuses} == {state["deployment_id"]}
    assert {body["installation_key"] for body in all_redeems + all_statuses} == {redeem["installation_key"]}


def test_gateway_up_accepts_s2_shaped_gateway_deploy_login_session(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    access_token = "123456789|fixture-deploy-token"
    approved = {}
    fake_gateway.current["login_token"] = access_token

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "workload_uuid": None,
            "scopes": ["gateway:deploy"],
            "expires_at": "2099-01-01T00:00:00+00:00",
            "credential_storage": "private file (0600)",
            "access_token": access_token,
        }
        approved[root] = session
        return {key: session[key] for key in (
            "portal", "tenant_id", "workload_uuid", "scopes", "expires_at", "credential_storage",
        )}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError,
        SCOPES=("gateway:deploy", "workload:login"),
        run_login=run_login,
        read_login_session=read_login_session,
    ))

    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    login_output = capsys.readouterr().out
    assert "fixture-tenant" in login_output
    assert access_token not in login_output

    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert state["tenant_id"] == "fixture-tenant"
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert access_token not in (directory / "runtime.env").read_text()
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 1
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {
        (directory / "installation.key").read_text()
    }


def test_gateway_up_accepts_s2_loopback_fixture_login_session(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    access_token = "123456789|fixture-loopback-token"
    approved = {}
    fake_gateway.current.update(portal="http://127.0.0.1:18080", login_token=access_token)

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        assert args.allow_insecure_http is True
        session = {
            "portal": "http://127.0.0.1:18080",
            "tenant_id": "fixture-tenant",
            "workload_uuid": None,
            "scopes": ["gateway:deploy"],
            "expires_at": "2099-01-01T00:00:00+00:00",
            "credential_storage": "private file (0600)",
            "access_token": access_token,
        }
        approved[root] = session
        return {key: session[key] for key in (
            "portal", "tenant_id", "workload_uuid", "scopes", "expires_at", "credential_storage",
        )}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError,
        SCOPES=("gateway:deploy", "workload:login"),
        run_login=run_login,
        read_login_session=read_login_session,
    ))

    assert main([
        "--path", str(tmp_path), "login", "--portal", "http://127.0.0.1:18080",
        "--scope", "gateway:deploy", "--allow-insecure-http",
    ]) == 0
    assert access_token not in capsys.readouterr().out

    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert state["portal"] == "http://127.0.0.1:18080"
    assert runtime["CONTROL_PLANE_URL"] == "http://127.0.0.1:18080"
    assert runtime["LARAVEL_API_URL"] == "http://127.0.0.1:18080/api/internal/sync-agent"
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert access_token not in (directory / "runtime.env").read_text()
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {
        (directory / "installation.key").read_text()
    }


def test_gateway_up_refreshes_real_login_session_before_deploying(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    import importlib
    from datetime import datetime, timedelta, timezone

    monkeypatch.delitem(sys.modules, "agenticdome_sdk.login", raising=False)
    login = importlib.import_module("agenticdome_sdk.login")
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(login, "_keychain", lambda: None)

    old_access_token = "123456789|fixture-expiring-gateway-login"
    new_access_token = "123456789|fixture-refreshed-gateway-login"
    refresh_token = "R" * 96
    fake_gateway.current.update(
        login_token=new_access_token,
        heartbeat_from_compose=True,
        heartbeat_required=True,
    )
    now = datetime.now(timezone.utc)
    session = {
        "schema": "agenticdome.developer-session.v1",
        "token_type": "Bearer",
        "portal": "https://portal.example",
        "tenant_id": "fixture-tenant",
        "workload_uuid": None,
        "scopes": ["gateway:deploy"],
        "access_token": old_access_token,
        "refresh_token": refresh_token,
        "expires_at": (now + timedelta(seconds=5)).isoformat(),
        "refresh_expires_at": (now + timedelta(days=1)).isoformat(),
    }
    session_root = tmp_path.resolve()
    account = hashlib.sha256(os.fsencode(session_root)).hexdigest()
    login_dir = home / ".agenticdome-login"
    login_dir.mkdir(mode=0o700)
    session_file = login_dir / f"{account}.json"
    session_file.write_text(json.dumps(session, separators=(",", ":")))
    session_file.chmod(0o600)
    refresh_requests = []

    def refresh_request(url, data, **kwargs):
        refresh_requests.append((url, data, kwargs))
        assert url == "https://portal.example/api/agentguard/login/refresh"
        assert data == {"refresh_token": refresh_token}
        assert kwargs == {"no_redirect": True, "timeout": 10}
        return {
            **session,
            "access_token": new_access_token,
            "expires_at": (now + timedelta(hours=1)).isoformat(),
        }

    monkeypatch.setattr(login, "_request", refresh_request)

    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0

    output = capsys.readouterr().out
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    stored = json.loads(session_file.read_text())
    runtime_text = (directory / "runtime.env").read_text()
    runtime = dict(line.split("=", 1) for line in runtime_text.splitlines())
    prepare, redeem, *statuses = [
        body for url, _, body in fake_gateway.requests if url.startswith("https://portal.example/api/")
    ]

    assert len(refresh_requests) == 1
    assert stored["access_token"] == new_access_token
    assert stored["refresh_token"] == refresh_token
    assert state["tenant_id"] == "fixture-tenant"
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["SERVICE_SECRET"] == fake_gateway.service
    assert prepare["deployment_id"] == state["deployment_id"]
    assert redeem["installation_key"] == (directory / "installation.key").read_text()
    assert {status["deployment_id"] for status in statuses} == {state["deployment_id"]}
    assert fake_gateway.heartbeats[-1]["tenant_id"] == "fixture-tenant"
    assert fake_gateway.heartbeats[-1]["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert old_access_token not in runtime_text
    assert new_access_token not in runtime_text
    assert refresh_token not in runtime_text
    assert old_access_token not in output
    assert new_access_token not in output
    assert refresh_token not in output
    assert "assigned to your tenant" in output


def test_gateway_up_loopback_login_recovers_missing_bundle_with_signed_heartbeat(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    access_token = "123456789|fixture-loopback-recovery-token"
    approved = {}
    fake_gateway.current.update(
        portal="http://127.0.0.1:18080",
        login_token=access_token,
        heartbeat_from_compose=True,
        heartbeat_required=True,
    )

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        assert args.allow_insecure_http is True
        session = {
            "portal": "http://127.0.0.1:18080",
            "tenant_id": "fixture-tenant",
            "workload_uuid": None,
            "scopes": ["gateway:deploy"],
            "expires_at": "2099-01-01T00:00:00+00:00",
            "credential_storage": "private file (0600)",
            "access_token": access_token,
        }
        approved[root] = session
        return {key: session[key] for key in (
            "portal", "tenant_id", "workload_uuid", "scopes", "expires_at", "credential_storage",
        )}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError,
        SCOPES=("gateway:deploy", "workload:login"),
        run_login=run_login,
        read_login_session=read_login_session,
    ))

    root_args = ["--path", str(tmp_path)]
    assert main([
        *root_args, "login", "--portal", "http://127.0.0.1:18080",
        "--scope", "gateway:deploy", "--allow-insecure-http",
    ]) == 0
    assert access_token not in capsys.readouterr().out

    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    assert "assigned to your tenant" in capsys.readouterr().out

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    first_runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    first_heartbeat = fake_gateway.heartbeats[-1]
    assert state["portal"] == "http://127.0.0.1:18080"
    assert state["tenant_id"] == "fixture-tenant"
    assert first_runtime["CONTROL_PLANE_URL"] == "http://127.0.0.1:18080"
    assert first_runtime["LARAVEL_API_URL"] == "http://127.0.0.1:18080/api/internal/sync-agent"
    assert first_runtime["TENANT_ID"] == "fixture-tenant"
    assert first_runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert first_heartbeat["tenant_id"] == "fixture-tenant"
    assert first_heartbeat["deployment_id"] == state["deployment_id"]
    assert first_heartbeat["installation_key"] == key
    assert first_heartbeat["service_token"] == fake_gateway.service
    assert first_heartbeat["runtime_public_key_b64"] == first_runtime["A2A_DECISION_PUBLIC_KEY_B64"]

    (directory / "runtime.env").unlink()
    (directory / "compose.json").unlink()
    with pytest.raises(SystemExit, match="configuration is missing or unreadable"):
        main([*root_args, "gateway", "status"])

    fake_gateway.current["digest"] = "c"
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired_runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    repaired_heartbeat = fake_gateway.heartbeats[-1]
    assert repaired_runtime["CONTROL_PLANE_URL"] == "http://127.0.0.1:18080"
    assert repaired_runtime["LARAVEL_API_URL"] == "http://127.0.0.1:18080/api/internal/sync-agent"
    assert repaired_runtime["TENANT_ID"] == "fixture-tenant"
    assert repaired_runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired_runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert repaired_heartbeat["tenant_id"] == "fixture-tenant"
    assert repaired_heartbeat["deployment_id"] == state["deployment_id"]
    assert repaired_heartbeat["installation_key"] == key
    assert repaired_heartbeat["release_id"] == "fixture-c"
    assert repaired_heartbeat["service_token"] == fake_gateway.service
    assert repaired_heartbeat["runtime_public_key_b64"] == repaired_runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert repaired_runtime["A2A_DECISION_PUBLIC_KEY_B64"] == first_runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert access_token not in (directory / "runtime.env").read_text()
    assert access_token not in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert len(fake_gateway.heartbeats) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1

    recovered_files = {path.name: path.read_bytes() for path in directory.iterdir()}
    assert main([*root_args, "gateway", "down"]) == 0
    assert fake_gateway.docker[-1][-1] == "down"
    assert {path.name: path.read_bytes() for path in directory.iterdir()} == recovered_files
    assert access_token not in capsys.readouterr().out


def test_real_login_command_then_gateway_up_uses_same_tenant_bound_session(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    import agenticdome_sdk.connect as connect

    monkeypatch.delitem(sys.modules, "agenticdome_sdk.login", raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    access_token = "123456789|fixture-developer-login"
    refresh_token = "R" * 96
    fake_gateway.current.update(
        login_token=access_token,
        heartbeat_from_compose=True,
        heartbeat_required=True,
    )
    login_requests = []
    gateway_opener = gateway.urllib.request.build_opener

    def login_open(request, timeout):
        body = json.loads(request.data.decode("utf-8")) if request.data else {}
        if request.full_url == "https://portal.example/api/agentguard/login/device":
            login_requests.append((request.full_url, body))
            assert body["scope"] == "gateway:deploy"
            assert body["workload_uuid"] is None
            return io.BytesIO(json.dumps({
                "verification_uri_complete": "https://portal.example/agentguard/connect/device",
                "user_code": "ABCD-1234",
                "device_code": "device-fixture",
                "expires_in": 600,
                "interval": 0,
            }).encode())
        if request.full_url == "https://portal.example/api/agentguard/login/token":
            login_requests.append((request.full_url, body))
            assert body["device_code"] == "device-fixture"
            assert re.fullmatch(r"[a-f0-9]{64}", body["pkce_verifier"]) is None
            return io.BytesIO(json.dumps({
                "schema": "agenticdome.developer-session.v1",
                "token_type": "Bearer",
                "tenant_id": "fixture-tenant",
                "workload_uuid": None,
                "scopes": ["gateway:deploy"],
                "access_token": access_token,
                "refresh_token": refresh_token,
                "expires_at": "2099-01-01T00:00:00+00:00",
                "refresh_expires_at": "2099-01-02T00:00:00+00:00",
            }).encode())
        return gateway_opener().open(request, timeout=timeout)

    monkeypatch.setattr(connect.urllib.request, "build_opener", lambda *handlers: SimpleNamespace(open=login_open))
    monkeypatch.setattr(connect.time, "monotonic", lambda: 1)
    monkeypatch.setattr(connect.time, "sleep", lambda seconds: None)

    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--portal", "https://portal.example", "--scope", "gateway:deploy", "--no-browser"]) == 0
    login_output = capsys.readouterr().out
    assert "fixture-tenant" in login_output
    assert access_token not in login_output
    assert refresh_token not in login_output

    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    gateway_output = capsys.readouterr().out
    assert "assigned to your tenant" in gateway_output
    assert access_token not in gateway_output
    assert refresh_token not in gateway_output

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    runtime_text = (directory / "runtime.env").read_text()
    runtime = dict(line.split("=", 1) for line in runtime_text.splitlines())
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SERVICE_SECRET"] == fake_gateway.service
    assert access_token not in runtime_text
    assert refresh_token not in runtime_text
    assert login_requests[0][0].endswith("/login/device")
    assert login_requests[1][0].endswith("/login/token")

    redeems = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(redeems) == 1
    assert {data["deployment_id"] for data in redeems + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in redeems + statuses} == {
        (directory / "installation.key").read_text()
    }
    assert fake_gateway.heartbeats[-1]["tenant_id"] == "fixture-tenant"
    assert fake_gateway.heartbeats[-1]["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert main([*root_args, "gateway", "down"]) == 0


def test_browser_open_approved_login_then_gateway_up_reaches_signed_status(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    import agenticdome_sdk.connect as connect

    monkeypatch.delitem(sys.modules, "agenticdome_sdk.login", raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    access_token = "123456789|fixture-browser-login"
    refresh_token = "C" * 96
    fake_gateway.current.update(
        login_token=access_token,
        heartbeat_from_compose=True,
        heartbeat_required=True,
    )
    login_requests = []
    browser = {"opened": [], "approved": False}
    gateway_opener = gateway.urllib.request.build_opener

    def open_browser(url):
        assert url == "https://portal.example/agentguard/connect/device?user_code=WXYZ-9876"
        browser["opened"].append(url)
        browser["approved"] = True
        return True

    def login_open(request, timeout):
        body = json.loads(request.data.decode("utf-8")) if request.data else {}
        if request.full_url == "https://portal.example/api/agentguard/login/device":
            login_requests.append((request.full_url, body))
            assert body["scope"] == "gateway:deploy"
            assert body["workload_uuid"] is None
            assert re.fullmatch(r"[a-f0-9]{64}", body["pkce_challenge"])
            return io.BytesIO(json.dumps({
                "verification_uri_complete": "https://portal.example/agentguard/connect/device?user_code=WXYZ-9876",
                "user_code": "WXYZ-9876",
                "device_code": "browser-device-fixture",
                "expires_in": 600,
                "interval": 0,
            }).encode())
        if request.full_url == "https://portal.example/api/agentguard/login/token":
            login_requests.append((request.full_url, body))
            assert browser["approved"] is True
            assert body["device_code"] == "browser-device-fixture"
            return io.BytesIO(json.dumps({
                "schema": "agenticdome.developer-session.v1",
                "token_type": "Bearer",
                "tenant_id": "fixture-tenant",
                "workload_uuid": None,
                "scopes": ["gateway:deploy"],
                "access_token": access_token,
                "refresh_token": refresh_token,
                "expires_at": "2099-01-01T00:00:00+00:00",
                "refresh_expires_at": "2099-01-02T00:00:00+00:00",
            }).encode())
        return gateway_opener().open(request, timeout=timeout)

    monkeypatch.setattr(connect.webbrowser, "open", open_browser)
    monkeypatch.setattr(connect.urllib.request, "build_opener", lambda *handlers: SimpleNamespace(open=login_open))
    monkeypatch.setattr(connect.time, "monotonic", lambda: 1)
    monkeypatch.setattr(connect.time, "sleep", lambda seconds: None)

    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--portal", "https://portal.example", "--scope", "gateway:deploy"]) == 0
    login_output = capsys.readouterr().out
    assert browser["opened"] == ["https://portal.example/agentguard/connect/device?user_code=WXYZ-9876"]
    assert "Approve this device at https://portal.example/agentguard/connect/device?user_code=WXYZ-9876" in login_output
    assert "fixture-tenant" in login_output
    assert access_token not in login_output
    assert refresh_token not in login_output

    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    gateway_output = capsys.readouterr().out
    assert "assigned to your tenant" in gateway_output
    assert access_token not in gateway_output
    assert refresh_token not in gateway_output

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    runtime_text = (directory / "runtime.env").read_text()
    runtime = dict(line.split("=", 1) for line in runtime_text.splitlines())
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["SERVICE_SECRET"] == fake_gateway.service
    assert access_token not in runtime_text
    assert refresh_token not in runtime_text
    assert [url.rsplit("/", 1)[-1] for url, _ in login_requests] == ["device", "token"]

    redeems = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(redeems) == 1
    assert {data["deployment_id"] for data in redeems + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in redeems + statuses} == {
        (directory / "installation.key").read_text()
    }
    assert fake_gateway.heartbeats[-1]["tenant_id"] == "fixture-tenant"
    assert fake_gateway.heartbeats[-1]["deployment_id"] == state["deployment_id"]
    assert fake_gateway.heartbeats[-1]["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert main([*root_args, "gateway", "down"]) == 0


def test_browser_login_to_docker_rejects_mismatched_heartbeat_and_recovers_identity(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    import agenticdome_sdk.connect as connect

    monkeypatch.delitem(sys.modules, "agenticdome_sdk.login", raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    access_token = "123456789|fixture-browser-recovery-login"
    refresh_token = "E" * 96
    fake_gateway.current.update(
        login_token=access_token,
        heartbeat_from_compose=True,
        heartbeat_required=True,
    )
    browser = {"approved": False}
    gateway_opener = gateway.urllib.request.build_opener

    def open_browser(url):
        assert url == "https://portal.example/agentguard/connect/device?user_code=RECV-0001"
        browser["approved"] = True
        return True

    def login_open(request, timeout):
        body = json.loads(request.data.decode("utf-8")) if request.data else {}
        if request.full_url == "https://portal.example/api/agentguard/login/device":
            assert body["scope"] == "gateway:deploy"
            assert body["workload_uuid"] is None
            assert re.fullmatch(r"[a-f0-9]{64}", body["pkce_challenge"])
            return io.BytesIO(json.dumps({
                "verification_uri_complete": "https://portal.example/agentguard/connect/device?user_code=RECV-0001",
                "user_code": "RECV-0001",
                "device_code": "browser-recovery-fixture",
                "expires_in": 600,
                "interval": 0,
            }).encode())
        if request.full_url == "https://portal.example/api/agentguard/login/token":
            assert browser["approved"] is True
            assert body["device_code"] == "browser-recovery-fixture"
            return io.BytesIO(json.dumps({
                "schema": "agenticdome.developer-session.v1",
                "token_type": "Bearer",
                "tenant_id": "fixture-tenant",
                "workload_uuid": None,
                "scopes": ["gateway:deploy"],
                "access_token": access_token,
                "refresh_token": refresh_token,
                "expires_at": "2099-01-01T00:00:00+00:00",
                "refresh_expires_at": "2099-01-02T00:00:00+00:00",
            }).encode())
        return gateway_opener().open(request, timeout=timeout)

    monkeypatch.setattr(connect.webbrowser, "open", open_browser)
    monkeypatch.setattr(connect.urllib.request, "build_opener", lambda *handlers: SimpleNamespace(open=login_open))
    monkeypatch.setattr(connect.time, "monotonic", lambda: 1)
    monkeypatch.setattr(connect.time, "sleep", lambda seconds: None)

    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--portal", "https://portal.example", "--scope", "gateway:deploy"]) == 0
    login_output = capsys.readouterr().out
    assert access_token not in login_output
    assert refresh_token not in login_output
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    assert "assigned to your tenant" in capsys.readouterr().out

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    installation_key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime_text = (directory / "runtime.env").read_text()
    runtime = dict(line.split("=", 1) for line in runtime_text.splitlines())
    signed_heartbeat = dict(fake_gateway.heartbeats[-1])
    assert state["tenant_id"] == "fixture-tenant"
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert signed_heartbeat["deployment_id"] == state["deployment_id"]
    assert signed_heartbeat["state_deployment_id"] == state["deployment_id"]
    assert signed_heartbeat["installation_key"] == installation_key
    assert signed_heartbeat["tenant_id"] == "fixture-tenant"
    assert signed_heartbeat["service_token"] == fake_gateway.service
    assert signed_heartbeat["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert access_token not in runtime_text
    assert refresh_token not in runtime_text

    fake_gateway.heartbeats[:] = [{**signed_heartbeat, "runtime_public_key_b64": fixture_public_key_b64()}]
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main([*root_args, "gateway", "status"])

    (directory / "runtime.env").unlink()
    (directory / "compose.json").unlink()
    fake_gateway.current["digest"] = "c"
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    repaired_runtime_text = (directory / "runtime.env").read_text()
    repaired_runtime = dict(line.split("=", 1) for line in repaired_runtime_text.splitlines())
    repaired_heartbeat = fake_gateway.heartbeats[-1]
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == installation_key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert repaired_runtime["TENANT_ID"] == "fixture-tenant"
    assert repaired_runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired_runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert repaired_runtime["A2A_DECISION_PUBLIC_KEY_B64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert repaired_heartbeat["deployment_id"] == state["deployment_id"]
    assert repaired_heartbeat["state_deployment_id"] == state["deployment_id"]
    assert repaired_heartbeat["installation_key"] == installation_key
    assert repaired_heartbeat["tenant_id"] == "fixture-tenant"
    assert repaired_heartbeat["release_id"] == "fixture-c"
    assert repaired_heartbeat["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert access_token not in repaired_runtime_text
    assert refresh_token not in repaired_runtime_text
    repair_output = capsys.readouterr().out
    assert access_token not in repair_output
    assert refresh_token not in repair_output

    recovered_files = {path.name: path.read_bytes() for path in directory.iterdir()}
    assert main([*root_args, "gateway", "down"]) == 0
    assert fake_gateway.docker[-1][-1] == "down"
    assert {path.name: path.read_bytes() for path in directory.iterdir()} == recovered_files

    fake_gateway.current["digest"] = "d"
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    final_runtime_text = (directory / "runtime.env").read_text()
    final_runtime = dict(line.split("=", 1) for line in final_runtime_text.splitlines())
    final_heartbeat = fake_gateway.heartbeats[-1]
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == installation_key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert final_runtime["TENANT_ID"] == "fixture-tenant"
    assert final_runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert final_runtime["AGENTICDOME_RELEASE_ID"] == "fixture-d"
    assert final_runtime["A2A_DECISION_PUBLIC_KEY_B64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert final_heartbeat["deployment_id"] == state["deployment_id"]
    assert final_heartbeat["state_deployment_id"] == state["deployment_id"]
    assert final_heartbeat["installation_key"] == installation_key
    assert final_heartbeat["tenant_id"] == "fixture-tenant"
    assert final_heartbeat["release_id"] == "fixture-d"
    assert final_heartbeat["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert access_token not in final_runtime_text
    assert refresh_token not in final_runtime_text
    final_output = capsys.readouterr().out
    assert access_token not in final_output
    assert refresh_token not in final_output


def test_browser_login_to_docker_status_detects_release_change_and_repairs_with_signed_heartbeat(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    import agenticdome_sdk.connect as connect

    monkeypatch.delitem(sys.modules, "agenticdome_sdk.login", raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    access_token = "123456789|fixture-browser-release-repair"
    refresh_token = "F" * 96
    fake_gateway.current.update(
        login_token=access_token,
        heartbeat_from_compose=True,
        heartbeat_required=True,
    )
    browser = {"approved": False}
    gateway_opener = gateway.urllib.request.build_opener

    def open_browser(url):
        assert url == "https://portal.example/agentguard/connect/device?user_code=UPGD-0001"
        browser["approved"] = True
        return True

    def login_open(request, timeout):
        body = json.loads(request.data.decode("utf-8")) if request.data else {}
        if request.full_url == "https://portal.example/api/agentguard/login/device":
            assert body["scope"] == "gateway:deploy"
            assert body["workload_uuid"] is None
            assert re.fullmatch(r"[a-f0-9]{64}", body["pkce_challenge"])
            return io.BytesIO(json.dumps({
                "verification_uri_complete": "https://portal.example/agentguard/connect/device?user_code=UPGD-0001",
                "user_code": "UPGD-0001",
                "device_code": "browser-release-repair-fixture",
                "expires_in": 600,
                "interval": 0,
            }).encode())
        if request.full_url == "https://portal.example/api/agentguard/login/token":
            assert browser["approved"] is True
            assert body["device_code"] == "browser-release-repair-fixture"
            return io.BytesIO(json.dumps({
                "schema": "agenticdome.developer-session.v1",
                "token_type": "Bearer",
                "tenant_id": "fixture-tenant",
                "workload_uuid": None,
                "scopes": ["gateway:deploy"],
                "access_token": access_token,
                "refresh_token": refresh_token,
                "expires_at": "2099-01-01T00:00:00+00:00",
                "refresh_expires_at": "2099-01-02T00:00:00+00:00",
            }).encode())
        return gateway_opener().open(request, timeout=timeout)

    monkeypatch.setattr(connect.webbrowser, "open", open_browser)
    monkeypatch.setattr(connect.urllib.request, "build_opener", lambda *handlers: SimpleNamespace(open=login_open))
    monkeypatch.setattr(connect.time, "monotonic", lambda: 1)
    monkeypatch.setattr(connect.time, "sleep", lambda seconds: None)

    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--portal", "https://portal.example", "--scope", "gateway:deploy"]) == 0
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    assert "assigned to your tenant" in capsys.readouterr().out

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    installation_key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    first_runtime_text = (directory / "runtime.env").read_text()
    first_runtime = dict(line.split("=", 1) for line in first_runtime_text.splitlines())
    first_heartbeat = dict(fake_gateway.heartbeats[-1])
    assert first_runtime["AGENTICDOME_RELEASE_ID"] == "fixture-a"
    assert first_heartbeat["release_id"] == "fixture-a"
    assert access_token not in first_runtime_text
    assert refresh_token not in first_runtime_text

    fake_gateway.current.update(
        digest="c", status_release="fixture-c", status_override={"release_id": "fixture-c"},
    )
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 121)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main([*root_args, "gateway", "status"])
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == installation_key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key

    monkeypatch.setattr(gateway.time, "monotonic", lambda: 1)
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    repaired_runtime_text = (directory / "runtime.env").read_text()
    repaired_runtime = dict(line.split("=", 1) for line in repaired_runtime_text.splitlines())
    repaired_heartbeat = fake_gateway.heartbeats[-1]
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == installation_key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert repaired_runtime["TENANT_ID"] == "fixture-tenant"
    assert repaired_runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired_runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert repaired_runtime["A2A_DECISION_PUBLIC_KEY_B64"] == first_runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert repaired_heartbeat["deployment_id"] == state["deployment_id"]
    assert repaired_heartbeat["state_deployment_id"] == state["deployment_id"]
    assert repaired_heartbeat["installation_key"] == installation_key
    assert repaired_heartbeat["tenant_id"] == "fixture-tenant"
    assert repaired_heartbeat["release_id"] == "fixture-c"
    assert repaired_heartbeat["runtime_public_key_b64"] == first_runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert access_token not in repaired_runtime_text
    assert refresh_token not in repaired_runtime_text
    output = capsys.readouterr().out
    assert "assigned to your tenant" in output
    assert access_token not in output
    assert refresh_token not in output

    redeems = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(redeems) == 2
    assert len(fake_gateway.heartbeats) == 2
    assert {data["deployment_id"] for data in redeems + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in redeems + statuses} == {installation_key}
    assert len({data["runtime_public_key_b64"] for data in redeems}) == 1


def test_browser_login_expiry_leaves_no_gateway_state_and_later_deploy_recovers(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    import agenticdome_sdk.connect as connect

    monkeypatch.delitem(sys.modules, "agenticdome_sdk.login", raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    expired_token = "123456789|fixture-expired-browser-login"
    access_token = "123456789|fixture-browser-login-recovered"
    refresh_token = "D" * 96
    fake_gateway.current.update(
        login_token=access_token,
        heartbeat_from_compose=True,
        heartbeat_required=True,
    )
    login_requests = []
    browser = {"opened": []}
    gateway_opener = gateway.urllib.request.build_opener
    token_should_succeed = {"value": False}

    def open_browser(url):
        assert url in {
            "https://portal.example/agentguard/connect/device?user_code=WAIT-0001",
            "https://portal.example/agentguard/connect/device?user_code=WAIT-0002",
        }
        browser["opened"].append(url)
        return True

    def login_open(request, timeout):
        body = json.loads(request.data.decode("utf-8")) if request.data else {}
        if request.full_url == "https://portal.example/api/agentguard/login/device":
            login_requests.append((request.full_url, body))
            assert body["scope"] == "gateway:deploy"
            assert body["workload_uuid"] is None
            assert re.fullmatch(r"[a-f0-9]{64}", body["pkce_challenge"])
            suffix = len([url for url, _ in login_requests if url.endswith("/login/device")])
            return io.BytesIO(json.dumps({
                "verification_uri_complete": f"https://portal.example/agentguard/connect/device?user_code=WAIT-000{suffix}",
                "user_code": f"WAIT-000{suffix}",
                "device_code": f"browser-device-{suffix}",
                "expires_in": 1,
                "interval": 0,
            }).encode())
        if request.full_url == "https://portal.example/api/agentguard/login/token":
            login_requests.append((request.full_url, body))
            assert token_should_succeed["value"] is True
            assert body["device_code"] == "browser-device-2"
            return io.BytesIO(json.dumps({
                "schema": "agenticdome.developer-session.v1",
                "token_type": "Bearer",
                "tenant_id": "fixture-tenant",
                "workload_uuid": None,
                "scopes": ["gateway:deploy"],
                "access_token": access_token,
                "refresh_token": refresh_token,
                "expires_at": "2099-01-01T00:00:00+00:00",
                "refresh_expires_at": "2099-01-02T00:00:00+00:00",
            }).encode())
        return gateway_opener().open(request, timeout=timeout)

    monotonic_values = [1, 1, 2]

    monkeypatch.setattr(connect.webbrowser, "open", open_browser)
    monkeypatch.setattr(connect.urllib.request, "build_opener", lambda *handlers: SimpleNamespace(open=login_open))
    monkeypatch.setattr(connect.time, "monotonic", lambda: monotonic_values.pop(0) if monotonic_values else 10)
    monkeypatch.setattr(connect.time, "sleep", lambda seconds: None)

    root_args = ["--path", str(tmp_path)]
    with pytest.raises(SystemExit, match="Device approval expired"):
        main([*root_args, "login", "--portal", "https://portal.example", "--scope", "gateway:deploy"])
    expired_output = capsys.readouterr().out
    assert browser["opened"] == ["https://portal.example/agentguard/connect/device?user_code=WAIT-0001"]
    assert "Approve this device at https://portal.example/agentguard/connect/device?user_code=WAIT-0001" in expired_output
    assert expired_token not in expired_output
    assert access_token not in expired_output
    assert refresh_token not in expired_output

    session_account = hashlib.sha256(os.fsencode(tmp_path.resolve())).hexdigest()
    assert not (home / ".agenticdome-login" / f"{session_account}.json").exists()
    assert not (tmp_path / ".agenticdome" / "gateway" / "installation.json").exists()
    assert fake_gateway.requests == []
    assert [url.rsplit("/", 1)[-1] for url, _ in login_requests] == ["device"]
    with pytest.raises(SystemExit, match="Run agenticdome login --scope gateway:deploy"):
        main([*root_args, "gateway", "up"])
    assert fake_gateway.requests == []

    token_should_succeed["value"] = True
    monotonic_values[:] = [10, 10, 10]
    assert main([*root_args, "login", "--portal", "https://portal.example", "--scope", "gateway:deploy"]) == 0
    login_output = capsys.readouterr().out
    assert "fixture-tenant" in login_output
    assert access_token not in login_output
    assert refresh_token not in login_output
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    gateway_output = capsys.readouterr().out
    assert "assigned to your tenant" in gateway_output
    assert access_token not in gateway_output
    assert refresh_token not in gateway_output

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    runtime_text = (directory / "runtime.env").read_text()
    runtime = dict(line.split("=", 1) for line in runtime_text.splitlines())
    assert state["tenant_id"] == "fixture-tenant"
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["SERVICE_SECRET"] == fake_gateway.service
    assert access_token not in runtime_text
    assert refresh_token not in runtime_text
    assert [url.rsplit("/", 1)[-1] for url, _ in login_requests] == ["device", "device", "token"]

    redeems = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(redeems) == 1
    assert {data["deployment_id"] for data in redeems + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in redeems + statuses} == {
        (directory / "installation.key").read_text()
    }
    assert fake_gateway.heartbeats[-1]["tenant_id"] == "fixture-tenant"
    assert fake_gateway.heartbeats[-1]["deployment_id"] == state["deployment_id"]
    assert fake_gateway.heartbeats[-1]["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]


def test_real_login_interruption_requires_relogin_and_recovers_same_gateway_identity(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    import agenticdome_sdk.connect as connect

    monkeypatch.delitem(sys.modules, "agenticdome_sdk.login", raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    issued_sessions = [
        ("123456789|fixture-developer-login-a", "A" * 96),
        ("123456789|fixture-developer-login-b", "B" * 96),
    ]
    fake_gateway.current.update(
        login_token=issued_sessions[0][0],
        heartbeat_from_compose=True,
        heartbeat_required=True,
    )
    login_requests = []
    gateway_opener = gateway.urllib.request.build_opener

    def login_open(request, timeout):
        body = json.loads(request.data.decode("utf-8")) if request.data else {}
        if request.full_url == "https://portal.example/api/agentguard/login/device":
            login_requests.append((request.full_url, body))
            assert body["scope"] == "gateway:deploy"
            assert body["workload_uuid"] is None
            return io.BytesIO(json.dumps({
                "verification_uri_complete": "https://portal.example/agentguard/connect/device",
                "user_code": "ABCD-1234",
                "device_code": f"device-fixture-{len(login_requests)}",
                "expires_in": 600,
                "interval": 0,
            }).encode())
        if request.full_url == "https://portal.example/api/agentguard/login/token":
            login_requests.append((request.full_url, body))
            index = len([url for url, _ in login_requests if url.endswith("/login/token")]) - 1
            access_token, refresh_token = issued_sessions[index]
            assert body["device_code"].startswith("device-fixture-")
            return io.BytesIO(json.dumps({
                "schema": "agenticdome.developer-session.v1",
                "token_type": "Bearer",
                "tenant_id": "fixture-tenant",
                "workload_uuid": None,
                "scopes": ["gateway:deploy"],
                "access_token": access_token,
                "refresh_token": refresh_token,
                "expires_at": "2099-01-01T00:00:00+00:00",
                "refresh_expires_at": "2099-01-02T00:00:00+00:00",
            }).encode())
        return gateway_opener().open(request, timeout=timeout)

    monkeypatch.setattr(connect.urllib.request, "build_opener", lambda *handlers: SimpleNamespace(open=login_open))
    monkeypatch.setattr(connect.time, "monotonic", lambda: 1)
    monkeypatch.setattr(connect.time, "sleep", lambda seconds: None)

    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--portal", "https://portal.example", "--scope", "gateway:deploy", "--no-browser"]) == 0
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    installation_key = (directory / "installation.key").read_text()
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    runtime_public_key = runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    session_account = hashlib.sha256(os.fsencode(tmp_path.resolve())).hexdigest()
    session_file = home / ".agenticdome-login" / f"{session_account}.json"
    assert session_file.exists()
    session_file.unlink()

    requests_before = list(fake_gateway.requests)
    docker_before = list(fake_gateway.docker)
    with pytest.raises(SystemExit, match="Run agenticdome login --scope gateway:deploy"):
        main([*root_args, "gateway", "status"])
    with pytest.raises(SystemExit, match="Run agenticdome login --scope gateway:deploy"):
        main([*root_args, "gateway", "up"])
    new_control_plane_requests = [
        url for url, _, _ in fake_gateway.requests[len(requests_before):]
        if url.startswith("https://portal.example/api/")
    ]
    assert new_control_plane_requests == []
    assert all(command[-5:] != ["up", "-d", "--no-build", "--pull", "never"] for command in fake_gateway.docker[len(docker_before):])

    fake_gateway.current.update(login_token=issued_sessions[1][0], digest="c")
    assert main([*root_args, "login", "--portal", "https://portal.example", "--scope", "gateway:deploy", "--no-browser"]) == 0
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0

    repaired_state = json.loads((directory / "installation.json").read_text())
    repaired_runtime_text = (directory / "runtime.env").read_text()
    repaired_runtime = dict(line.split("=", 1) for line in repaired_runtime_text.splitlines())
    assert repaired_state["deployment_id"] == state["deployment_id"]
    assert repaired_state["tenant_id"] == "fixture-tenant"
    assert (directory / "installation.key").read_text() == installation_key
    assert repaired_runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired_runtime["TENANT_ID"] == "fixture-tenant"
    assert repaired_runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert repaired_runtime["A2A_DECISION_PUBLIC_KEY_B64"] == runtime_public_key
    assert fake_gateway.heartbeats[-1]["deployment_id"] == state["deployment_id"]
    assert fake_gateway.heartbeats[-1]["installation_key"] == installation_key
    assert fake_gateway.heartbeats[-1]["tenant_id"] == "fixture-tenant"
    assert fake_gateway.heartbeats[-1]["runtime_public_key_b64"] == runtime_public_key
    assert issued_sessions[0][0] not in repaired_runtime_text
    assert issued_sessions[1][0] not in repaired_runtime_text
    assert issued_sessions[0][1] not in repaired_runtime_text
    assert issued_sessions[1][1] not in repaired_runtime_text
    output = capsys.readouterr().out
    for access_token, refresh_token in issued_sessions:
        assert access_token not in output
        assert refresh_token not in output
    redeems = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert {data["deployment_id"] for data in redeems + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in redeems + statuses} == {installation_key}
    assert len([url for url, _ in login_requests if url.endswith("/login/device")]) == 2
    assert len([url for url, _ in login_requests if url.endswith("/login/token")]) == 2


def test_gateway_up_recovers_interrupted_first_install_with_partial_private_identity(
    tmp_path, fake_gateway, capsys,
):
    directory = tmp_path / ".agenticdome" / "gateway"
    directory.mkdir(parents=True, mode=0o700)
    deployment_id = "00000000-0000-4000-8000-000000000113"
    installation_key = "fixture-partial-install-key_" * 2
    (directory / "installation.json").write_text(json.dumps({
        "deployment_id": deployment_id,
        "port": 8792,
        "portal": "https://portal.example",
        "tenant_id": "fixture-tenant",
    }) + "\n")
    (directory / "installation.key").write_text(installation_key)
    for file in ("installation.json", "installation.key"):
        (directory / file).chmod(0o600)
    fake_gateway.current.update(id=deployment_id, heartbeat_from_compose=True, heartbeat_required=True)

    with pytest.raises(SystemExit, match="configuration is missing or unreadable"):
        main(["--path", str(tmp_path), "gateway", "status"])

    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0

    state = json.loads((directory / "installation.json").read_text())
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert state["deployment_id"] == deployment_id
    assert state["tenant_id"] == "fixture-tenant"
    assert (directory / "installation.key").read_text() == installation_key
    assert (directory / "runtime-signing.pem").exists()
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == deployment_id
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["SERVICE_SECRET"] == fake_gateway.service
    assert runtime["SERVICE_SECRET"] != fake_gateway.token
    assert base64.b64decode(runtime["A2A_DECISION_PRIVATE_KEY_B64"]) == (directory / "runtime-signing.pem").read_bytes()
    assert fake_gateway.heartbeats[-1]["deployment_id"] == deployment_id
    assert fake_gateway.heartbeats[-1]["installation_key"] == installation_key
    assert fake_gateway.heartbeats[-1]["tenant_id"] == "fixture-tenant"
    assert fake_gateway.heartbeats[-1]["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert len([data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]) == 1
    assert fake_gateway.token not in (directory / "runtime.env").read_text()
    assert fake_gateway.token not in capsys.readouterr().out


@pytest.mark.parametrize("portal", ["http://localhost:18080", "http://portal.example"])
def test_gateway_up_rejects_non_loopback_http_login_session(tmp_path, fake_gateway, monkeypatch, portal):
    def read_login_session(root, *, required_scope):
        assert root == tmp_path
        assert required_scope == "gateway:deploy"
        return {
            "portal": portal,
            "tenant_id": "fixture-tenant",
            "workload_uuid": None,
            "access_token": "fixture-login-only",
        }

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        SCOPES=("gateway:deploy", "workload:login"),
        read_login_session=read_login_session,
    ))

    with pytest.raises(SystemExit, match="Run agenticdome login --scope gateway:deploy"):
        main(["--path", str(tmp_path), "gateway", "up"])

    assert fake_gateway.requests == []
    assert not (tmp_path / ".agenticdome" / "gateway" / "installation.key").exists()


def test_gateway_up_rejects_workload_bound_login_before_portal_or_identity(
    tmp_path, fake_gateway, monkeypatch,
):
    def read_login_session(root, *, required_scope):
        assert root == tmp_path
        assert required_scope == "gateway:deploy"
        return {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "workload_uuid": "00000000-0000-4000-8000-000000000000",
            "access_token": "fixture-login-only",
        }

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        SCOPES=("gateway:deploy", "workload:login"),
        read_login_session=read_login_session,
    ))

    with pytest.raises(SystemExit, match="Run agenticdome login --scope gateway:deploy"):
        main(["--path", str(tmp_path), "gateway", "up"])

    assert fake_gateway.requests == []
    assert not (tmp_path / ".agenticdome" / "gateway" / "installation.key").exists()


def test_gateway_up_rejects_explicit_non_gateway_deploy_scope_before_portal_or_identity(
    tmp_path, fake_gateway, monkeypatch,
):
    def read_login_session(root, *, required_scope):
        assert root == tmp_path
        assert required_scope == "gateway:deploy"
        return {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "workload_uuid": None,
            "scopes": ["workload:login"],
            "access_token": "fixture-login-only",
        }

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        SCOPES=("gateway:deploy", "workload:login"),
        read_login_session=read_login_session,
    ))

    with pytest.raises(SystemExit, match="Run agenticdome login --scope gateway:deploy"):
        main(["--path", str(tmp_path), "gateway", "up"])

    assert fake_gateway.requests == []
    assert fake_gateway.docker == [
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        ["docker", "--host", "unix:///var/run/docker.sock", "version", "--format", "{{.Server.Version}}"],
        ["docker", "--host", "unix:///var/run/docker.sock", "compose", "version", "--short"],
    ]
    assert not (tmp_path / ".agenticdome" / "gateway" / "installation.key").exists()


def test_gateway_status_rejects_explicit_non_gateway_deploy_scope_before_portal_status(
    tmp_path, fake_gateway, monkeypatch,
):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    before_portal_requests = [
        request for request in fake_gateway.requests if request[0].startswith("https://portal.example/api/")
    ]

    def read_login_session(root, *, required_scope):
        assert root == tmp_path
        assert required_scope == "gateway:deploy"
        return {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "workload_uuid": None,
            "scopes": ["workload:login"],
            "access_token": "fixture-login-only",
        }

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        SCOPES=("gateway:deploy", "workload:login"),
        read_login_session=read_login_session,
    ))

    with pytest.raises(SystemExit, match="Run agenticdome login --scope gateway:deploy"):
        main(["--path", str(tmp_path), "gateway", "status"])

    assert [
        request for request in fake_gateway.requests if request[0].startswith("https://portal.example/api/")
    ] == before_portal_requests


def test_helm_prepare_rejects_explicit_non_gateway_deploy_scope_before_enrolment(
    tmp_path, fake_gateway, monkeypatch,
):
    def read_login_session(root, *, required_scope):
        assert root == tmp_path
        assert required_scope == "gateway:deploy"
        return {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "workload_uuid": None,
            "scopes": ["workload:login"],
            "access_token": "fixture-login-only",
        }

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        SCOPES=("gateway:deploy", "workload:login"),
        read_login_session=read_login_session,
    ))

    with pytest.raises(SystemExit, match="Run agenticdome login --scope gateway:deploy"):
        main(["--path", str(tmp_path), "gateway", "helm-prepare"])

    directory = tmp_path / ".agenticdome" / "gateway-kubernetes"
    assert fake_gateway.requests == []
    assert fake_gateway.docker == []
    assert not (directory / "installation.key").exists()
    assert not (directory / "runtime-signing.pem").exists()
    assert not (directory / "gateway-values.json").exists()
    assert not (directory / "gateway-secrets.json").exists()


def test_up_uses_one_installation_and_repairs_with_pinned_upgrade(tmp_path, fake_gateway, capsys):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    install = json.loads((directory / "installation.json").read_text())
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    fake_gateway.current["digest"] = "c"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == install

    rendered = json.loads((directory / "compose.json").read_text())
    assert rendered["services"]["gateway"]["image"].endswith("c" * 64)
    runtime = rendered["services"]["gateway"]
    redis = rendered["services"]["redis"]
    assert runtime["ports"] == ["127.0.0.1:8792:8000"]
    assert runtime["env_file"] == ["runtime.env"]
    assert runtime["depends_on"] == {"redis": {"condition": "service_healthy"}}
    assert "ports" not in redis
    assert redis["user"] == "redis"
    assert redis["volumes"] == ["runtime-data:/data"]
    assert redis["command"] == ["redis-server", "--appendonly", "yes"]
    for name, module in {
        "behavior-worker": "app.behavior_worker",
        "identity-worker": "app.identity_sync_worker",
        "telemetry-worker": "app.telemetry_worker",
    }.items():
        worker = rendered["services"][name]
        assert worker["image"] == runtime["image"]
        assert worker["command"] == ["python", "-m", module]
        assert worker["env_file"] == runtime["env_file"]
        assert "ports" not in worker
    assert all(service["read_only"] and service["cap_drop"] == ["ALL"] for service in (runtime, redis))
    assert fake_gateway.service not in (directory / "compose.json").read_text()
    environment = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert environment["SERVICE_SECRET"] == fake_gateway.service
    assert environment["LARAVEL_API_URL"] == environment["CONTROL_PLANE_URL"] + "/api/internal/sync-agent"
    assert environment["A2A_TOKEN_STATE_REQUIRE_REDIS"] == "true"
    assert environment["A2A_ALLOW_UNREGISTERED_LEGACY_TOKENS"] == "false"
    assert environment["TOOL_PROVENANCE_REQUIRE_SIGNED_BUNDLES"] == "true"
    assert environment["BEHAVIOR_REQUIRE_REDIS"] == "true"
    assert environment["BEHAVIOR_PROCESSING_MODE"] == environment["IDENTITY_SYNC_MODE"] == environment["TELEMETRY_EXPORT_MODE"] == "redis_stream"
    assert fake_gateway.token not in (directory / "runtime.env").read_text()
    settings = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert base64.b64decode(settings["A2A_DECISION_PRIVATE_KEY_B64"]) == (directory / "runtime-signing.pem").read_bytes()
    expected_generation = hashlib.sha256(
        "\n".join(("fixture-c", runtime["image"], redis["image"])).encode()
    ).hexdigest()
    assert settings["SIDECAR_DEPLOYMENT_GENERATION"] == expected_generation
    assert settings["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert all((directory / file).stat().st_mode & 0o777 == 0o600 for file in (
        "installation.key", "installation.json", "compose.json", "runtime.env", "runtime-signing.pem",
    ))
    pulls = [cmd[-1] for cmd in fake_gateway.docker if cmd[3:4] == ["pull"]]
    assert len(pulls) == 4 and all("@sha256:" in image for image in pulls)
    enrollments = [data for url, token, data in fake_gateway.requests if url.endswith("/redeem")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments} == {install["deployment_id"]}
    assert len({data["installation_key"] for data in enrollments}) == 1
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert fake_gateway.roots == [tmp_path, tmp_path, tmp_path]
    assert sum(cmd[-2:] == ["config", "--quiet"] for cmd in fake_gateway.docker) == 2
    output = capsys.readouterr().out
    assert fake_gateway.service not in output
    assert "assigned to your tenant" in output


def test_gateway_up_recovers_after_docker_activation_failure_without_rotating_identity(
    tmp_path, fake_gateway, capsys,
):
    fake_gateway.current["fail_compose_up"] = True
    with pytest.raises(SystemExit, match="Docker could not complete the Gateway command"):
        main(["--path", str(tmp_path), "gateway", "up"])

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    first_key = (directory / "installation.key").read_text()
    first_signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.token not in capsys.readouterr().out

    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == first_key
    assert (directory / "runtime-signing.pem").read_bytes() == first_signing_key
    first_runtime = (directory / "runtime.env").read_text()
    assert fake_gateway.token not in first_runtime

    working_bundle = {
        "runtime.env": first_runtime.encode(),
        "compose.json": (directory / "compose.json").read_bytes(),
    }
    fake_gateway.current.update(digest="c", fail_compose_up=True)
    with pytest.raises(SystemExit, match="Docker could not complete the Gateway command"):
        main(["--path", str(tmp_path), "gateway", "up"])
    assert (directory / "installation.key").read_text() == first_key
    assert (directory / "runtime-signing.pem").read_bytes() == first_signing_key
    assert {
        "runtime.env": (directory / "runtime.env").read_bytes(),
        "compose.json": (directory / "compose.json").read_bytes(),
    } == working_bundle
    assert fake_gateway.token not in capsys.readouterr().out

    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    upgraded = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert upgraded["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert upgraded["TENANT_ID"] == "fixture-tenant"
    assert (directory / "installation.key").read_text() == first_key
    assert (directory / "runtime-signing.pem").read_bytes() == first_signing_key
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert {data["deployment_id"] for data in enrollments} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments} == {first_key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert fake_gateway.token not in capsys.readouterr().out


def test_gateway_up_recovers_first_install_runtime_readiness_timeout_without_rotating_identity(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    runtime_checks = {"count": 0}

    def wait_for_runtime(state, seconds):
        runtime_checks["count"] += 1
        return runtime_checks["count"] > 1

    monkeypatch.setattr(gateway, "_wait_for_runtime", wait_for_runtime)

    with pytest.raises(SystemExit, match="runtime is still waiting"):
        main(["--path", str(tmp_path), "gateway", "up"])

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    first_key = (directory / "installation.key").read_text()
    first_signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.docker[-1][-1] == "down"
    assert fake_gateway.token not in capsys.readouterr().out

    fake_gateway.current["digest"] = "c"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == first_key
    assert (directory / "runtime-signing.pem").read_bytes() == first_signing_key
    runtime_text = (directory / "runtime.env").read_text()
    runtime = dict(line.split("=", 1) for line in runtime_text.splitlines())
    assert runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert fake_gateway.token not in runtime_text

    redeems = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(redeems) == 2
    assert {data["deployment_id"] for data in redeems + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in redeems + statuses} == {first_key}
    assert len({data["runtime_public_key_b64"] for data in redeems}) == 1
    assert "assigned to your tenant" in capsys.readouterr().out


def test_gateway_up_recovers_first_install_assignment_timeout_without_rotating_identity(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    assignment_checks = {"count": 0}

    def wait_for_assignment(*args, **kwargs):
        assignment_checks["count"] += 1
        return assignment_checks["count"] > 1

    monkeypatch.setattr(gateway, "_wait_for_assignment", wait_for_assignment)

    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "up"])

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    first_key = (directory / "installation.key").read_text()
    first_signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.docker[-1][-1] == "down"
    assert fake_gateway.token not in capsys.readouterr().out

    fake_gateway.current["digest"] = "c"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == first_key
    assert (directory / "runtime-signing.pem").read_bytes() == first_signing_key
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert fake_gateway.token not in (directory / "runtime.env").read_text()

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {first_key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert "assigned to your tenant" in capsys.readouterr().out


def test_provisional_browser_login_to_docker_requires_tenant_bound_signed_heartbeat(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    fake_gateway.current.update(heartbeat_from_compose=True, heartbeat_required=True)

    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    environment = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert fake_gateway.heartbeats
    good_heartbeat = dict(fake_gateway.heartbeats[-1])
    assert good_heartbeat["deployment_id"] == state["deployment_id"]
    assert good_heartbeat["state_deployment_id"] == state["deployment_id"]
    assert good_heartbeat["installation_key"] == (directory / "installation.key").read_text()
    assert good_heartbeat["tenant_id"] == "fixture-tenant"
    assert good_heartbeat["release_id"] == environment["AGENTICDOME_RELEASE_ID"]
    assert good_heartbeat["generation"] == environment["SIDECAR_DEPLOYMENT_GENERATION"]
    assert good_heartbeat["service_token"] == fake_gateway.service
    assert good_heartbeat["runtime_public_key_b64"] == environment["A2A_DECISION_PUBLIC_KEY_B64"]
    assert "fixture-login-only" not in (directory / "runtime.env").read_text()
    assert "fixture-login-only" not in capsys.readouterr().out

    fake_gateway.heartbeats[:] = [{**good_heartbeat, "tenant_id": "other-tenant"}]
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "status"])
    fake_gateway.heartbeats[:] = [{**good_heartbeat, "deployment_id": "other-installation"}]
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "status"])
    for bad_binding in (
        {"state_deployment_id": "other-installation"},
        {"installation_key": "other-installation-key"},
        {"release_id": "fixture-stale"},
        {"generation": "stale-generation"},
        {"service_token": "fixture-other-service-token"},
        {"runtime_public_key_b64": fixture_public_key_b64()},
    ):
        fake_gateway.heartbeats[:] = [{**good_heartbeat, **bad_binding}]
        with pytest.raises(SystemExit, match="signed assignment is pending"):
            main(["--path", str(tmp_path), "gateway", "status"])
    fake_gateway.heartbeats[:] = [good_heartbeat]
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0

    before = {path.name: path.read_bytes() for path in directory.iterdir()}
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0
    after = {path.name: path.read_bytes() for path in directory.iterdir()}
    assert before == after


def test_helm_prepares_pinned_values_and_separate_private_secrets(tmp_path, fake_gateway, capsys):
    args = ["--path", str(tmp_path), "gateway", "helm-prepare", "--namespace", "fixture-gateway"]
    assert main(args) == 0
    directory = tmp_path / ".agenticdome" / "gateway-kubernetes"
    values_file, secrets_file = (directory / name for name in ("gateway-values.json", "gateway-secrets.json"))
    initial_values = json.loads(values_file.read_text())
    assert initial_values["namespace"] == "fixture-gateway"
    assert initial_values["installation"]["tenant"] == "fixture-tenant"
    assert initial_values["installation"]["portal"] == "https://portal.example"
    assert re.fullmatch(r"[a-f0-9]{64}", initial_values["secretChecksum"])
    assert initial_values["sidecarImage"].endswith("a" * 64)
    assert initial_values["redisImage"].endswith("b" * 64)
    secrets = json.loads(secrets_file.read_text())["items"]
    runtime, redis = ({name: base64.b64decode(value).decode() for name, value in secret["data"].items()} for secret in secrets)
    assert all(secret["metadata"]["namespace"] == "fixture-gateway" for secret in secrets)
    assert runtime["SERVICE_SECRET"] == fake_gateway.service
    assert runtime["REDIS_HOST"] == f"redis://:{redis['REDISCLI_AUTH']}@agenticdome-gateway-redis:6379/0"
    assert base64.b64decode(runtime["A2A_DECISION_PRIVATE_KEY_B64"]) == (directory / "runtime-signing.pem").read_bytes()
    output = capsys.readouterr().out
    for private_value in (*runtime.values(), redis["REDISCLI_AUTH"], fake_gateway.token):
        assert private_value not in values_file.read_text()
        assert private_value not in output
    assert fake_gateway.token not in secrets_file.read_text()
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in (values_file, secrets_file))
    original_secrets = secrets_file.read_text()

    fake_gateway.current["digest"] = "c"
    assert main(args) == 0
    updated = json.loads(values_file.read_text())
    assert updated["installation"]["id"] == initial_values["installation"]["id"]
    assert updated["sidecarImage"].endswith("c" * 64)
    assert updated["secretChecksum"] == initial_values["secretChecksum"]
    assert secrets_file.read_text() == original_secrets
    assert fake_gateway.docker == []
    assert [url.rsplit("/", 1)[-1] for url, _, _ in fake_gateway.requests] == ["prepare", "redeem", "prepare", "redeem"]


def test_helm_refuses_switching_installation_namespace_or_method(tmp_path, fake_gateway):
    args = ["--path", str(tmp_path), "gateway"]
    directory = tmp_path / ".agenticdome" / "gateway-kubernetes"
    assert main(args + ["helm-prepare"]) == 0
    with pytest.raises(SystemExit, match="another Kubernetes namespace"):
        main(args + ["helm-prepare", "--namespace", "another-namespace"])
    with pytest.raises(SystemExit, match="different Gateway installation type"):
        main(args + ["up", "--directory", str(directory)])
    assert len(fake_gateway.requests) == 2
    assert fake_gateway.docker == []


def test_helm_prepare_login_failure_leaves_namespace_retry_clean(tmp_path, fake_gateway, monkeypatch):
    args = ["--path", str(tmp_path), "gateway", "helm-prepare"]
    directory = tmp_path / ".agenticdome" / "gateway-kubernetes"

    def missing_login(root, *, required_scope):
        assert root == tmp_path
        assert required_scope == "gateway:deploy"
        raise RuntimeError("missing approved deploy scope")

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        SCOPES=("gateway:deploy",), read_login_session=missing_login,
    ))

    with pytest.raises(SystemExit, match="Gateway deployment login"):
        main(args + ["--namespace", "failed-gateway"])

    assert fake_gateway.requests == []
    assert not (directory / "helm-namespace.txt").exists()
    assert not (directory / "gateway-values.json").exists()
    assert not (directory / "gateway-secrets.json").exists()

    def approved_login(root, *, required_scope):
        assert root == tmp_path
        assert required_scope == "gateway:deploy"
        return {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "access_token": fake_gateway.token,
        }

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        SCOPES=("gateway:deploy",), read_login_session=approved_login,
    ))

    assert main(args + ["--namespace", "recovered-gateway"]) == 0
    assert (directory / "helm-namespace.txt").read_text() == "recovered-gateway"
    values = json.loads((directory / "gateway-values.json").read_text())
    assert values["namespace"] == "recovered-gateway"
    assert values["installation"]["tenant"] == "fixture-tenant"
    with pytest.raises(SystemExit, match="another Kubernetes namespace"):
        main(args + ["--namespace", "another-gateway"])
    assert len(fake_gateway.requests) == 2
    assert fake_gateway.docker == []


def test_helm_prepare_rejects_wrong_tenant_receipt_and_recovers_original_login(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": fake_gateway.current.get("login_tenant", "fixture-tenant"),
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: session[key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    root_args = ["--path", str(tmp_path)]
    helm_args = [*root_args, "gateway", "helm-prepare", "--namespace", "fixture-gateway"]
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    fake_gateway.current["receipt_override"] = {"tenant_id": "other-tenant"}
    with pytest.raises(SystemExit, match="credentials bound to this Gateway installation"):
        main(helm_args)

    directory = tmp_path / ".agenticdome" / "gateway-kubernetes"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert (directory / "private-identity.json").exists()
    assert not (directory / "helm-namespace.txt").exists()
    assert not (directory / "gateway-values.json").exists()
    assert not (directory / "gateway-secrets.json").exists()

    fake_gateway.current["login_tenant"] = "other-tenant"
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    before_requests = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="belongs to another tenant or control plane"):
        main(helm_args)
    assert fake_gateway.requests == before_requests
    assert not (directory / "helm-namespace.txt").exists()
    assert not (directory / "gateway-values.json").exists()
    assert not (directory / "gateway-secrets.json").exists()

    fake_gateway.current["login_tenant"] = "fixture-tenant"
    fake_gateway.current.pop("receipt_override")
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    assert main(helm_args) == 0

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "helm-namespace.txt").read_text() == "fixture-gateway"
    values = json.loads((directory / "gateway-values.json").read_text())
    assert values["installation"]["id"] == state["deployment_id"]
    assert values["installation"]["tenant"] == "fixture-tenant"
    assert values["installation"]["portal"] == "https://portal.example"
    secrets = json.loads((directory / "gateway-secrets.json").read_text())["items"]
    runtime = {
        name: base64.b64decode(value).decode()
        for name, value in secrets[0]["data"].items()
    }
    assert runtime["SERVICE_SECRET"] == fake_gateway.service
    assert base64.b64decode(runtime["A2A_DECISION_PRIVATE_KEY_B64"]) == signing_key
    assert "fixture-login-only" not in "".join(path.read_text() for path in directory.iterdir() if path.is_file())

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert fake_gateway.docker == []


def test_helm_render_matches_prepared_release_and_secret_references(tmp_path, fake_gateway, platform_checkout):
    helm = os.environ.get("P11_HELM_BIN") or shutil.which("helm")
    chart = platform_checkout / "deploy/kubernetes/agenticdome-gateway"
    if not helm or not chart.is_dir():
        pytest.skip("local Helm binary and Gateway chart are required")
    import yaml

    assert main(["--path", str(tmp_path), "gateway", "helm-prepare"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway-kubernetes"
    values = directory / "gateway-values.json"
    lint_args = [str(chart), "-f", str(values), "--namespace", "agenticdome-gateway"]
    lint = subprocess.run([helm, "lint", *lint_args, "--strict"], capture_output=True, text=True)
    assert lint.returncode == 0, lint.stdout + lint.stderr
    command = [helm, "template", "agenticdome-gateway", *lint_args]
    output = subprocess.check_output(command, text=True)
    assert fake_gateway.service not in output
    assert (directory / "redis.key").read_text() not in output
    resources = [doc for doc in yaml.safe_load_all(output) if doc]
    assert all(doc["metadata"]["namespace"] == "agenticdome-gateway" for doc in resources)
    kinds = {doc["kind"] for doc in resources}
    assert kinds == {"ConfigMap", "Deployment", "Service", "StatefulSet", "NetworkPolicy"}
    config = next(doc["data"] for doc in resources if doc["kind"] == "ConfigMap")
    configuration = json.loads(values.read_text())
    expected_generation = hashlib.sha256("\n".join((
        configuration["installation"]["release"], configuration["sidecarImage"], configuration["redisImage"],
    )).encode()).hexdigest()
    assert config["SIDECAR_DEPLOYMENT_GENERATION"] == expected_generation
    deployment = next(doc["spec"] for doc in resources if doc["kind"] == "Deployment")
    assert deployment["replicas"] == 1 and deployment["strategy"]["type"] == "Recreate"
    pod = deployment["template"]["spec"]
    annotations = deployment["template"]["metadata"]["annotations"]
    assert annotations["checksum/secrets"] == configuration["secretChecksum"]
    assert fake_gateway.service not in annotations["checksum/secrets"]
    assert (directory / "redis.key").read_text() not in annotations["checksum/secrets"]
    assert pod["automountServiceAccountToken"] is False
    runtime, *workers = sorted(pod["containers"], key=lambda container: container["name"] != "gateway")
    assert {container["name"] for container in workers} == {"behavior", "identity", "telemetry"}
    assert runtime["readinessProbe"]["httpGet"]["path"] == "/health/readiness"
    for container in [runtime, *workers]:
        assert container["image"] == configuration["sidecarImage"]
        assert all(env["valueFrom"]["secretKeyRef"]["name"] == "agenticdome-gateway-runtime" for env in container["env"])
    assert "A2A_DECISION_PRIVATE_KEY_B64" in {env["name"] for env in runtime["env"]}
    assert all("A2A_DECISION_PRIVATE_KEY_B64" not in {env["name"] for env in worker["env"]} for worker in workers)
    redis = next(doc["spec"] for doc in resources if doc["kind"] == "StatefulSet")
    assert redis["template"]["spec"]["containers"][0]["image"] == configuration["redisImage"]
    assert len(redis["volumeClaimTemplates"]) == 1
    for extra in (["--namespace", "wrong-namespace"], ["--set-string", "sidecarImage=redis:latest"],
                  ["--set-string", f"sidecarImage=redis:latest@sha256:{'a' * 64}"],
                  ["--set-string", "serviceToken=fixture-token"]):
        rejected = subprocess.run([*command, *extra], text=True, capture_output=True)
        assert rejected.returncode != 0


def test_down_preserves_files_and_uses_only_installation_project(tmp_path, fake_gateway):
    root = tmp_path
    assert main(["--path", str(root), "gateway", "up"]) == 0
    directory = root / ".agenticdome" / "gateway"
    before = {path.name: path.read_bytes() for path in directory.iterdir()}
    assert main(["--path", str(root), "gateway", "down"]) == 0
    assert fake_gateway.docker[-1][-1] == "down"
    assert "--volumes" not in fake_gateway.docker[-1]
    assert {path.name: path.read_bytes() for path in directory.iterdir()} == before


def test_remote_docker_fails_before_provider_or_docker_calls(tmp_path, fake_gateway, monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "ssh://another-host")
    with pytest.raises(SystemExit, match="Select the local Docker context"):
        main(["--path", str(tmp_path), "gateway", "up"])
    assert fake_gateway.docker == fake_gateway.requests == []


@pytest.mark.parametrize("image", ["ghcr.io/fixture/sidecar:latest", "ghcr.io/fixture/sidecar:latest@sha256:" + "f" * 64])
def test_rejects_latest_without_pulling(tmp_path, fake_gateway, image):
    fake_gateway.current["image"] = image
    with pytest.raises(SystemExit, match="digest-pinned images"):
        main(["--path", str(tmp_path), "gateway", "up"])
    assert not any("pull" in cmd for cmd in fake_gateway.docker)


@pytest.mark.parametrize("signer", [
    "not-base64",
    base64.b64encode(b"-----BEGIN PUBLIC KEY-----\nOnlyAFixture\n-----END PUBLIC KEY-----").decode(),
])
def test_rejects_malformed_control_plane_signing_key_with_safe_error(tmp_path, fake_gateway, signer):
    fake_gateway.current["receipt_override"] = {"control_plane_public_key_b64": signer}
    with pytest.raises(SystemExit, match="credentials bound to this Gateway installation"):
        main(["--path", str(tmp_path), "gateway", "up"])
    directory = tmp_path / ".agenticdome" / "gateway"
    assert not (directory / "runtime.env").exists()
    assert not any(cmd[-5:] == ["up", "-d", "--no-build", "--pull", "never"] for cmd in fake_gateway.docker)


def test_oversized_prepare_response_fails_before_docker_pull_or_enrolment(tmp_path, fake_gateway, capsys):
    fake_gateway.current["oversized_prepare"] = True

    with pytest.raises(SystemExit, match="Gateway service did not respond"):
        main(["--path", str(tmp_path), "gateway", "up"])

    directory = tmp_path / ".agenticdome" / "gateway"
    assert (directory / "installation.json").exists()
    assert (directory / "installation.key").exists()
    assert (directory / "runtime-signing.pem").exists()
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.token not in capsys.readouterr().out
    assert not any(cmd[3:4] == ["pull"] for cmd in fake_gateway.docker)
    assert not any(cmd[-5:] == ["up", "-d", "--no-build", "--pull", "never"] for cmd in fake_gateway.docker)
    assert [url.rsplit("/", 1)[-1] for url, _, _ in fake_gateway.requests] == ["prepare"]


def test_rejects_receipt_that_reuses_browser_login_token(tmp_path, fake_gateway, capsys):
    login_token = "fixture-login-token_" * 2
    fake_gateway.current.update(login_token=login_token, receipt_override={"service_token": login_token})

    with pytest.raises(SystemExit, match="credentials bound to this Gateway installation"):
        main(["--path", str(tmp_path), "gateway", "up"])

    directory = tmp_path / ".agenticdome" / "gateway"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert login_token not in capsys.readouterr().out
    assert not any(cmd[-5:] == ["up", "-d", "--no-build", "--pull", "never"] for cmd in fake_gateway.docker)


def test_rejects_receipt_that_reuses_installation_key_for_runtime_token(tmp_path, fake_gateway, capsys):
    fake_gateway.current["service_token_from_installation_key"] = True

    with pytest.raises(SystemExit, match="credentials bound to this Gateway installation"):
        main(["--path", str(tmp_path), "gateway", "up"])

    directory = tmp_path / ".agenticdome" / "gateway"
    installation_key = (directory / "installation.key").read_text()
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert installation_key not in capsys.readouterr().out
    assert not any(cmd[-5:] == ["up", "-d", "--no-build", "--pull", "never"] for cmd in fake_gateway.docker)


def test_status_does_not_credit_another_runtime(tmp_path, fake_gateway):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    fake_gateway.current["reported_id"] = "other-installation"
    with pytest.raises(SystemExit, match="local Gateway is not ready"):
        main(["--path", str(tmp_path), "gateway", "status"])


def test_status_requires_current_signed_assignment(tmp_path, fake_gateway, capsys):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert "assigned to your tenant" in capsys.readouterr().out

    fake_gateway.current["status_override"] = {"state": "waiting"}
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "status"])

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert statuses[-1]["deployment_id"] == state["deployment_id"]
    assert statuses[-1]["installation_key"] == (directory / "installation.key").read_text()


def test_gateway_prove_runs_local_selftest_and_writes_proof(tmp_path, fake_gateway, capsys):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    proof = tmp_path / ".agenticdome" / "gateway-proof.json"
    assert main(["--path", str(tmp_path), "gateway", "prove", "--output", str(proof)]) == 0

    output = capsys.readouterr().out
    assert "Gateway decision path proven" in output
    assert "does not prove each customer route" in output
    written = json.loads(proof.read_text())
    assert written["proof"].count(".") == 2
    assert written["claims"]["route_id"] == "agenticdome.selftest"
    assert written["claims"]["upstream_requests_sent"] == 0
    assert written["claims"]["internal_echo_requests"] == 1
    assert [(item["name"], item["actual"]) for item in written["claims"]["decisions"]] == [
        ("selftest.allow", "ALLOWED"),
        ("selftest.block", "BLOCKED"),
    ]
    assert [item["decision_id"] for item in written["claims"]["decisions"]] == [
        gateway._selftest_decision_id("selftest.allow", written["claims"]),
        gateway._selftest_decision_id("selftest.block", written["claims"]),
    ]
    assert [item["retained_decision_id"] for item in written["claims"]["decisions"]] == ["selftest-allow", "selftest-block"]
    selftests = [item for item in fake_gateway.requests if "/gateway/v1/selftest/" in item[0]]
    assert len(selftests) == 1
    assert selftests[0][1] == fake_gateway.service
    assert fake_gateway.token not in proof.read_text()
    assert fake_gateway.service not in proof.read_text()


def test_gateway_prove_rejects_invalid_selftest_proof(tmp_path, fake_gateway):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    fake_gateway.current["selftest_invalid"] = True

    with pytest.raises(SystemExit, match="valid proof"):
        main(["--path", str(tmp_path), "gateway", "prove"])


@pytest.mark.parametrize("field,value", [
    ("selftest_issuer", "agenticdome-action-gateway-shadow"),
    ("selftest_audience", "agenticdome-shadow-control-plane"),
])
def test_gateway_prove_rejects_selftest_with_wrong_issuer_or_audience(tmp_path, fake_gateway, field, value):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    fake_gateway.current[field] = value
    proof = tmp_path / ".agenticdome" / "gateway-proof.json"

    with pytest.raises(SystemExit, match="valid proof"):
        main(["--path", str(tmp_path), "gateway", "prove", "--output", str(proof)])

    assert not proof.exists()


def test_gateway_prove_rejects_selftest_without_decision_evidence(tmp_path, fake_gateway):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    fake_gateway.current["selftest_missing_decision_id"] = True

    with pytest.raises(SystemExit, match="retained decision evidence"):
        main(["--path", str(tmp_path), "gateway", "prove"])


def test_gateway_prove_rejects_selftest_with_reused_retained_decision_evidence(tmp_path, fake_gateway):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    fake_gateway.current["selftest_reused_retained_decision_id"] = True

    with pytest.raises(SystemExit, match="reused retained decision evidence"):
        main(["--path", str(tmp_path), "gateway", "prove"])


@pytest.mark.parametrize("field,value", [
    ("selftest_missing_internal_echo_requests", True),
    ("selftest_internal_echo_requests", 0),
])
def test_gateway_prove_rejects_selftest_without_internal_echo_evidence(tmp_path, fake_gateway, field, value):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    fake_gateway.current[field] = value

    with pytest.raises(SystemExit, match="valid proof"):
        main(["--path", str(tmp_path), "gateway", "prove"])


def test_gateway_prove_rejects_unsigned_or_tampered_selftest_proof(tmp_path, fake_gateway):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    fake_gateway.current["selftest_tampered_proof"] = True

    with pytest.raises(SystemExit, match="signed by this runtime"):
        main(["--path", str(tmp_path), "gateway", "prove"])


def test_status_rejects_status_for_another_sidecar_and_gateway_up_recovers(tmp_path, fake_gateway):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()

    fake_gateway.current["status_sidecar_id"] = "gateway-00000000-0000-4000-8000-000000000000"
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "status"])

    fake_gateway.current["status_sidecar_id"] = f"gateway-{state['deployment_id']}"
    fake_gateway.current["digest"] = "c"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]

    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert {data["deployment_id"] for data in statuses + enrollments} == {state["deployment_id"]}
    assert {data["installation_key"] for data in statuses + enrollments} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


@pytest.mark.parametrize("override", [
    {"deployment_id": "other-installation"},
    {"tenant_id": "other-tenant"},
    {"release_id": "other-release"},
    {"deployment_generation": "stale-generation"},
])
def test_status_rejects_mismatched_assignment_and_gateway_up_recovers(tmp_path, fake_gateway, override):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()

    fake_gateway.current["status_override"] = override
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "status"])

    fake_gateway.current.pop("status_override")
    fake_gateway.current["digest"] = "d"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key

    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["AGENTICDOME_RELEASE_ID"] == "fixture-d"

    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert {data["deployment_id"] for data in statuses + enrollments} == {state["deployment_id"]}
    assert {data["installation_key"] for data in statuses + enrollments} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


@pytest.mark.parametrize("line", [
    "TENANT_ID=other-tenant",
    "CONTROL_PLANE_URL=https://other.example",
    "SIDECAR_RUNTIME_INSTANCE_ID=00000000-0000-4000-8000-000000000000",
])
def test_status_requires_local_bundle_to_match_login_tenant(tmp_path, fake_gateway, line):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()
    key_name = line.split("=", 1)[0]
    tampered = "\n".join(
        line if existing.startswith(key_name + "=") else existing
        for existing in runtime.splitlines()
    ) + "\n"
    (directory / "runtime.env").write_text(tampered)

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="configuration no longer matches this tenant"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]

    fake_gateway.current["digest"] = "c"
    assert main(argv) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]


@pytest.mark.parametrize("line", [
    "SIDECAR_ID=gateway-00000000-0000-4000-8000-000000000000",
    "CONTROL_PLANE_ID=invalid plane",
    "CONTROL_PLANE_PUBLIC_KEY_B64=" + base64.b64encode(b"not a public key").decode(),
    "AGENTICDOME_IMAGE_DIGEST=sha256:" + "0" * 64,
    "SERVICE_SECRET=fixture-login-only",
])
def test_status_requires_local_runtime_identity_to_match_installation(tmp_path, fake_gateway, line):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()
    key_name = line.split("=", 1)[0]
    tampered = "\n".join(
        line if existing.startswith(key_name + "=") else existing
        for existing in runtime.splitlines()
    ) + "\n"
    (directory / "runtime.env").write_text(tampered)

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="runtime identity no longer matches"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]

    fake_gateway.current["digest"] = "c"
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert repaired["SIDECAR_ID"] == f"gateway-{state['deployment_id']}"
    assert repaired["CONTROL_PLANE_ID"] == "fixture-plane"
    assert base64.b64decode(repaired["CONTROL_PLANE_PUBLIC_KEY_B64"]).startswith(b"-----BEGIN PUBLIC KEY-----")
    assert repaired["AGENTICDOME_IMAGE_DIGEST"] == "sha256:" + "c" * 64
    assert repaired["SERVICE_SECRET"] == fake_gateway.service
    assert fake_gateway.token != repaired["SERVICE_SECRET"] != key


@pytest.mark.parametrize("tamper", [
    lambda runtime: runtime + "TENANT_ID=other-tenant\n",
    lambda runtime: runtime + "not-a-valid-env-line\n",
])
def test_status_rejects_ambiguous_runtime_environment_and_gateway_up_recovers(
    tmp_path, fake_gateway, tamper,
):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    (directory / "runtime.env").write_text(tamper((directory / "runtime.env").read_text()))

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="runtime environment no longer matches"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]

    fake_gateway.current["digest"] = "c"
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert "not-a-valid-env-line" not in (directory / "runtime.env").read_text()
    assert "TENANT_ID=other-tenant" not in (directory / "runtime.env").read_text()

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_status_rejects_tampered_worker_image_and_gateway_up_recovers(tmp_path, fake_gateway):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()
    compose = json.loads((directory / "compose.json").read_text())
    compose["services"]["identity-worker"]["image"] = "ghcr.io/fixture/sidecar@sha256:" + "c" * 64
    (directory / "compose.json").write_text(json.dumps(compose) + "\n")

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="Docker bundle is missing or unreadable"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]

    fake_gateway.current["digest"] = "d"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = json.loads((directory / "compose.json").read_text())
    gateway_image = repaired["services"]["gateway"]["image"]
    assert gateway_image.endswith("d" * 64)
    assert all(
        repaired["services"][name]["image"] == gateway_image
        for name in ("behavior-worker", "identity-worker", "telemetry-worker")
    )
    assert (directory / "runtime.env").read_text() != runtime
    assert "fixture-login-only" not in (directory / "runtime.env").read_text()


@pytest.mark.parametrize("tamper", ["worker-command", "gateway-port", "worker-port", "redis-port", "redis-command"])
def test_status_rejects_tampered_compose_topology_and_gateway_up_recovers(tmp_path, fake_gateway, tamper):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    compose = json.loads((directory / "compose.json").read_text())

    if tamper == "worker-command":
        compose["services"]["telemetry-worker"]["command"] = ["python", "-m", "app.behavior_worker"]
    elif tamper == "gateway-port":
        compose["services"]["gateway"]["ports"] = ["0.0.0.0:8792:8000"]
    elif tamper == "worker-port":
        compose["services"]["identity-worker"]["ports"] = ["127.0.0.1:18080:8000"]
    elif tamper == "redis-port":
        compose["services"]["redis"]["ports"] = ["127.0.0.1:16379:6379"]
    else:
        compose["services"]["redis"]["command"] = ["redis-server"]
    (directory / "compose.json").write_text(json.dumps(compose) + "\n")

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="Docker bundle is missing or unreadable"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]

    fake_gateway.current["digest"] = "e"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = json.loads((directory / "compose.json").read_text())
    assert repaired["services"]["gateway"]["ports"] == ["127.0.0.1:8792:8000"]
    assert "ports" not in repaired["services"]["redis"]
    assert repaired["services"]["redis"]["command"] == ["redis-server", "--appendonly", "yes"]
    assert repaired["services"]["behavior-worker"]["command"] == ["python", "-m", "app.behavior_worker"]
    assert repaired["services"]["identity-worker"]["command"] == ["python", "-m", "app.identity_sync_worker"]
    assert repaired["services"]["telemetry-worker"]["command"] == ["python", "-m", "app.telemetry_worker"]
    assert all(
        "ports" not in repaired["services"][name]
        for name in ("behavior-worker", "identity-worker", "telemetry-worker")
    )


@pytest.mark.parametrize("tamper", [
    "extra-service", "extra-top-level-key", "gateway-privileged", "worker-network-mode", "redis-device",
])
def test_status_rejects_extra_compose_capabilities_and_gateway_up_recovers(tmp_path, fake_gateway, tamper):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    compose = json.loads((directory / "compose.json").read_text())

    if tamper == "extra-service":
        compose["services"]["debug-shell"] = {
            **compose["services"]["gateway"],
            "ports": ["127.0.0.1:18080:8000"],
        }
    elif tamper == "extra-top-level-key":
        compose["networks"] = {"default": {"driver": "bridge"}}
    elif tamper == "gateway-privileged":
        compose["services"]["gateway"]["privileged"] = True
    elif tamper == "worker-network-mode":
        compose["services"]["behavior-worker"]["network_mode"] = "host"
    else:
        compose["services"]["redis"]["devices"] = ["/dev/null:/dev/null"]
    (directory / "compose.json").write_text(json.dumps(compose) + "\n")

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="Docker bundle is missing or unreadable"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]

    fake_gateway.current["digest"] = "7"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = json.loads((directory / "compose.json").read_text())
    assert set(repaired) == {"services", "volumes"}
    assert set(repaired["services"]) == {"gateway", "redis", "behavior-worker", "identity-worker", "telemetry-worker"}
    assert "privileged" not in repaired["services"]["gateway"]
    assert "network_mode" not in repaired["services"]["behavior-worker"]
    assert "devices" not in repaired["services"]["redis"]


@pytest.mark.parametrize("tamper", [
    "gateway-env-file", "worker-env-file", "gateway-read-only", "worker-cap-drop", "redis-read-only", "redis-volume",
])
def test_status_rejects_tampered_compose_service_binding_and_gateway_up_recovers(tmp_path, fake_gateway, tamper):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    compose = json.loads((directory / "compose.json").read_text())

    if tamper == "gateway-env-file":
        compose["services"]["gateway"]["env_file"] = ["other.env"]
    elif tamper == "worker-env-file":
        compose["services"]["behavior-worker"]["env_file"] = ["other.env"]
    elif tamper == "gateway-read-only":
        compose["services"]["gateway"]["read_only"] = False
    elif tamper == "worker-cap-drop":
        compose["services"]["identity-worker"]["cap_drop"] = []
    elif tamper == "redis-read-only":
        compose["services"]["redis"]["read_only"] = False
    else:
        compose["services"]["redis"]["volumes"] = []
    (directory / "compose.json").write_text(json.dumps(compose) + "\n")

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="Docker bundle is missing or unreadable"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]

    fake_gateway.current["digest"] = "f"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = json.loads((directory / "compose.json").read_text())
    gateway_service = repaired["services"]["gateway"]
    runtime_services = [
        gateway_service,
        repaired["services"]["behavior-worker"],
        repaired["services"]["identity-worker"],
        repaired["services"]["telemetry-worker"],
    ]
    assert all(service["env_file"] == ["runtime.env"] for service in runtime_services)
    assert all(service["read_only"] is True for service in runtime_services)
    assert all(service["cap_drop"] == ["ALL"] for service in runtime_services)
    assert repaired["services"]["redis"]["read_only"] is True
    assert repaired["services"]["redis"]["volumes"] == ["runtime-data:/data"]


@pytest.mark.parametrize("tamper", [
    "gateway-tmpfs", "worker-depends-on", "gateway-healthcheck", "redis-healthcheck", "top-level-volume",
])
def test_status_rejects_tampered_compose_readiness_and_gateway_up_recovers(tmp_path, fake_gateway, tamper):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    compose = json.loads((directory / "compose.json").read_text())

    if tamper == "gateway-tmpfs":
        compose["services"]["gateway"]["tmpfs"] = ["/tmp:rw,nosuid,nodev,size=256m,mode=1777"]
    elif tamper == "worker-depends-on":
        compose["services"]["telemetry-worker"]["depends_on"] = {}
    elif tamper == "gateway-healthcheck":
        compose["services"]["gateway"]["healthcheck"]["retries"] = 1
    elif tamper == "redis-healthcheck":
        compose["services"]["redis"]["healthcheck"]["test"] = ["CMD", "true"]
    else:
        compose["volumes"] = {}
    (directory / "compose.json").write_text(json.dumps(compose) + "\n")

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="Docker bundle is missing or unreadable"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]

    fake_gateway.current["digest"] = "f"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = json.loads((directory / "compose.json").read_text())
    runtime_services = [
        repaired["services"]["gateway"],
        repaired["services"]["behavior-worker"],
        repaired["services"]["identity-worker"],
        repaired["services"]["telemetry-worker"],
    ]
    expected_tmpfs = [
        "/tmp:rw,nosuid,nodev,size=256m,mode=1777",
        "/keys:rw,nosuid,nodev,size=1m,mode=0700,uid=10001,gid=10001",
    ]
    assert all(service["tmpfs"] == expected_tmpfs for service in runtime_services)
    assert all(
        service["depends_on"] == {"redis": {"condition": "service_healthy"}}
        for service in runtime_services
    )
    assert repaired["services"]["gateway"]["healthcheck"]["retries"] == 6
    assert repaired["services"]["redis"]["healthcheck"]["test"] == ["CMD", "redis-cli", "ping"]
    assert repaired["volumes"] == {"runtime-data": {}}


@pytest.mark.parametrize("command", ["up", "status"])
def test_installation_key_must_not_reuse_browser_login_token(tmp_path, fake_gateway, command):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    login_token = "fixture-login-token_" * 2
    fake_gateway.current["login_token"] = login_token
    (directory / "installation.key").write_text(login_token)

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="installation key is invalid"):
        main(["--path", str(tmp_path), "gateway", command])

    assert fake_gateway.requests[len(before):] == (
        [("http://127.0.0.1:8792/health/readiness", "", None)] if command == "status" else []
    )
    assert (directory / "installation.key").read_text() == login_token


def test_status_rejects_runtime_service_secret_replaced_by_browser_login_token(tmp_path, fake_gateway):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    login_token = "fixture-login-token_" * 2
    fake_gateway.current["login_token"] = login_token
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    runtime["SERVICE_SECRET"] = login_token
    (directory / "runtime.env").write_text("".join(f"{key}={value}\n" for key, value in runtime.items()))

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="runtime identity no longer matches"):
        main(["--path", str(tmp_path), "gateway", "status"])

    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]
    assert (directory / "runtime.env").read_text().count(login_token) == 1


def test_status_rejects_runtime_service_secret_replaced_by_installation_key_and_up_repairs(
    tmp_path, fake_gateway,
):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    runtime["SERVICE_SECRET"] = key
    (directory / "runtime.env").write_text("".join(f"{name}={value}\n" for name, value in runtime.items()))

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="runtime identity no longer matches"):
        main(["--path", str(tmp_path), "gateway", "status"])

    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]
    assert (directory / "runtime.env").read_text().count(key) == 1

    fake_gateway.current["digest"] = "d"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-d"
    assert repaired["SERVICE_SECRET"] == fake_gateway.service
    assert repaired["SERVICE_SECRET"] != key

    new_requests = fake_gateway.requests[len(before):]
    assert [url.rsplit("/", 1)[-1] for url, _, _ in new_requests] == [
        "readiness", "prepare", "redeem", "readiness", "status", "readiness", "status",
    ]
    enrollments = [data for url, _, data in new_requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in new_requests if url.endswith("/status")]
    assert len(enrollments) == 1
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert enrollments[0]["runtime_public_key_b64"] == repaired["A2A_DECISION_PUBLIC_KEY_B64"]


def test_down_refuses_runtime_service_secret_replaced_by_installation_key_and_up_repairs(
    tmp_path, fake_gateway,
):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    runtime["SERVICE_SECRET"] = key
    (directory / "runtime.env").write_text("".join(f"{name}={value}\n" for name, value in runtime.items()))

    docker_before = list(fake_gateway.docker)
    with pytest.raises(SystemExit, match="runtime identity no longer matches"):
        main(["--path", str(tmp_path), "gateway", "down"])

    assert fake_gateway.docker[len(docker_before):] == [
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
    ]
    assert not any(command[-1:] == ["down"] for command in fake_gateway.docker[len(docker_before):])
    assert (directory / "runtime.env").read_text().count(key) == 1

    fake_gateway.current["digest"] = "c"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert repaired["SERVICE_SECRET"] == fake_gateway.service
    assert repaired["SERVICE_SECRET"] != key

    recovered_files = {path.name: path.read_bytes() for path in directory.iterdir()}
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0
    assert fake_gateway.docker[-1][-1] == "down"
    assert {path.name: path.read_bytes() for path in directory.iterdir()} == recovered_files


def test_gateway_up_repairs_runtime_service_secret_replaced_by_current_browser_login_token(
    tmp_path, fake_gateway,
):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    login_token = "fixture-login-token_" * 2
    fake_gateway.current.update(login_token=login_token, digest="c")
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    runtime["SERVICE_SECRET"] = login_token
    (directory / "runtime.env").write_text("".join(f"{key}={value}\n" for key, value in runtime.items()))

    before = list(fake_gateway.requests)
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert repaired["SERVICE_SECRET"] == fake_gateway.service
    assert repaired["SERVICE_SECRET"] != login_token
    assert login_token not in (directory / "runtime.env").read_text()

    new_requests = fake_gateway.requests[len(before):]
    assert [url.rsplit("/", 1)[-1] for url, _, _ in new_requests] == [
        "prepare", "redeem", "readiness", "status", "readiness", "status",
    ]
    enrollments = [data for url, _, data in new_requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in new_requests if url.endswith("/status")]
    assert len(enrollments) == 1
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert enrollments[0]["runtime_public_key_b64"] == repaired["A2A_DECISION_PUBLIC_KEY_B64"]


@pytest.mark.parametrize(("file", "message"), [
    ("installation.key", "Restore the private installation\\.key file"),
    ("runtime-signing.pem", "Restore runtime-signing\\.pem"),
])
def test_gateway_up_reports_unreadable_private_identity_without_control_plane_side_effects(
    tmp_path, fake_gateway, file, message,
):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    requests_before = list(fake_gateway.requests)
    docker_before = list(fake_gateway.docker)
    original = (directory / file).read_bytes()
    target = tmp_path / f"external-{file}"
    target.write_bytes(original)
    (directory / file).unlink()
    (directory / file).symlink_to(target)

    with pytest.raises(SystemExit, match=message):
        main(["--path", str(tmp_path), "gateway", "up"])

    assert fake_gateway.requests == requests_before
    new_docker = fake_gateway.docker[len(docker_before):]
    assert len(new_docker) == 3
    assert new_docker[0][1:3] == ["context", "inspect"]
    assert new_docker[1][3:4] == ["version"]
    assert new_docker[2][3:5] == ["compose", "version"]
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / file).is_symlink()


@pytest.mark.parametrize("file", ["installation.key", "runtime-signing.pem"])
def test_gateway_up_rejects_shared_private_identity_file_before_control_plane_or_compose(
    tmp_path, fake_gateway, file,
):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    requests_before = list(fake_gateway.requests)
    docker_before = list(fake_gateway.docker)
    original = (directory / file).read_bytes()
    os.chmod(directory / file, 0o640)
    fake_gateway.current["digest"] = "c"

    with pytest.raises(SystemExit, match="not private.*mode 0600"):
        main(["--path", str(tmp_path), "gateway", "up"])

    assert fake_gateway.requests == requests_before
    new_docker = fake_gateway.docker[len(docker_before):]
    assert len(new_docker) == 3
    assert new_docker[0][1:3] == ["context", "inspect"]
    assert new_docker[1][3:4] == ["version"]
    assert new_docker[2][3:5] == ["compose", "version"]
    assert not any(command[3:4] == ["pull"] for command in new_docker)
    assert not any(command[-5:] == ["up", "-d", "--no-build", "--pull", "never"] for command in new_docker)
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / file).read_bytes() == original
    assert (directory / file).stat().st_mode & 0o777 == 0o640


def test_gateway_up_recovers_interrupted_first_install_after_tenant_binding_without_rotating_later(
    tmp_path, fake_gateway, capsys,
):
    directory = tmp_path / ".agenticdome" / "gateway"
    directory.mkdir(parents=True, mode=0o700)
    state = {"deployment_id": "00000000-0000-4000-8000-000000000123", "port": 8792}
    state.update(portal="https://portal.example", tenant_id="fixture-tenant")
    (directory / "installation.json").write_text(json.dumps(state) + "\n")
    (directory / "installation.json").chmod(0o600)

    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0

    installation_key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert json.loads((directory / "installation.json").read_text()) == state
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["SERVICE_SECRET"] == fake_gateway.service
    assert runtime["SERVICE_SECRET"] != fake_gateway.token != installation_key
    assert base64.b64decode(runtime["A2A_DECISION_PRIVATE_KEY_B64"]) == signing_key
    assert "assigned to your tenant" in capsys.readouterr().out

    fake_gateway.current["digest"] = "c"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert (directory / "installation.key").read_text() == installation_key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {installation_key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert fake_gateway.token not in (directory / "runtime.env").read_text()


def test_status_reports_revoked_assignment(tmp_path, fake_gateway):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    fake_gateway.current["status"] = "revoked"
    with pytest.raises(SystemExit, match="installation was revoked"):
        main(["--path", str(tmp_path), "gateway", "status"])


@pytest.mark.parametrize("override", [
    {"sidecar_id": "gateway-00000000-0000-4000-8000-000000000000"},
    {"release_id": "other-release"},
    {"deployment_generation": "stale-generation"},
])
def test_status_does_not_trust_mismatched_revoked_assignment(tmp_path, fake_gateway, capsys, override):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()
    compose = (directory / "compose.json").read_text()

    fake_gateway.current.update(status="revoked", status_override=override)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "status"])

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_text() == runtime
    assert (directory / "compose.json").read_text() == compose
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert statuses[-1]["deployment_id"] == state["deployment_id"]
    assert statuses[-1]["installation_key"] == key
    captured = capsys.readouterr()
    assert "installation was revoked" not in captured.err
    assert key not in captured.err
    assert fake_gateway.token not in captured.err


def test_status_reports_revoked_assignment_when_runtime_is_not_ready(tmp_path, fake_gateway):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()

    fake_gateway.current.update(ready=False, status="revoked")
    with pytest.raises(SystemExit, match="installation was revoked"):
        main(["--path", str(tmp_path), "gateway", "status"])

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert statuses[-1]["deployment_id"] == state["deployment_id"]
    assert statuses[-1]["installation_key"] == key


@pytest.mark.parametrize("override", [
    {"sidecar_id": "gateway-00000000-0000-4000-8000-000000000000"},
    {"release_id": "other-release"},
    {"deployment_generation": "stale-generation"},
])
def test_not_ready_status_does_not_trust_mismatched_revoked_assignment(
    tmp_path, fake_gateway, capsys, override,
):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()
    compose = (directory / "compose.json").read_text()

    fake_gateway.current.update(ready=False, status="revoked", status_override=override)
    with pytest.raises(SystemExit, match="local Gateway is not ready"):
        main(["--path", str(tmp_path), "gateway", "status"])

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_text() == runtime
    assert (directory / "compose.json").read_text() == compose
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert statuses[-1]["deployment_id"] == state["deployment_id"]
    assert statuses[-1]["installation_key"] == key
    captured = capsys.readouterr()
    assert "installation was revoked" not in captured.err
    assert key not in captured.err
    assert fake_gateway.token not in captured.err


def test_status_reports_revoked_conflict_when_runtime_is_not_ready(tmp_path, fake_gateway, capsys):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()
    compose = (directory / "compose.json").read_text()

    fake_gateway.current.update(
        ready=False,
        status_http_error={"code": 409, "message": "This Gateway installation has been revoked."},
    )
    with pytest.raises(SystemExit, match="installation was revoked"):
        main(["--path", str(tmp_path), "gateway", "status"])

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_text() == runtime
    assert (directory / "compose.json").read_text() == compose
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert statuses[-1]["deployment_id"] == state["deployment_id"]
    assert statuses[-1]["installation_key"] == key
    captured = capsys.readouterr()
    assert key not in captured.err
    assert fake_gateway.token not in captured.err


def test_status_does_not_trust_local_readiness_revoked_conflict(tmp_path, fake_gateway, capsys):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()
    compose = (directory / "compose.json").read_text()
    before = list(fake_gateway.requests)

    fake_gateway.current.update(
        health_http_error={"code": 409, "message": "This Gateway installation has been revoked."},
    )
    with pytest.raises(SystemExit, match="local Gateway is not ready"):
        main(["--path", str(tmp_path), "gateway", "status"])

    statuses = [data for url, _, data in fake_gateway.requests[len(before):] if url.endswith("/status")]
    assert statuses[-1]["deployment_id"] == state["deployment_id"]
    assert statuses[-1]["installation_key"] == key
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_text() == runtime
    assert (directory / "compose.json").read_text() == compose
    captured = capsys.readouterr()
    assert "installation was revoked" not in captured.err
    assert key not in captured.err
    assert fake_gateway.token not in captured.err


@pytest.mark.parametrize("override", [
    {"deployment_id": "00000000-0000-4000-8000-000000000999"},
    {"tenant_id": "other-tenant"},
])
def test_not_ready_status_ignores_untrusted_revoked_assignment(
    tmp_path, fake_gateway, capsys, override,
):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()
    compose = (directory / "compose.json").read_text()

    fake_gateway.current.update(
        ready=False,
        status="revoked",
        status_override=override,
    )
    with pytest.raises(SystemExit, match="local Gateway is not ready"):
        main(["--path", str(tmp_path), "gateway", "status"])

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_text() == runtime
    assert (directory / "compose.json").read_text() == compose
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert statuses[-1]["deployment_id"] == state["deployment_id"]
    assert statuses[-1]["installation_key"] == key
    captured = capsys.readouterr()
    assert "installation was revoked" not in captured.err
    assert key not in captured.err
    assert fake_gateway.token not in captured.err


def test_gateway_up_stops_instead_of_restarting_after_revoked_assignment(tmp_path, fake_gateway):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()
    compose = (directory / "compose.json").read_text()

    fake_gateway.current.update(digest="c", status="revoked")
    with pytest.raises(SystemExit, match="installation was revoked"):
        main(["--path", str(tmp_path), "gateway", "up"])

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_text() == runtime
    assert (directory / "compose.json").read_text() == compose
    compose_up = [cmd for cmd in fake_gateway.docker if cmd[-5:] == ["up", "-d", "--no-build", "--pull", "never"]]
    compose_down = [cmd for cmd in fake_gateway.docker if cmd[-1:] == ["down"]]
    assert len(compose_up) == 2
    assert len(compose_down) == 1
    assert fake_gateway.docker[-1][-1] == "down"


def test_gateway_up_restores_previous_bundle_after_revoked_status_conflict(tmp_path, fake_gateway, capsys):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()
    compose = (directory / "compose.json").read_text()

    fake_gateway.current.update(
        digest="c",
        status_http_error={"code": 409, "message": "This Gateway installation has been revoked."},
    )
    with pytest.raises(SystemExit, match="installation was revoked"):
        main(["--path", str(tmp_path), "gateway", "up"])

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_text() == runtime
    assert (directory / "compose.json").read_text() == compose
    compose_up = [cmd for cmd in fake_gateway.docker if cmd[-5:] == ["up", "-d", "--no-build", "--pull", "never"]]
    compose_down = [cmd for cmd in fake_gateway.docker if cmd[-1:] == ["down"]]
    assert len(compose_up) == 2
    assert len(compose_down) == 1
    assert fake_gateway.docker[-1][-1] == "down"
    captured = capsys.readouterr()
    assert key not in captured.err
    assert fake_gateway.token not in captured.err


def test_gateway_up_reports_revoked_prepare_and_preserves_previous_bundle(tmp_path, fake_gateway, capsys):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()
    compose = (directory / "compose.json").read_text()

    fake_gateway.current.update(
        digest="c",
        prepare_http_error={"code": 409, "message": "This Gateway installation has been revoked."},
    )
    with pytest.raises(SystemExit, match="installation was revoked"):
        main(["--path", str(tmp_path), "gateway", "up"])

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_text() == runtime
    assert (directory / "compose.json").read_text() == compose
    compose_up = [cmd for cmd in fake_gateway.docker if cmd[-5:] == ["up", "-d", "--no-build", "--pull", "never"]]
    compose_down = [cmd for cmd in fake_gateway.docker if cmd[-1:] == ["down"]]
    assert len(compose_up) == 1
    assert len(compose_down) == 1
    assert key not in capsys.readouterr().err


@pytest.mark.parametrize("message", [
    "This Gateway installation is not revoked; retry later.",
    "This Gateway installation has not been revoked; retry later.",
    "No revoked Gateway installation was found for this tenant.",
])
def test_gateway_up_does_not_treat_negated_prepare_message_as_revocation(
    tmp_path, fake_gateway, capsys, message,
):
    fake_gateway.current["prepare_http_error"] = {"code": 409, "message": message}

    with pytest.raises(SystemExit, match="Gateway service could not complete"):
        main(["--path", str(tmp_path), "gateway", "up"])

    directory = tmp_path / ".agenticdome" / "gateway"
    assert (directory / "installation.json").exists()
    assert (directory / "installation.key").exists()
    assert (directory / "runtime-signing.pem").exists()
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert "installation was revoked" not in capsys.readouterr().err
    assert not any(cmd[-1:] == ["down"] for cmd in fake_gateway.docker)
    assert not any(cmd[-5:] == ["up", "-d", "--no-build", "--pull", "never"] for cmd in fake_gateway.docker)


def test_gateway_up_stops_when_revoked_status_has_no_sidecar_id(tmp_path, fake_gateway):
    fake_gateway.current["status_override"] = {"state": "revoked", "sidecar_id": None}
    with pytest.raises(SystemExit, match="installation was revoked"):
        main(["--path", str(tmp_path), "gateway", "up"])

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert (directory / "installation.key").exists()
    assert (directory / "runtime-signing.pem").exists()
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.docker[-1][-1] == "down"


def test_failed_first_run_without_signed_assignment_removes_candidate_bundle(tmp_path, fake_gateway, monkeypatch):
    clock = iter([0, 0, 121])
    monkeypatch.setattr(gateway.time, "monotonic", lambda: next(clock, 121))
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    fake_gateway.current["status"] = "waiting"

    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "up"])

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert (directory / "installation.key").exists()
    assert (directory / "runtime-signing.pem").exists()
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.docker[-1][-1] == "down"

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 1
    assert len(statuses) == 1
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {
        (directory / "installation.key").read_text()
    }

    fake_gateway.current.update(status="healthy", digest="c")
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"


def test_status_rejects_wrong_release_and_gateway_up_recovers(tmp_path, fake_gateway):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()

    fake_gateway.current["status_override"] = {"release_id": "fixture-other"}
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "status"])

    fake_gateway.current.pop("status_override")
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_text() == runtime


def test_status_rejects_wrong_deployment_generation_and_gateway_up_recovers(tmp_path, fake_gateway):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()

    fake_gateway.current["status_generation"] = "stale-generation"
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "status"])

    fake_gateway.current.pop("status_generation")
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_text() == runtime


def test_status_rejects_mismatched_runtime_signing_key_and_gateway_up_recovers(tmp_path, fake_gateway):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()
    tampered = "\n".join(
        "A2A_DECISION_PUBLIC_KEY_B64=" + base64.b64encode(
            b"-----BEGIN PUBLIC KEY-----\nOtherFixture\n-----END PUBLIC KEY-----"
        ).decode()
        if line.startswith("A2A_DECISION_PUBLIC_KEY_B64=") else line
        for line in runtime.splitlines()
    ) + "\n"
    (directory / "runtime.env").write_text(tampered)

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="runtime signing key no longer matches"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]

    fake_gateway.current["digest"] = "c"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert base64.b64decode(repaired["A2A_DECISION_PRIVATE_KEY_B64"]) == signing_key
    assert len({data["runtime_public_key_b64"] for url, _, data in fake_gateway.requests if url.endswith("/redeem")}) == 1


def test_failed_upgrade_restores_and_restarts_previous_bundle(tmp_path, fake_gateway, capsys):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()
    compose = (directory / "compose.json").read_text()

    fake_gateway.current.update(digest="c", fail_compose_up=True)
    with pytest.raises(SystemExit, match="Docker could not complete the Gateway command"):
        main(["--path", str(tmp_path), "gateway", "up"])

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_text() == runtime
    assert (directory / "compose.json").read_text() == compose
    assert fake_gateway.token not in capsys.readouterr().out
    assert fake_gateway.service not in (directory / "compose.json").read_text()

    compose_up = [cmd for cmd in fake_gateway.docker if cmd[-5:] == ["up", "-d", "--no-build", "--pull", "never"]]
    assert len(compose_up) == 3
    assert compose_up[-1][compose_up[-1].index("--project-directory") + 1] == str(directory)
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_bad_signed_heartbeat_during_gateway_up_removes_candidate_bundle_and_retries(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    clock = iter([0, 0, 121])
    monkeypatch.setattr(gateway.time, "monotonic", lambda: next(clock, 121))
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    fake_gateway.current.update(
        heartbeat_from_compose=True,
        heartbeat_required=True,
        heartbeat_tenant="other-tenant",
    )

    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "up"])

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    installation_key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.heartbeats[-1]["tenant_id"] == "other-tenant"
    assert fake_gateway.docker[-1][-1] == "down"
    assert fake_gateway.token not in capsys.readouterr().out

    fake_gateway.current.pop("heartbeat_tenant")
    fake_gateway.current["digest"] = "c"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0

    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert (directory / "installation.key").read_text() == installation_key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert fake_gateway.heartbeats[-1]["tenant_id"] == "fixture-tenant"
    assert fake_gateway.heartbeats[-1]["deployment_id"] == state["deployment_id"]
    assert fake_gateway.heartbeats[-1]["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {installation_key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert fake_gateway.token not in (directory / "runtime.env").read_text()


def test_failed_upgrade_readiness_timeout_restores_previous_signed_bundle(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    previous = {name: (directory / name).read_bytes() for name in ("compose.json", "runtime.env")}

    fake_gateway.current.update(digest="c", ready=False)
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 121)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="runtime is still waiting for readiness"):
        main(["--path", str(tmp_path), "gateway", "up"])

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert all((directory / name).read_bytes() == content for name, content in previous.items())
    restored = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert restored["TENANT_ID"] == "fixture-tenant"
    assert restored["CONTROL_PLANE_URL"] == "https://portal.example"
    assert restored["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert restored["AGENTICDOME_RELEASE_ID"] == "fixture-a"
    assert fake_gateway.token not in capsys.readouterr().out
    compose_up = [cmd for cmd in fake_gateway.docker if cmd[-5:] == ["up", "-d", "--no-build", "--pull", "never"]]
    assert len(compose_up) == 3

    fake_gateway.current.update(ready=True, digest="d")
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-d"
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 3
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_failed_upgrade_signed_assignment_mismatch_restores_previous_bundle(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    fake_gateway.current.update(heartbeat_from_compose=True, heartbeat_required=True)
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    previous = {name: (directory / name).read_bytes() for name in ("compose.json", "runtime.env")}
    previous_public = dict(
        line.split("=", 1) for line in previous["runtime.env"].decode().splitlines()
    )["A2A_DECISION_PUBLIC_KEY_B64"]

    fake_gateway.current.update(digest="c", heartbeat_tenant="other-tenant")
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 0, 121)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "up"])

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert all((directory / name).read_bytes() == content for name, content in previous.items())
    restored = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert restored["TENANT_ID"] == "fixture-tenant"
    assert restored["CONTROL_PLANE_URL"] == "https://portal.example"
    assert restored["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert restored["AGENTICDOME_RELEASE_ID"] == "fixture-a"
    assert restored["A2A_DECISION_PUBLIC_KEY_B64"] == previous_public
    assert fake_gateway.token not in capsys.readouterr().out
    assert fake_gateway.service not in (directory / "compose.json").read_text()
    compose_up = [cmd for cmd in fake_gateway.docker if cmd[-5:] == ["up", "-d", "--no-build", "--pull", "never"]]
    compose_down = [cmd for cmd in fake_gateway.docker if cmd[-1:] == ["down"]]
    assert len(compose_up) == 3
    assert len(compose_down) == 0
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1

    fake_gateway.current.pop("heartbeat_tenant")
    fake_gateway.current.update(digest="d")
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-d"
    assert repaired["A2A_DECISION_PUBLIC_KEY_B64"] == previous_public


def test_failed_first_run_removes_candidate_bundle_and_recovers(tmp_path, fake_gateway, capsys):
    fake_gateway.current["fail_compose_up"] = True

    with pytest.raises(SystemExit, match="Docker could not complete the Gateway command"):
        main(["--path", str(tmp_path), "gateway", "up"])

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.token not in capsys.readouterr().out

    fake_gateway.current["digest"] = "c"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert "assigned to your tenant" in capsys.readouterr().out

    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["SERVICE_SECRET"] == fake_gateway.service
    assert fake_gateway.token not in (directory / "runtime.env").read_text()
    assert fake_gateway.service not in (directory / "compose.json").read_text()

    compose_up = [cmd for cmd in fake_gateway.docker if cmd[-5:] == ["up", "-d", "--no-build", "--pull", "never"]]
    assert len(compose_up) == 2
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_failed_first_run_keeps_tenant_binding_before_retry(tmp_path, fake_gateway, capsys):
    fake_gateway.current["fail_compose_up"] = True

    with pytest.raises(SystemExit, match="Docker could not complete the Gateway command"):
        main(["--path", str(tmp_path), "gateway", "up"])

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.token not in capsys.readouterr().out

    fake_gateway.current["tenant"] = "other-tenant"
    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="belongs to another tenant or control plane"):
        main(["--path", str(tmp_path), "gateway", "up"])
    assert fake_gateway.requests == before

    fake_gateway.current["tenant"] = "fixture-tenant"
    fake_gateway.current["digest"] = "c"
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key

    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert runtime["SERVICE_SECRET"] == fake_gateway.service
    assert fake_gateway.token not in (directory / "runtime.env").read_text()
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_rejects_symlink_state_file_without_contacting_portal(tmp_path, fake_gateway):
    state_dir = tmp_path / "gateway"
    state_dir.mkdir(mode=0o700)
    target = tmp_path / "external"
    target.write_text("{}")
    (state_dir / "installation.json").symlink_to(target)
    with pytest.raises(gateway.GatewayError, match="could not be loaded"):
        gateway.run_gateway(tmp_path, Namespace(gateway_command="up", directory=state_dir, port=None))
    assert not fake_gateway.requests


@pytest.mark.parametrize("record", [
    "{not-json",
    json.dumps({"deployment_id": "not-a-uuid", "port": 8792}),
    json.dumps({"deployment_id": "00000000-0000-4000-8000-000000000000", "port": 8792, "extra": "nope"}),
    json.dumps({"deployment_id": "00000000-0000-4000-8000-000000000000", "port": 8792, "portal": "https://portal.example"}),
])
def test_invalid_installation_record_fails_before_portal_or_docker_side_effects(tmp_path, fake_gateway, record):
    directory = tmp_path / ".agenticdome" / "gateway"
    directory.mkdir(mode=0o700, parents=True)
    path = directory / "installation.json"
    path.write_text(record)
    path.chmod(0o600)

    with pytest.raises(SystemExit, match="Restore the original installation\\.json"):
        main(["--path", str(tmp_path), "gateway", "up"])

    assert fake_gateway.requests == []
    assert fake_gateway.docker == []
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()


@pytest.mark.parametrize("changed", [{"tenant": "other-tenant"}, {"portal": "https://other.example"}])
def test_bound_installation_does_not_send_its_key_to_a_different_login(tmp_path, fake_gateway, changed):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    fake_gateway.current.update(changed)
    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="belongs to another tenant or control plane"):
        main(["--path", str(tmp_path), "gateway", "up"])
    assert fake_gateway.requests == before


def test_legacy_bundle_keeps_its_installation_binding(tmp_path, fake_gateway):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    path = tmp_path / ".agenticdome" / "gateway" / "installation.json"
    state = json.loads(path.read_text())
    path.write_text(json.dumps({name: state[name] for name in ("deployment_id", "port")}))
    fake_gateway.current["tenant"] = "other-tenant"
    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="belongs to another tenant or control plane"):
        main(["--path", str(tmp_path), "gateway", "up"])
    assert fake_gateway.requests == before
    del fake_gateway.current["tenant"]
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert json.loads(path.read_text()) == state


def test_dispatcher_preserves_login_and_gateway_commands(tmp_path, fake_gateway, monkeypatch):
    calls = []

    def run_login(root, args):
        calls.append((root, args.scope))
        return {"tenant_id": "fixture-tenant", "scopes": [args.scope]}

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        SCOPES=("gateway:deploy", "workload:login"), LoginError=RuntimeError,
        run_login=run_login, read_login_session=sys.modules["agenticdome_sdk.login"].read_login_session,
    ))

    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert calls == [(tmp_path, "gateway:deploy")]
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert fake_gateway.roots[-1] == tmp_path


@pytest.mark.parametrize("removed", ["TENANT_ID", "CONTROL_PLANE_URL"])
def test_legacy_bundle_with_partial_binding_fails_before_prepare(tmp_path, fake_gateway, removed):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    path = directory / "installation.json"
    state = json.loads(path.read_text())
    path.write_text(json.dumps({name: state[name] for name in ("deployment_id", "port")}))
    runtime = [
        line for line in (directory / "runtime.env").read_text().splitlines()
        if not line.startswith(removed + "=")
    ]
    (directory / "runtime.env").write_text("\n".join(runtime) + "\n")

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="missing its tenant binding"):
        main(["--path", str(tmp_path), "gateway", "up"])
    assert fake_gateway.requests == before


@pytest.mark.parametrize("tamper", [
    lambda runtime: runtime + "TENANT_ID=fixture-tenant\n",
    lambda runtime: runtime + "not-a-valid-env-line\n",
])
def test_legacy_bundle_with_ambiguous_binding_fails_before_prepare(tmp_path, fake_gateway, tamper):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    path = directory / "installation.json"
    state = json.loads(path.read_text())
    path.write_text(json.dumps({name: state[name] for name in ("deployment_id", "port")}))
    (directory / "runtime.env").write_text(tamper((directory / "runtime.env").read_text()))

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="runtime environment no longer matches"):
        main(["--path", str(tmp_path), "gateway", "up"])

    assert fake_gateway.requests == before


def test_provisional_login_to_docker_journey_repairs_and_preserves_tenant_binding(tmp_path, fake_gateway, monkeypatch, capsys):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    login_output = capsys.readouterr().out
    assert "https://portal.example" in login_output
    assert "fixture-tenant" in login_output
    assert "fixture-login-only" not in login_output
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"

    fake_gateway.current["ready"] = False
    with pytest.raises(SystemExit, match="local Gateway is not ready"):
        main(["--path", str(tmp_path), "gateway", "status"])
    fake_gateway.current.update(ready=True, digest="d")
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0

    runtime = (directory / "runtime.env").read_text()
    assert "fixture-login-only" not in runtime
    assert approved[tmp_path]["access_token"] not in capsys.readouterr().out
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments} == {state["deployment_id"]}
    assert len({data["installation_key"] for data in enrollments}) == 1
    assert any("up" in cmd and "-d" in cmd for cmd in fake_gateway.docker)
    assert fake_gateway.docker[-1][-1] == "down"


def test_provisional_uninterrupted_login_to_docker_journey_is_tenant_bound(tmp_path, fake_gateway, monkeypatch, capsys):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))

    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    login_output = capsys.readouterr().out
    assert "fixture-login-only" not in login_output
    assert "fixture-tenant" in login_output

    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    up_output = capsys.readouterr().out
    assert "assigned to your tenant" in up_output
    assert "fixture-login-only" not in up_output

    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    status_output = capsys.readouterr().out
    assert "assigned to your tenant" in status_output
    assert "fixture-login-only" not in status_output

    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0
    down_output = capsys.readouterr().out
    assert "Configuration and runtime data retained" in down_output
    assert "fixture-login-only" not in down_output

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert state["deployment_id"] == fake_gateway.current["id"]

    environment = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert environment["TENANT_ID"] == "fixture-tenant"
    assert environment["CONTROL_PLANE_URL"] == "https://portal.example"
    assert environment["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert environment["AGENTICDOME_RELEASE_ID"] == "fixture-a"
    assert environment["SERVICE_SECRET"] == fake_gateway.service
    assert base64.b64decode(environment["A2A_DECISION_PRIVATE_KEY_B64"]) == (directory / "runtime-signing.pem").read_bytes()

    for path in directory.iterdir():
        if path.is_file():
            assert fake_gateway.token not in path.read_text(errors="ignore")
            assert path.stat().st_mode & 0o777 == 0o600

    prepared = [data for url, _, data in fake_gateway.requests if url.endswith("/prepare")]
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    health = [url for url, _, _ in fake_gateway.requests if url.endswith("/health/readiness")]
    assert len(prepared) == 1
    assert len(enrollments) == 1
    assert len(statuses) == 2
    assert len(health) >= 2
    assert {data["deployment_id"] for data in prepared + enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in prepared + enrollments + statuses} == {
        (directory / "installation.key").read_text()
    }
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1

    compose_up = [cmd for cmd in fake_gateway.docker if cmd[-5:] == ["up", "-d", "--no-build", "--pull", "never"]]
    compose_down = [cmd for cmd in fake_gateway.docker if cmd[-1:] == ["down"]]
    assert len(compose_up) == 1
    assert len(compose_down) == 1
    assert "--volumes" not in compose_down[0]


def test_provisional_uninterrupted_login_to_docker_requires_matching_signed_heartbeat(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}
    fake_gateway.current.update(heartbeat_from_compose=True, heartbeat_required=True)

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))

    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert "assigned to your tenant" in capsys.readouterr().out
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert "assigned to your tenant" in capsys.readouterr().out
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    expected_generation = hashlib.sha256(
        "\n".join((
            runtime["AGENTICDOME_RELEASE_ID"],
            fake_gateway.current["prepared"]["sidecar_image"],
            fake_gateway.current["prepared"]["redis_image"],
        )).encode()
    ).hexdigest()
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["SIDECAR_DEPLOYMENT_GENERATION"] == expected_generation
    assert "fixture-login-only" not in (directory / "runtime.env").read_text()

    assert len(fake_gateway.heartbeats) == 1
    heartbeat = fake_gateway.heartbeats[0]
    assert heartbeat["tenant_id"] == "fixture-tenant"
    assert heartbeat["deployment_id"] == state["deployment_id"]
    assert heartbeat["state_deployment_id"] == state["deployment_id"]
    assert heartbeat["installation_key"] == (directory / "installation.key").read_text()
    assert heartbeat["generation"] == expected_generation
    assert heartbeat["service_token"] == fake_gateway.service
    assert heartbeat["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]

    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(statuses) == 2
    assert {data["deployment_id"] for data in statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in statuses} == {(directory / "installation.key").read_text()}


def test_supported_browser_login_to_docker_journey_repairs_missing_bundle_with_signed_heartbeat(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}
    access_token = "123456789|fixtureDeployToken"
    refresh_token = "A" * 96
    fake_gateway.current["login_token"] = access_token
    fake_gateway.current.update(heartbeat_from_compose=True, heartbeat_required=True)

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "schema": "agenticdome.developer-session.v1",
            "token_type": "Bearer",
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "workload_uuid": None,
            "scopes": ["gateway:deploy"],
            "expires_at": "2099-01-01T00:00:00+00:00",
            "refresh_expires_at": "2099-01-02T00:00:00+00:00",
            "refresh_token": refresh_token,
        }
        session["access_" + "token"] = access_token
        approved[root] = session
        return {key: approved[root][key] for key in (
            "portal", "tenant_id", "workload_uuid", "scopes", "expires_at",
        )}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))

    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    login_output = capsys.readouterr().out
    assert access_token not in login_output
    assert refresh_token not in login_output
    assert main([*root_args, "gateway", "up"]) == 0
    assert "assigned to your tenant" in capsys.readouterr().out
    assert main([*root_args, "gateway", "status"]) == 0
    assert "assigned to your tenant" in capsys.readouterr().out

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    first_runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    first_heartbeat = fake_gateway.heartbeats[-1]
    assert first_heartbeat["tenant_id"] == "fixture-tenant"
    assert first_heartbeat["deployment_id"] == state["deployment_id"]
    assert first_heartbeat["installation_key"] == key
    assert first_heartbeat["service_token"] == fake_gateway.service
    assert first_heartbeat["runtime_public_key_b64"] == first_runtime["A2A_DECISION_PUBLIC_KEY_B64"]

    (directory / "runtime.env").unlink()
    (directory / "compose.json").unlink()
    with pytest.raises(SystemExit, match="configuration is missing or unreadable"):
        main([*root_args, "gateway", "status"])

    fake_gateway.current["digest"] = "c"
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired_runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    repaired_heartbeat = fake_gateway.heartbeats[-1]
    assert repaired_runtime["TENANT_ID"] == "fixture-tenant"
    assert repaired_runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired_runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired_runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert repaired_runtime["SERVICE_SECRET"] == fake_gateway.service
    assert repaired_heartbeat["tenant_id"] == "fixture-tenant"
    assert repaired_heartbeat["deployment_id"] == state["deployment_id"]
    assert repaired_heartbeat["installation_key"] == key
    assert repaired_heartbeat["release_id"] == "fixture-c"
    assert repaired_heartbeat["service_token"] == fake_gateway.service
    assert repaired_heartbeat["runtime_public_key_b64"] == repaired_runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert repaired_runtime["A2A_DECISION_PUBLIC_KEY_B64"] == first_runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert access_token not in (directory / "runtime.env").read_text()
    assert refresh_token not in (directory / "runtime.env").read_text()
    final_output = capsys.readouterr().out
    assert "assigned to your tenant" in final_output
    assert access_token not in final_output
    assert refresh_token not in final_output

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert len(fake_gateway.heartbeats) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert fake_gateway.token not in capsys.readouterr().out


def test_supported_browser_login_to_docker_down_refuses_tampered_tenant_before_repair(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}
    access_token = "123456789|fixtureDeployDownRepairToken"
    refresh_token = "B" * 96
    fake_gateway.current["login_token"] = access_token
    fake_gateway.current.update(heartbeat_from_compose=True, heartbeat_required=True)

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "schema": "agenticdome.developer-session.v1",
            "token_type": "Bearer",
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "workload_uuid": None,
            "scopes": ["gateway:deploy"],
            "expires_at": "2099-01-01T00:00:00+00:00",
            "refresh_expires_at": "2099-01-02T00:00:00+00:00",
            "refresh_token": refresh_token,
        }
        session["access_" + "token"] = access_token
        approved[root] = session
        return {key: approved[root][key] for key in (
            "portal", "tenant_id", "workload_uuid", "scopes", "expires_at",
        )}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))

    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    assert access_token not in capsys.readouterr().out
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    assert "assigned to your tenant" in capsys.readouterr().out

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    first_runtime_text = (directory / "runtime.env").read_text()
    first_runtime = dict(line.split("=", 1) for line in first_runtime_text.splitlines())
    first_heartbeat = fake_gateway.heartbeats[-1]
    assert first_heartbeat["tenant_id"] == "fixture-tenant"
    assert first_heartbeat["deployment_id"] == state["deployment_id"]
    assert first_heartbeat["state_deployment_id"] == state["deployment_id"]
    assert first_heartbeat["installation_key"] == key
    assert first_heartbeat["service_token"] == fake_gateway.service
    assert first_heartbeat["runtime_public_key_b64"] == first_runtime["A2A_DECISION_PUBLIC_KEY_B64"]

    tampered = dict(first_runtime)
    tampered["TENANT_ID"] = "other-tenant"
    (directory / "runtime.env").write_text("".join(f"{name}={value}\n" for name, value in tampered.items()))
    before = list(fake_gateway.docker)
    with pytest.raises(SystemExit, match="configuration no longer matches this tenant"):
        main([*root_args, "gateway", "down"])

    refused_output = capsys.readouterr().out
    assert not [command for command in fake_gateway.docker[len(before):] if command[-1] == "down"]
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert access_token not in refused_output
    assert refresh_token not in refused_output

    fake_gateway.current["digest"] = "c"
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired_runtime_text = (directory / "runtime.env").read_text()
    repaired_runtime = dict(line.split("=", 1) for line in repaired_runtime_text.splitlines())
    repaired_heartbeat = fake_gateway.heartbeats[-1]
    assert repaired_runtime["TENANT_ID"] == "fixture-tenant"
    assert repaired_runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired_runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired_runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert repaired_runtime["SERVICE_SECRET"] == fake_gateway.service
    assert repaired_runtime["A2A_DECISION_PUBLIC_KEY_B64"] == first_runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert repaired_heartbeat["tenant_id"] == "fixture-tenant"
    assert repaired_heartbeat["deployment_id"] == state["deployment_id"]
    assert repaired_heartbeat["state_deployment_id"] == state["deployment_id"]
    assert repaired_heartbeat["installation_key"] == key
    assert repaired_heartbeat["release_id"] == "fixture-c"
    assert repaired_heartbeat["service_token"] == fake_gateway.service
    assert repaired_heartbeat["runtime_public_key_b64"] == repaired_runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    final_output = capsys.readouterr().out
    assert "assigned to your tenant" in final_output
    assert access_token not in repaired_runtime_text
    assert refresh_token not in repaired_runtime_text
    assert access_token not in final_output
    assert refresh_token not in final_output

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert len(fake_gateway.heartbeats) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_supported_browser_login_to_docker_down_refuses_tampered_runtime_signing_before_repair(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}
    access_token = "123456789|fixtureDeployDownSigningRepairToken"
    refresh_token = "C" * 96
    fake_gateway.current["login_token"] = access_token
    fake_gateway.current.update(heartbeat_from_compose=True, heartbeat_required=True)

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "schema": "agenticdome.developer-session.v1",
            "token_type": "Bearer",
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "workload_uuid": None,
            "scopes": ["gateway:deploy"],
            "expires_at": "2099-01-01T00:00:00+00:00",
            "refresh_expires_at": "2099-01-02T00:00:00+00:00",
            "refresh_token": refresh_token,
        }
        session["access_" + "token"] = access_token
        approved[root] = session
        return {key: approved[root][key] for key in (
            "portal", "tenant_id", "workload_uuid", "scopes", "expires_at",
        )}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))

    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    assert access_token not in capsys.readouterr().out
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    assert "assigned to your tenant" in capsys.readouterr().out

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    first_runtime_text = (directory / "runtime.env").read_text()
    first_runtime = dict(line.split("=", 1) for line in first_runtime_text.splitlines())
    first_heartbeat = fake_gateway.heartbeats[-1]
    assert first_heartbeat["tenant_id"] == "fixture-tenant"
    assert first_heartbeat["deployment_id"] == state["deployment_id"]
    assert first_heartbeat["state_deployment_id"] == state["deployment_id"]
    assert first_heartbeat["installation_key"] == key
    assert first_heartbeat["service_token"] == fake_gateway.service
    assert first_heartbeat["runtime_public_key_b64"] == first_runtime["A2A_DECISION_PUBLIC_KEY_B64"]

    tampered = dict(first_runtime)
    tampered["A2A_DECISION_PUBLIC_KEY_B64"] = fixture_public_key_b64()
    (directory / "runtime.env").write_text("".join(f"{name}={value}\n" for name, value in tampered.items()))
    before = list(fake_gateway.docker)
    with pytest.raises(SystemExit, match="runtime signing key no longer matches"):
        main([*root_args, "gateway", "down"])

    refused_output = capsys.readouterr().out
    assert not [command for command in fake_gateway.docker[len(before):] if command[-1] == "down"]
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert access_token not in refused_output
    assert refresh_token not in refused_output

    fake_gateway.current["digest"] = "c"
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired_runtime_text = (directory / "runtime.env").read_text()
    repaired_runtime = dict(line.split("=", 1) for line in repaired_runtime_text.splitlines())
    repaired_heartbeat = fake_gateway.heartbeats[-1]
    assert repaired_runtime["TENANT_ID"] == "fixture-tenant"
    assert repaired_runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired_runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired_runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert repaired_runtime["SERVICE_SECRET"] == fake_gateway.service
    assert repaired_runtime["A2A_DECISION_PUBLIC_KEY_B64"] == first_runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert base64.b64decode(repaired_runtime["A2A_DECISION_PRIVATE_KEY_B64"]) == signing_key
    assert repaired_heartbeat["tenant_id"] == "fixture-tenant"
    assert repaired_heartbeat["deployment_id"] == state["deployment_id"]
    assert repaired_heartbeat["state_deployment_id"] == state["deployment_id"]
    assert repaired_heartbeat["installation_key"] == key
    assert repaired_heartbeat["release_id"] == "fixture-c"
    assert repaired_heartbeat["service_token"] == fake_gateway.service
    assert repaired_heartbeat["runtime_public_key_b64"] == repaired_runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    final_output = capsys.readouterr().out
    assert "assigned to your tenant" in final_output
    assert access_token not in repaired_runtime_text
    assert refresh_token not in repaired_runtime_text
    assert access_token not in final_output
    assert refresh_token not in final_output

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert len(fake_gateway.heartbeats) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_supported_browser_login_to_docker_rerun_preserves_identity_and_heartbeat_binding(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}
    access_token = "123456789|fixtureDeployToken"
    refresh_token = "B" * 96
    fake_gateway.current["login_token"] = access_token
    fake_gateway.current.update(heartbeat_from_compose=True, heartbeat_required=True)

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "schema": "agenticdome.developer-session.v1",
            "token_type": "Bearer",
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "workload_uuid": None,
            "scopes": ["gateway:deploy"],
            "expires_at": "2099-01-01T00:00:00+00:00",
            "refresh_expires_at": "2099-01-02T00:00:00+00:00",
            "refresh_token": refresh_token,
        }
        session["access_" + "token"] = access_token
        approved[root] = session
        return {key: approved[root][key] for key in (
            "portal", "tenant_id", "workload_uuid", "scopes", "expires_at",
        )}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))

    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    assert access_token not in capsys.readouterr().out
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    first_runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    first_heartbeat = dict(fake_gateway.heartbeats[-1])

    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0

    second_runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    second_heartbeat = fake_gateway.heartbeats[-1]
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert second_runtime["TENANT_ID"] == "fixture-tenant"
    assert second_runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert second_runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert second_runtime["AGENTICDOME_RELEASE_ID"] == first_runtime["AGENTICDOME_RELEASE_ID"]
    assert second_runtime["SIDECAR_DEPLOYMENT_GENERATION"] == first_runtime["SIDECAR_DEPLOYMENT_GENERATION"]
    assert second_runtime["A2A_DECISION_PUBLIC_KEY_B64"] == first_runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert second_heartbeat["tenant_id"] == "fixture-tenant"
    assert second_heartbeat["deployment_id"] == state["deployment_id"]
    assert second_heartbeat["state_deployment_id"] == state["deployment_id"]
    assert second_heartbeat["installation_key"] == key
    assert second_heartbeat["release_id"] == first_runtime["AGENTICDOME_RELEASE_ID"]
    assert second_heartbeat["generation"] == first_runtime["SIDECAR_DEPLOYMENT_GENERATION"]
    assert second_heartbeat["service_token"] == fake_gateway.service
    assert second_heartbeat["runtime_public_key_b64"] == first_heartbeat["runtime_public_key_b64"]
    assert access_token not in (directory / "runtime.env").read_text()
    assert refresh_token not in (directory / "runtime.env").read_text()

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert len(fake_gateway.heartbeats) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    output = capsys.readouterr().out
    assert "assigned to your tenant" in output
    assert access_token not in output
    assert refresh_token not in output


def test_supported_browser_login_to_docker_recovers_after_transient_prepare_failure(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}
    access_token = "123456789|fixtureDeployToken"
    refresh_token = "P" * 96
    fake_gateway.current["login_token"] = access_token

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "schema": "agenticdome.developer-session.v1",
            "token_type": "Bearer",
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "workload_uuid": None,
            "scopes": ["gateway:deploy"],
            "expires_at": "2099-01-01T00:00:00+00:00",
            "refresh_expires_at": "2099-01-02T00:00:00+00:00",
            "refresh_token": refresh_token,
        }
        session["access_" + "token"] = access_token
        approved[root] = session
        return {key: approved[root][key] for key in (
            "portal", "tenant_id", "workload_uuid", "scopes", "expires_at",
        )}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))

    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    assert access_token not in capsys.readouterr().out

    fake_gateway.current["prepare_http_error"] = {
        "code": 503,
        "message": "Gateway release service unavailable",
    }
    with pytest.raises(SystemExit, match="Gateway service could not complete"):
        main([*root_args, "gateway", "up"])

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert json.loads((directory / "private-identity.json").read_text()) == {"deployment_id": state["deployment_id"]}
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert not [cmd for cmd in fake_gateway.docker if cmd[3:4] == ["pull"]]
    assert not [cmd for cmd in fake_gateway.docker if cmd[-5:] == ["up", "-d", "--no-build", "--pull", "never"]]

    fake_gateway.current.pop("prepare_http_error")
    fake_gateway.current.update(heartbeat_from_compose=True, heartbeat_required=True, digest="c")
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0

    runtime_text = (directory / "runtime.env").read_text()
    runtime = dict(line.split("=", 1) for line in runtime_text.splitlines())
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert runtime["SERVICE_SECRET"] == fake_gateway.service
    assert runtime["SERVICE_SECRET"] != access_token
    assert fake_gateway.heartbeats[-1]["deployment_id"] == state["deployment_id"]
    assert fake_gateway.heartbeats[-1]["tenant_id"] == "fixture-tenant"
    assert fake_gateway.heartbeats[-1]["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert access_token not in runtime_text
    assert refresh_token not in runtime_text

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 1
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    output = capsys.readouterr().out
    assert "assigned to your tenant" in output
    assert access_token not in output
    assert refresh_token not in output
    assert main([*root_args, "gateway", "down"]) == 0


def test_supported_browser_login_to_docker_recovers_after_docker_activation_failure(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}
    access_token = "123456789|fixtureDeployToken"
    refresh_token = "Q" * 96
    fake_gateway.current["login_token"] = access_token
    fake_gateway.current.update(heartbeat_from_compose=True, heartbeat_required=True)

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "schema": "agenticdome.developer-session.v1",
            "token_type": "Bearer",
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "workload_uuid": None,
            "scopes": ["gateway:deploy"],
            "expires_at": "2099-01-01T00:00:00+00:00",
            "refresh_expires_at": "2099-01-02T00:00:00+00:00",
            "refresh_token": refresh_token,
        }
        session["access_" + "token"] = access_token
        approved[root] = session
        return {key: approved[root][key] for key in (
            "portal", "tenant_id", "workload_uuid", "scopes", "expires_at",
        )}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))

    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    assert access_token not in capsys.readouterr().out

    fake_gateway.current["fail_compose_up"] = True
    with pytest.raises(SystemExit, match="Docker could not complete the Gateway command"):
        main([*root_args, "gateway", "up"])

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert json.loads((directory / "private-identity.json").read_text()) == {"deployment_id": state["deployment_id"]}
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    failed_output = capsys.readouterr().out
    assert access_token not in failed_output
    assert refresh_token not in failed_output

    fake_gateway.current["digest"] = "c"
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0

    runtime_text = (directory / "runtime.env").read_text()
    runtime = dict(line.split("=", 1) for line in runtime_text.splitlines())
    repaired_heartbeat = fake_gateway.heartbeats[-1]
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert runtime["SERVICE_SECRET"] == fake_gateway.service
    assert runtime["SERVICE_SECRET"] != access_token
    assert base64.b64decode(runtime["A2A_DECISION_PRIVATE_KEY_B64"]) == signing_key
    assert repaired_heartbeat["deployment_id"] == state["deployment_id"]
    assert repaired_heartbeat["state_deployment_id"] == state["deployment_id"]
    assert repaired_heartbeat["installation_key"] == key
    assert repaired_heartbeat["tenant_id"] == "fixture-tenant"
    assert repaired_heartbeat["release_id"] == "fixture-c"
    assert repaired_heartbeat["service_token"] == fake_gateway.service
    assert repaired_heartbeat["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert access_token not in runtime_text
    assert refresh_token not in runtime_text

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    compose_up = [cmd for cmd in fake_gateway.docker if cmd[-5:] == ["up", "-d", "--no-build", "--pull", "never"]]
    assert len(enrollments) == 2
    assert len(fake_gateway.heartbeats) == 1
    assert len(compose_up) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    output = capsys.readouterr().out
    assert "assigned to your tenant" in output
    assert access_token not in output
    assert refresh_token not in output
    assert main([*root_args, "gateway", "down"]) == 0


def test_supported_browser_login_to_docker_rejects_stale_upgrade_heartbeat_and_recovers(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}
    access_token = "123456789|fixtureDeployToken"
    refresh_token = "C" * 96
    fake_gateway.current["login_token"] = access_token
    fake_gateway.current.update(heartbeat_from_compose=True, heartbeat_required=True)

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "schema": "agenticdome.developer-session.v1",
            "token_type": "Bearer",
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "workload_uuid": None,
            "scopes": ["gateway:deploy"],
            "expires_at": "2099-01-01T00:00:00+00:00",
            "refresh_expires_at": "2099-01-02T00:00:00+00:00",
            "refresh_token": refresh_token,
        }
        session["access_" + "token"] = access_token
        approved[root] = session
        return {key: approved[root][key] for key in (
            "portal", "tenant_id", "workload_uuid", "scopes", "expires_at",
        )}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))

    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    assert access_token not in capsys.readouterr().out
    assert main([*root_args, "gateway", "up"]) == 0

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    first_runtime = (directory / "runtime.env").read_bytes()
    first_compose = (directory / "compose.json").read_bytes()
    first_environment = dict(line.split("=", 1) for line in first_runtime.decode().splitlines())
    first_heartbeat = dict(fake_gateway.heartbeats[-1])
    assert first_heartbeat["generation"] == first_environment["SIDECAR_DEPLOYMENT_GENERATION"]

    fake_gateway.current.update(digest="c", heartbeat_generation=first_heartbeat["generation"])
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 120)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main([*root_args, "gateway", "up"])

    stale_heartbeat = fake_gateway.heartbeats[-2]
    restored_heartbeat = fake_gateway.heartbeats[-1]
    assert stale_heartbeat["tenant_id"] == "fixture-tenant"
    assert stale_heartbeat["deployment_id"] == state["deployment_id"]
    assert stale_heartbeat["installation_key"] == key
    assert stale_heartbeat["release_id"] == "fixture-c"
    assert stale_heartbeat["generation"] == first_heartbeat["generation"]
    assert restored_heartbeat["release_id"] == first_heartbeat["release_id"]
    assert restored_heartbeat["generation"] == first_heartbeat["generation"]
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_bytes() == first_runtime
    assert (directory / "compose.json").read_bytes() == first_compose

    fake_gateway.current.pop("heartbeat_generation")
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0

    repaired_runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    repaired_heartbeat = fake_gateway.heartbeats[-1]
    assert repaired_runtime["TENANT_ID"] == "fixture-tenant"
    assert repaired_runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired_runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired_runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert repaired_runtime["A2A_DECISION_PUBLIC_KEY_B64"] == first_environment["A2A_DECISION_PUBLIC_KEY_B64"]
    assert repaired_heartbeat["tenant_id"] == "fixture-tenant"
    assert repaired_heartbeat["deployment_id"] == state["deployment_id"]
    assert repaired_heartbeat["installation_key"] == key
    assert repaired_heartbeat["release_id"] == "fixture-c"
    assert repaired_heartbeat["generation"] == repaired_runtime["SIDECAR_DEPLOYMENT_GENERATION"]
    assert repaired_heartbeat["generation"] != first_heartbeat["generation"]
    output = capsys.readouterr().out
    assert "assigned to your tenant" in output
    assert access_token not in output
    assert refresh_token not in output

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 3
    assert len(fake_gateway.heartbeats) == 4
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_provisional_browser_login_to_docker_requires_matching_signed_heartbeat_and_recovers(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}
    fake_gateway.current.update(heartbeat_from_compose=True, heartbeat_required=True, heartbeat_tenant="other-tenant")

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    argv = ["--path", str(tmp_path), "gateway", "up"]
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 120)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.heartbeats[-1]["tenant_id"] == "other-tenant"
    assert fake_gateway.heartbeats[-1]["deployment_id"] == state["deployment_id"]
    assert fake_gateway.docker[-1][-1] == "down"

    fake_gateway.current["heartbeat_tenant"] = "fixture-tenant"
    fake_gateway.current["digest"] = "c"
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert runtime["SERVICE_SECRET"] == fake_gateway.service
    assert "fixture-login-only" not in (directory / "runtime.env").read_text()

    valid = fake_gateway.heartbeats[-1]
    assert valid["tenant_id"] == "fixture-tenant"
    assert valid["deployment_id"] == state["deployment_id"]
    assert valid["state_deployment_id"] == state["deployment_id"]
    assert valid["installation_key"] == key
    assert valid["release_id"] == "fixture-c"
    assert valid["service_token"] == fake_gateway.service
    assert valid["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert len(fake_gateway.heartbeats) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert "assigned to your tenant" in capsys.readouterr().out


def test_provisional_browser_login_to_docker_rejects_stale_image_generation_and_recovers(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}
    fake_gateway.current.update(
        heartbeat_from_compose=True, heartbeat_required=True, heartbeat_generation="old-image-generation",
    )

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    argv = ["--path", str(tmp_path), "gateway", "up"]
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 120)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.heartbeats[-1]["generation"] == "old-image-generation"
    assert fake_gateway.docker[-1][-1] == "down"

    fake_gateway.current.pop("heartbeat_generation")
    fake_gateway.current["digest"] = "c"
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    expected_generation = hashlib.sha256(
        "\n".join((
            "fixture-c",
            fake_gateway.current["prepared"]["sidecar_image"],
            fake_gateway.current["prepared"]["redis_image"],
        )).encode()
    ).hexdigest()
    assert runtime["SIDECAR_DEPLOYMENT_GENERATION"] == expected_generation
    assert fake_gateway.heartbeats[-1]["generation"] == expected_generation
    assert fake_gateway.heartbeats[-1]["tenant_id"] == "fixture-tenant"
    assert fake_gateway.heartbeats[-1]["deployment_id"] == state["deployment_id"]
    assert "fixture-login-only" not in (directory / "runtime.env").read_text()
    assert "assigned to your tenant" in capsys.readouterr().out
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0


@pytest.mark.parametrize("override", [
    {"heartbeat_service_token": "other-fixture-service-token_" * 2},
    {"heartbeat_runtime_public_key_b64": base64.b64encode(
        b"-----BEGIN PUBLIC KEY-----\nOtherFixture\n-----END PUBLIC KEY-----"
    ).decode()},
])
def test_provisional_browser_login_to_docker_rejects_mismatched_runtime_heartbeat_and_recovers(
    tmp_path, fake_gateway, monkeypatch, capsys, override,
):
    approved = {}
    fake_gateway.current.update(heartbeat_from_compose=True, heartbeat_required=True, **override)

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    argv = ["--path", str(tmp_path), "gateway", "up"]
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 120)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    rejected = fake_gateway.heartbeats[-1]
    assert rejected["deployment_id"] == state["deployment_id"]
    assert rejected["installation_key"] == key
    if "heartbeat_service_token" in override:
        assert rejected["service_token"] == override["heartbeat_service_token"]
    else:
        assert rejected["runtime_public_key_b64"] == override["heartbeat_runtime_public_key_b64"]
    assert fake_gateway.docker[-1][-1] == "down"

    for name in override:
        fake_gateway.current.pop(name)
    fake_gateway.current["digest"] = "c"
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    valid = fake_gateway.heartbeats[-1]
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert runtime["SERVICE_SECRET"] == fake_gateway.service
    assert valid["service_token"] == fake_gateway.service
    assert valid["runtime_public_key_b64"] == runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert valid["installation_key"] == key
    assert "fixture-login-only" not in (directory / "runtime.env").read_text()
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert len(fake_gateway.heartbeats) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0


def test_provisional_login_to_docker_failed_upgrade_restores_previous_bundle_then_repairs(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}
    fake_gateway.current.update(heartbeat_from_compose=True, heartbeat_required=True)

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))

    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out
    assert main([*root_args, "gateway", "up"]) == 0
    assert "assigned to your tenant" in capsys.readouterr().out

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()
    compose = (directory / "compose.json").read_text()

    fake_gateway.current.update(digest="c", heartbeat_tenant="other-tenant")
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 120)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main([*root_args, "gateway", "up"])

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_text() == runtime
    assert (directory / "compose.json").read_text() == compose
    assert fake_gateway.token not in capsys.readouterr().out
    assert any(
        heartbeat["tenant_id"] == "other-tenant"
        and heartbeat["deployment_id"] == state["deployment_id"]
        and heartbeat["release_id"] == "fixture-c"
        for heartbeat in fake_gateway.heartbeats
    )

    fake_gateway.current["heartbeat_tenant"] = "fixture-tenant"
    fake_gateway.current["digest"] = "d"
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    assert "assigned to your tenant" in capsys.readouterr().out

    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    valid = fake_gateway.heartbeats[-1]
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-d"
    assert repaired["SERVICE_SECRET"] == fake_gateway.service
    assert valid["tenant_id"] == "fixture-tenant"
    assert valid["deployment_id"] == state["deployment_id"]
    assert valid["installation_key"] == key
    assert valid["release_id"] == "fixture-d"
    assert valid["runtime_public_key_b64"] == repaired["A2A_DECISION_PUBLIC_KEY_B64"]
    assert "fixture-login-only" not in (directory / "runtime.env").read_text()

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 3
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert main([*root_args, "gateway", "down"]) == 0


def test_provisional_login_to_docker_rechecks_tenant_bound_status_after_start(tmp_path, fake_gateway, monkeypatch, capsys):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))

    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()

    fake_gateway.current["status_tenant"] = "other-tenant"
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert "fixture-login-only" not in capsys.readouterr().err

    fake_gateway.current["status_tenant"] = "fixture-tenant"
    fake_gateway.current["digest"] = "c"
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert "assigned to your tenant" in capsys.readouterr().out

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    environment = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert environment["TENANT_ID"] == "fixture-tenant"
    assert environment["CONTROL_PLANE_URL"] == "https://portal.example"
    assert environment["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert environment["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert "fixture-login-only" not in (directory / "runtime.env").read_text()

    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in statuses + enrollments} == {state["deployment_id"]}
    assert {data["installation_key"] for data in statuses + enrollments} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0


def test_provisional_login_to_docker_recovers_after_mismatched_signed_assignment(tmp_path, fake_gateway, monkeypatch, capsys):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    argv = ["--path", str(tmp_path), "gateway", "up"]
    fake_gateway.current["status_override"] = {
        "deployment_id": "other-installation",
        "release_id": "fixture-a",
        "state": "healthy",
    }
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 120)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.docker[-1][-1] == "down"

    fake_gateway.current.pop("status_override")
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 0)).__next__)
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").exists()
    assert (directory / "compose.json").exists()
    assert "fixture-login-only" not in (directory / "runtime.env").read_text()
    assert "assigned to your tenant" in capsys.readouterr().out

    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(statuses) >= 2
    assert {data["deployment_id"] for data in statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in statuses} == {key}
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments} == {state["deployment_id"]}
    assert len({data["installation_key"] for data in enrollments}) == 1
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert any("up" in cmd and "-d" in cmd for cmd in fake_gateway.docker)
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0


def test_provisional_login_to_docker_recovers_after_mismatched_tenant_assignment(tmp_path, fake_gateway, monkeypatch):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0

    argv = ["--path", str(tmp_path), "gateway", "up"]
    fake_gateway.current["status_tenant"] = "other-tenant"
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 120)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()

    fake_gateway.current["status_tenant"] = "fixture-tenant"
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 0)).__next__)
    assert main(argv) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").exists()
    assert (directory / "compose.json").exists()
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert {data["deployment_id"] for data in statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in statuses} == {key}
    assert len([data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]) == 2


def test_provisional_login_to_docker_revoked_first_assignment_leaves_repairable_identity(
    tmp_path, fake_gateway, monkeypatch, capsys
):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    argv = ["--path", str(tmp_path), "gateway", "up"]
    fake_gateway.current["status"] = "revoked"
    with pytest.raises(SystemExit, match="installation was revoked"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.docker[-1][-1] == "down"

    fake_gateway.current["status"] = "healthy"
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    runtime = (directory / "runtime.env").read_text()
    assert "fixture-login-only" not in runtime
    environment = dict(line.split("=", 1) for line in runtime.splitlines())
    assert environment["TENANT_ID"] == "fixture-tenant"
    assert environment["CONTROL_PLANE_URL"] == "https://portal.example"
    assert environment["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0


def test_provisional_login_to_docker_failed_upgrade_restores_previous_signed_bundle(tmp_path, fake_gateway, monkeypatch, capsys):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    previous = {name: (directory / name).read_bytes() for name in ("compose.json", "runtime.env")}
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()

    fake_gateway.current.update(digest="f", status_override={"state": "waiting"})
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 120)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(argv)

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert all((directory / name).read_bytes() == content for name, content in previous.items())
    restored_runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert restored_runtime["TENANT_ID"] == "fixture-tenant"
    assert restored_runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert restored_runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert restored_runtime["AGENTICDOME_RELEASE_ID"] == "fixture-a"
    assert "fixture-login-only" not in (directory / "runtime.env").read_text()
    assert fake_gateway.docker[-1][-5:] == ["up", "-d", "--no-build", "--pull", "never"]

    fake_gateway.current["status_override"] = {"release_id": "fixture-a"}
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 0)).__next__)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "status"])
    fake_gateway.current.pop("status_override")
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert "assigned to your tenant" in capsys.readouterr().out
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0
    assert fake_gateway.docker[-1][-1] == "down"

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 3
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_failed_upgrade_candidate_heartbeat_does_not_credit_restored_previous_bundle(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}
    fake_gateway.current.update(heartbeat_from_compose=True, heartbeat_required=True)

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    previous = {name: (directory / name).read_bytes() for name in ("compose.json", "runtime.env")}
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    previous_runtime = dict(line.split("=", 1) for line in previous["runtime.env"].decode().splitlines())
    previous_heartbeat = fake_gateway.heartbeats[-1]

    fake_gateway.current.update(digest="f", heartbeat_tenant="other-tenant")
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 120)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(argv)

    rejected, restarted = fake_gateway.heartbeats[-2:]
    assert rejected["release_id"] == "fixture-f"
    assert rejected["tenant_id"] == "other-tenant"
    assert restarted["release_id"] == "fixture-a"
    assert restarted["tenant_id"] == "other-tenant"
    assert rejected["deployment_id"] == restarted["deployment_id"] == state["deployment_id"]
    assert rejected["installation_key"] == restarted["installation_key"] == key
    assert (directory / "runtime.env").read_bytes() == previous["runtime.env"]
    assert (directory / "compose.json").read_bytes() == previous["compose.json"]
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert fake_gateway.docker[-1][-5:] == ["up", "-d", "--no-build", "--pull", "never"]

    fake_gateway.current.update(status_release="fixture-a")
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "status"])

    fake_gateway.current["heartbeat_tenant"] = "fixture-tenant"
    fake_gateway.current.pop("status_release")
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired["A2A_DECISION_PUBLIC_KEY_B64"] == previous_runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert fake_gateway.heartbeats[-1]["tenant_id"] == "fixture-tenant"
    assert fake_gateway.heartbeats[-1]["installation_key"] == key
    assert "fixture-login-only" not in (directory / "runtime.env").read_text()
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 3
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert previous_heartbeat["runtime_public_key_b64"] == fake_gateway.heartbeats[-1]["runtime_public_key_b64"]


def test_provisional_login_to_docker_compose_start_failure_restores_previous_bundle(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = fake_gateway.token
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert fake_gateway.token not in capsys.readouterr().out
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    previous = {name: (directory / name).read_bytes() for name in ("compose.json", "runtime.env")}
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()

    fake_gateway.current.update(digest="c", fail_compose_up=True)
    with pytest.raises(SystemExit, match="Docker could not complete the Gateway command"):
        main(argv)

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert all((directory / name).read_bytes() == content for name, content in previous.items())
    restored_runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert restored_runtime["TENANT_ID"] == "fixture-tenant"
    assert restored_runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert restored_runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert restored_runtime["AGENTICDOME_RELEASE_ID"] == "fixture-a"
    assert fake_gateway.token not in (directory / "runtime.env").read_text()

    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    upgraded = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert upgraded["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert upgraded["TENANT_ID"] == "fixture-tenant"
    assert upgraded["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 3
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_provisional_login_to_docker_recovers_after_stale_signed_heartbeat(tmp_path, fake_gateway, monkeypatch, capsys):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()

    fake_gateway.current["status_override"] = {"state": "waiting"}
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert "fixture-login-only" not in capsys.readouterr().err

    fake_gateway.current["digest"] = "c"
    fake_gateway.current.pop("status_override")
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    environment = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert environment["TENANT_ID"] == "fixture-tenant"
    assert environment["CONTROL_PLANE_URL"] == "https://portal.example"
    assert environment["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert environment["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert "fixture-login-only" not in (directory / "runtime.env").read_text()
    assert "assigned to your tenant" in capsys.readouterr().out

    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert {data["deployment_id"] for data in statuses + enrollments} == {state["deployment_id"]}
    assert {data["installation_key"] for data in statuses + enrollments} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_provisional_login_to_docker_rejects_missing_assignment_generation_and_recovers(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    argv = ["--path", str(tmp_path), "gateway", "up"]
    fake_gateway.current["status_override"] = {"deployment_generation": None}
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 120)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.docker[-1][-1] == "down"

    fake_gateway.current.pop("status_override")
    fake_gateway.current["digest"] = "c"
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    expected_generation = hashlib.sha256(
        "\n".join((
            "fixture-c",
            fake_gateway.current["prepared"]["sidecar_image"],
            fake_gateway.current["prepared"]["redis_image"],
        )).encode()
    ).hexdigest()
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert runtime["SIDECAR_DEPLOYMENT_GENERATION"] == expected_generation
    assert "fixture-login-only" not in (directory / "runtime.env").read_text()
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0


@pytest.mark.parametrize("command", ["status", "up"])
def test_legacy_unbound_installation_recovers_from_complete_runtime_binding(
    tmp_path, fake_gateway, command,
):
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    runtime["CONTROL_PLANE_URL"] = "https://portal.example/"
    (directory / "runtime.env").write_text("".join(f"{name}={value}\n" for name, value in runtime.items()))
    (directory / "installation.json").write_text(json.dumps({
        "deployment_id": state["deployment_id"],
        "port": state["port"],
    }) + "\n")

    before = list(fake_gateway.requests)
    if command == "up":
        fake_gateway.current["digest"] = "c"
    assert main(["--path", str(tmp_path), "gateway", command]) == 0

    recovered = json.loads((directory / "installation.json").read_text())
    assert recovered == {**state, "portal": "https://portal.example", "tenant_id": "fixture-tenant"}
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    updated_runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert updated_runtime["TENANT_ID"] == "fixture-tenant"
    assert updated_runtime["CONTROL_PLANE_URL"].rstrip("/") == "https://portal.example"
    assert updated_runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]

    added = fake_gateway.requests[len(before):]
    assert {data["deployment_id"] for url, _, data in added if data} == {state["deployment_id"]}
    assert {data["installation_key"] for url, _, data in added if url.endswith(("/status", "/redeem"))} == {key}
    if command == "status":
        assert not [url for url, _, _ in added if url.endswith(("/prepare", "/redeem"))]
    else:
        enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
        assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_pending_assignment_recovers_without_rotating_gateway_identity(tmp_path, fake_gateway, monkeypatch):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    fake_gateway.current["status_override"] = {"state": "waiting"}
    ticks = iter((0, 0, 120))
    monkeypatch.setattr(gateway.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    redeem_count = len([data for url, _, data in fake_gateway.requests if url.endswith("/redeem")])

    fake_gateway.current.pop("status_override")
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 0)).__next__)
    assert main(argv) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").exists()
    assert (directory / "compose.json").exists()
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert len(enrollments) == redeem_count + 1
    assert {data["deployment_id"] for data in enrollments} == {state["deployment_id"]}
    assert len({data["installation_key"] for data in enrollments}) == 1
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_failed_upgrade_assignment_rolls_back_previous_docker_bundle(tmp_path, fake_gateway, monkeypatch):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    previous = {name: (directory / name).read_bytes() for name in ("compose.json", "runtime.env")}
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()

    fake_gateway.current.update(digest="c", status_override={"state": "waiting"})
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 120)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(argv)

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert all((directory / name).read_bytes() == content for name, content in previous.items())
    rendered = json.loads((directory / "compose.json").read_text())
    assert rendered["services"]["gateway"]["image"].endswith("a" * 64)
    environment = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert environment["AGENTICDOME_RELEASE_ID"] == "fixture-a"
    assert fake_gateway.docker[-1][-5:] == ["up", "-d", "--no-build", "--pull", "never"]

    fake_gateway.current["status_override"] = {"release_id": "fixture-a"}
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 0)).__next__)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "status"])
    fake_gateway.current.pop("status_override")
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert len(enrollments) == 3
    assert {data["deployment_id"] for data in enrollments} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_invalid_compose_upgrade_retains_previous_bundle(tmp_path, fake_gateway):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    previous = {name: (directory / name).read_bytes() for name in ("compose.json", "runtime.env")}
    fake_gateway.current.update(digest="c", invalid_config=True)
    with pytest.raises(SystemExit, match="Compose rejected the generated Gateway bundle"):
        main(argv)
    assert fake_gateway.docker[-1][-5:] == ["up", "-d", "--no-build", "--pull", "never"]
    assert all((directory / name).read_bytes() == content for name, content in previous.items())
    assert not list(directory.glob(".bundle-*"))


def test_provisional_login_to_docker_recovers_after_first_compose_validation_failure(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    argv = ["--path", str(tmp_path), "gateway", "up"]
    fake_gateway.current["invalid_config"] = True
    with pytest.raises(SystemExit, match="Compose rejected the generated Gateway bundle"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert not list(directory.glob(".bundle-*"))
    assert "fixture-login-only" not in capsys.readouterr().err

    fake_gateway.current.pop("invalid_config")
    fake_gateway.current["digest"] = "c"
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    runtime = (directory / "runtime.env").read_text()
    assert "fixture-login-only" not in runtime
    environment = dict(line.split("=", 1) for line in runtime.splitlines())
    assert environment["TENANT_ID"] == "fixture-tenant"
    assert environment["CONTROL_PLANE_URL"] == "https://portal.example"
    assert environment["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert environment["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_up_repairs_corrupt_bundle_without_rotating_gateway_identity(tmp_path, fake_gateway):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    (directory / "runtime.env").write_text("not-a-valid-runtime-env")
    (directory / "compose.json").write_text("{not-json")

    fake_gateway.current["digest"] = "e"
    assert main(argv) == 0

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    rendered = json.loads((directory / "compose.json").read_text())
    assert rendered["services"]["gateway"]["image"].endswith("e" * 64)
    environment = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert environment["TENANT_ID"] == "fixture-tenant"
    assert environment["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_failed_repair_does_not_restore_tampered_previous_bundle(tmp_path, fake_gateway):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    compose = json.loads((directory / "compose.json").read_text())
    compose["services"]["gateway"]["ports"] = ["0.0.0.0:8792:8000"]
    (directory / "compose.json").write_text(json.dumps(compose) + "\n")

    fake_gateway.current.update(digest="f", fail_compose_up=True)
    with pytest.raises(SystemExit, match="Docker could not complete the Gateway command"):
        main(argv)

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()

    fake_gateway.current["digest"] = "d"
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    rendered = json.loads((directory / "compose.json").read_text())
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-d"
    assert rendered["services"]["gateway"]["ports"] == ["127.0.0.1:8792:8000"]
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 3
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_down_refuses_tampered_local_bundle_before_compose(tmp_path, fake_gateway):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    compose = json.loads((directory / "compose.json").read_text())
    compose["services"]["attacker"] = {
        "image": "registry.example/sidecar@sha256:" + "9" * 64,
        "env_file": ["runtime.env"],
    }
    (directory / "compose.json").write_text(json.dumps(compose) + "\n")

    before = list(fake_gateway.docker)
    with pytest.raises(SystemExit, match="Docker bundle is missing or unreadable"):
        main(["--path", str(tmp_path), "gateway", "down"])

    assert not [cmd for cmd in fake_gateway.docker[len(before):] if cmd[-1] == "down"]
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key

    fake_gateway.current["digest"] = "3"
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0
    assert fake_gateway.docker[-1][-1] == "down"
    repaired = json.loads((directory / "compose.json").read_text())
    assert set(repaired["services"]) == {"gateway", "redis", "behavior-worker", "identity-worker", "telemetry-worker"}
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_down_refuses_stale_compose_image_bundle_before_compose_and_up_repairs(tmp_path, fake_gateway):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    compose = json.loads((directory / "compose.json").read_text())
    stale_image = "ghcr.io/fixture/sidecar@sha256:" + "5" * 64
    compose["services"]["gateway"]["image"] = stale_image
    for worker in ("behavior-worker", "identity-worker", "telemetry-worker"):
        compose["services"][worker]["image"] = stale_image
    (directory / "compose.json").write_text(json.dumps(compose) + "\n")

    before = list(fake_gateway.docker)
    with pytest.raises(SystemExit, match="runtime identity no longer matches this installation"):
        main(["--path", str(tmp_path), "gateway", "down"])

    assert not [cmd for cmd in fake_gateway.docker[len(before):] if cmd[-1] == "down"]
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key

    fake_gateway.current["digest"] = "6"
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0
    repaired = json.loads((directory / "compose.json").read_text())
    assert repaired["services"]["gateway"]["image"].endswith("6" * 64)
    assert fake_gateway.docker[-1][-1] == "down"
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_down_refuses_tampered_runtime_environment_before_compose_and_up_repairs(tmp_path, fake_gateway):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    first_runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    runtime = dict(first_runtime)
    runtime["AG_MODE"] = "monitor"
    (directory / "runtime.env").write_text("".join(f"{name}={value}\n" for name, value in runtime.items()))

    before = list(fake_gateway.docker)
    with pytest.raises(SystemExit, match="runtime environment no longer matches"):
        main(["--path", str(tmp_path), "gateway", "down"])

    assert not [cmd for cmd in fake_gateway.docker[len(before):] if cmd[-1] == "down"]
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key

    fake_gateway.current["digest"] = "7"
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    rendered = json.loads((directory / "compose.json").read_text())
    expected_generation = hashlib.sha256("\n".join((
        "fixture-7", rendered["services"]["gateway"]["image"], rendered["services"]["redis"]["image"],
    )).encode()).hexdigest()
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-7"
    assert repaired["SIDECAR_DEPLOYMENT_GENERATION"] == expected_generation
    assert repaired["AG_MODE"] == "sidecar"
    assert repaired["A2A_DECISION_PUBLIC_KEY_B64"] == first_runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert fake_gateway.docker[-1][-1] == "down"
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


@pytest.mark.parametrize(("field", "value"), [
    ("TENANT_ID", "other-tenant"),
    ("CONTROL_PLANE_URL", "https://other-portal.example"),
])
def test_down_refuses_bundle_with_mismatched_installation_binding_before_compose(
    tmp_path, fake_gateway, field, value,
):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    runtime[field] = value
    if field == "CONTROL_PLANE_URL":
        runtime.update({
            "LARAVEL_API_URL": f"{value}/api/internal/sync-agent",
            "LARAVEL_AGENT_LOOKUP_URL": f"{value}/api/internal/get-agent",
            "TRUST_UPSTREAM_REPORT_URL": f"{value}/api/internal/trust-delta",
        })
    (directory / "runtime.env").write_text("".join(f"{name}={setting}\n" for name, setting in runtime.items()))

    before = list(fake_gateway.docker)
    with pytest.raises(SystemExit, match="configuration no longer matches this tenant"):
        main(["--path", str(tmp_path), "gateway", "down"])

    assert not [cmd for cmd in fake_gateway.docker[len(before):] if cmd[-1] == "down"]
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key

    fake_gateway.current["digest"] = "4"
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-4"
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_status_reports_missing_runtime_env_as_repairable_without_rotating_gateway_identity(tmp_path, fake_gateway):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    (directory / "runtime.env").unlink()

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="Run agenticdome gateway up to repair"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]

    fake_gateway.current["digest"] = "f"
    assert main(argv) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["CONTROL_PLANE_URL"] == "https://portal.example"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["AGENTICDOME_RELEASE_ID"] == "fixture-f"
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_status_reports_missing_compose_bundle_as_repairable_without_rotating_gateway_identity(tmp_path, fake_gateway):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = (directory / "runtime.env").read_text()
    (directory / "compose.json").unlink()

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="Run agenticdome gateway up to repair"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]

    fake_gateway.current["digest"] = "0"
    assert main(argv) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_text() != runtime
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-0"
    rendered = json.loads((directory / "compose.json").read_text())
    assert rendered["services"]["gateway"]["image"].endswith("0" * 64)
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


@pytest.mark.parametrize("linked", ["runtime.env", "compose.json"])
def test_status_reports_symlinked_bundle_as_repairable_without_rotating_gateway_identity(
    tmp_path, fake_gateway, linked,
):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    target = tmp_path / f"external-{linked}"
    target.write_text((directory / linked).read_text())
    (directory / linked).unlink()
    (directory / linked).symlink_to(target)

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="Run agenticdome gateway up to repair"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]

    fake_gateway.current["digest"] = "6"
    assert main(argv) == 0
    assert not (directory / linked).is_symlink()
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-6"
    rendered = json.loads((directory / "compose.json").read_text())
    assert rendered["services"]["gateway"]["ports"] == ["127.0.0.1:8792:8000"]
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_status_reports_stale_release_generation_as_repairable_without_rotating_gateway_identity(
    tmp_path, fake_gateway,
):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    runtime["SIDECAR_DEPLOYMENT_GENERATION"] = "stale-local-generation"
    (directory / "runtime.env").write_text("".join(f"{name}={value}\n" for name, value in runtime.items()))

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="Run agenticdome gateway up to repair"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]

    fake_gateway.current["digest"] = "1"
    assert main(argv) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    rendered = json.loads((directory / "compose.json").read_text())
    expected_generation = hashlib.sha256("\n".join((
        "fixture-1", rendered["services"]["gateway"]["image"], rendered["services"]["redis"]["image"],
    )).encode()).hexdigest()
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-1"
    assert repaired["SIDECAR_DEPLOYMENT_GENERATION"] == expected_generation
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_status_rejects_stale_compose_image_bundle_before_assignment_and_up_repairs(
    tmp_path, fake_gateway,
):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    first_runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    compose = json.loads((directory / "compose.json").read_text())
    stale_image = "ghcr.io/fixture/sidecar@sha256:" + "c" * 64
    for name in ("gateway", "behavior-worker", "identity-worker", "telemetry-worker"):
        compose["services"][name]["image"] = stale_image
    (directory / "compose.json").write_text(json.dumps(compose) + "\n")

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="Run agenticdome gateway up to repair"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]

    fake_gateway.current["digest"] = "c"
    assert main(argv) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    rendered = json.loads((directory / "compose.json").read_text())
    expected_generation = hashlib.sha256("\n".join((
        "fixture-c", rendered["services"]["gateway"]["image"], rendered["services"]["redis"]["image"],
    )).encode()).hexdigest()
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert repaired["SIDECAR_DEPLOYMENT_GENERATION"] == expected_generation
    assert repaired["A2A_DECISION_PUBLIC_KEY_B64"] == first_runtime["A2A_DECISION_PUBLIC_KEY_B64"]
    assert rendered["services"]["gateway"]["image"] == stale_image
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


@pytest.mark.parametrize("field,value", [
    ("AG_MODE", "monitor"),
    ("AGENTICDOME_ACTION_GATEWAY_ENABLED", "false"),
    ("REDIS_HOST", "redis://127.0.0.1:6379/0"),
    ("A2A_TOKEN_STATE_REQUIRE_REDIS", "false"),
    ("A2A_ALLOW_UNREGISTERED_LEGACY_TOKENS", "true"),
    ("BEHAVIOR_PROCESSING_MODE", "inline"),
    ("IDENTITY_SYNC_MODE", "inline"),
    ("TELEMETRY_EXPORT_MODE", "inline"),
    ("THREAT_SIGNATURE_REQUIRE_SIGNED_BUNDLES", "false"),
    ("TOOL_PROVENANCE_REQUIRE_SIGNED_BUNDLES", "false"),
    ("LARAVEL_API_URL", "https://portal.example/api/internal/other"),
])
def test_status_rejects_tampered_runtime_environment_and_gateway_up_recovers(
    tmp_path, fake_gateway, field, value,
):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    runtime[field] = value
    (directory / "runtime.env").write_text("".join(f"{name}={setting}\n" for name, setting in runtime.items()))

    before = list(fake_gateway.requests)
    with pytest.raises(SystemExit, match="runtime environment no longer matches"):
        main(["--path", str(tmp_path), "gateway", "status"])
    assert fake_gateway.requests[len(before):] == [("http://127.0.0.1:8792/health/readiness", "", None)]

    fake_gateway.current["digest"] = "2"
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    repaired = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert repaired["TENANT_ID"] == "fixture-tenant"
    assert repaired["CONTROL_PLANE_URL"] == "https://portal.example"
    assert repaired["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert repaired["AGENTICDOME_RELEASE_ID"] == "fixture-2"
    assert repaired["AG_MODE"] == "sidecar"
    assert repaired["A2A_TOKEN_STATE_REQUIRE_REDIS"] == "true"
    assert repaired["A2A_ALLOW_UNREGISTERED_LEGACY_TOKENS"] == "false"
    assert repaired["BEHAVIOR_PROCESSING_MODE"] == "redis_stream"
    assert repaired["IDENTITY_SYNC_MODE"] == "redis_stream"
    assert repaired["TELEMETRY_EXPORT_MODE"] == "redis_stream"
    assert repaired["TOOL_PROVENANCE_REQUIRE_SIGNED_BUNDLES"] == "true"
    assert repaired["LARAVEL_API_URL"] == "https://portal.example/api/internal/sync-agent"
    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


@pytest.mark.parametrize("missing", ["installation.key", "runtime-signing.pem"])
def test_established_installation_refuses_private_identity_rotation(tmp_path, fake_gateway, missing):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    before = list(fake_gateway.requests)
    (directory / missing).unlink()

    with pytest.raises(SystemExit, match=f"Restore .*{re.escape(missing)}"):
        main(argv)

    assert fake_gateway.requests == before
    assert not (directory / missing).exists()


@pytest.mark.parametrize("missing", ["installation.key", "runtime-signing.pem"])
def test_bound_interrupted_installation_refuses_private_identity_rotation(
    tmp_path, fake_gateway, monkeypatch, missing,
):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0

    argv = ["--path", str(tmp_path), "gateway", "up"]
    fake_gateway.current["receipt_override"] = {"tenant_id": "other-tenant"}
    with pytest.raises(SystemExit, match="credentials bound to this Gateway installation"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    retained = {"installation.key", "runtime-signing.pem"} - {missing}
    retained_content = {name: (directory / name).read_bytes() for name in retained}
    assert state["portal"] == "https://portal.example"
    assert state["tenant_id"] == "fixture-tenant"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()

    before = list(fake_gateway.requests)
    (directory / missing).unlink()
    fake_gateway.current.pop("receipt_override")
    with pytest.raises(SystemExit, match=f"Restore .*{re.escape(missing)}"):
        main(argv)

    assert fake_gateway.requests == before
    assert not (directory / missing).exists()
    assert all((directory / name).read_bytes() == content for name, content in retained_content.items())
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert "fixture-login-only" not in "".join(path.read_text() for path in directory.iterdir() if path.is_file())


def test_established_installation_refuses_corrupt_runtime_signing_key_before_portal(tmp_path, fake_gateway):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    before = list(fake_gateway.requests)
    (directory / "runtime-signing.pem").write_text("not-a-private-key")

    with pytest.raises(SystemExit, match="Restore runtime-signing\\.pem"):
        main(argv)

    assert fake_gateway.requests == before
    assert (directory / "runtime-signing.pem").read_text() == "not-a-private-key"


@pytest.mark.parametrize(("marker", "message"), [
    ({"deployment_id": "00000000-0000-4000-8000-000000000000"}, "marker no longer matches"),
    ({"deployment_id": "00000000-0000-4000-8000-000000000000", "extra": "field"}, "marker no longer matches"),
    ("not-json", "private identity marker is invalid"),
])
def test_gateway_up_rejects_invalid_private_identity_marker_before_portal(
    tmp_path, fake_gateway, marker, message,
):
    argv = ["--path", str(tmp_path), "gateway", "up"]
    assert main(argv) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    before_requests = list(fake_gateway.requests)
    before_docker = list(fake_gateway.docker)
    if marker == "not-json":
        (directory / "private-identity.json").write_text("not-json")
    else:
        (directory / "private-identity.json").write_text(json.dumps(marker) + "\n")
    fake_gateway.current["digest"] = "c"

    with pytest.raises(SystemExit, match=message):
        main(argv)

    assert fake_gateway.requests == before_requests
    new_docker = fake_gateway.docker[len(before_docker):]
    assert len(new_docker) == 3
    assert new_docker[0][1:3] == ["context", "inspect"]
    assert new_docker[1][3:4] == ["version"]
    assert new_docker[2][3:5] == ["compose", "version"]
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert not any(command[3:4] == ["pull"] for command in new_docker)
    assert not any(command[-5:] == ["up", "-d", "--no-build", "--pull", "never"] for command in new_docker)


@pytest.mark.parametrize("override", [
    {"tenant_id": "other-tenant"}, {"release_id": "other-release"},
    {"sidecar_image": "registry.example/sidecar@sha256:" + "0" * 64},
    {"sidecar_id": "other-sidecar"},
])
def test_refuses_mismatched_enrolment_receipt(tmp_path, fake_gateway, override):
    fake_gateway.current["receipt_override"] = override
    with pytest.raises(SystemExit, match="credentials bound to this Gateway installation"):
        main(["--path", str(tmp_path), "gateway", "up"])
    assert not (tmp_path / ".agenticdome" / "gateway" / "compose.json").exists()


def test_provisional_login_to_docker_recovers_after_first_receipt_mismatch(tmp_path, fake_gateway, monkeypatch, capsys):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    argv = ["--path", str(tmp_path), "gateway", "up"]
    fake_gateway.current["receipt_override"] = {"tenant_id": "other-tenant"}
    with pytest.raises(SystemExit, match="credentials bound to this Gateway installation"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()

    fake_gateway.current.pop("receipt_override")
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    runtime = (directory / "runtime.env").read_text()
    assert "fixture-login-only" not in runtime
    environment = dict(line.split("=", 1) for line in runtime.splitlines())
    assert environment["TENANT_ID"] == "fixture-tenant"
    assert environment["CONTROL_PLANE_URL"] == "https://portal.example"
    assert environment["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0


def test_interrupted_first_install_rejects_other_tenant_retry_before_recovery(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": fake_gateway.current.get("login_tenant", "fixture-tenant"),
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    argv = [*root_args, "gateway", "up"]
    fake_gateway.current["receipt_override"] = {"tenant_id": "other-tenant"}
    with pytest.raises(SystemExit, match="credentials bound to this Gateway installation"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()

    fake_gateway.current["login_tenant"] = "other-tenant"
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    before_requests = list(fake_gateway.requests)
    before_docker = list(fake_gateway.docker)
    with pytest.raises(SystemExit, match="belongs to another tenant or control plane"):
        main(argv)

    assert fake_gateway.requests == before_requests
    new_docker = fake_gateway.docker[len(before_docker):]
    assert len(new_docker) == 3
    assert new_docker[0][1:3] == ["context", "inspect"]
    assert new_docker[1][3:4] == ["version"]
    assert new_docker[2][3:5] == ["compose", "version"]
    assert not any(command[3:4] == ["pull"] for command in new_docker)
    assert not any(command[-5:] == ["up", "-d", "--no-build", "--pull", "never"] for command in new_docker)
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert "fixture-login-only" not in "".join(path.read_text() for path in directory.iterdir() if path.is_file())

    fake_gateway.current["login_tenant"] = "fixture-tenant"
    fake_gateway.current.pop("receipt_override")
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    assert main(argv) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    runtime = (directory / "runtime.env").read_text()
    assert "fixture-login-only" not in runtime
    environment = dict(line.split("=", 1) for line in runtime.splitlines())
    assert environment["TENANT_ID"] == "fixture-tenant"
    assert environment["CONTROL_PLANE_URL"] == "https://portal.example"
    assert environment["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


def test_provisional_login_to_docker_recovers_after_first_compose_start_failure(tmp_path, fake_gateway, monkeypatch, capsys):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    argv = ["--path", str(tmp_path), "gateway", "up"]
    fake_gateway.current["fail_compose_up"] = True
    with pytest.raises(SystemExit, match="Docker could not complete the Gateway command"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert not [cmd for cmd in fake_gateway.docker if cmd[-1] == "down"]

    before_down = list(fake_gateway.docker)
    with pytest.raises(SystemExit, match="configuration is missing or unreadable"):
        main(["--path", str(tmp_path), "gateway", "down"])
    new_docker = fake_gateway.docker[len(before_down):]
    assert new_docker == [["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"]]
    assert not [cmd for cmd in fake_gateway.docker if cmd[-1] == "down"]

    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    runtime = (directory / "runtime.env").read_text()
    assert "fixture-login-only" not in runtime
    environment = dict(line.split("=", 1) for line in runtime.splitlines())
    assert environment["TENANT_ID"] == "fixture-tenant"
    assert environment["CONTROL_PLANE_URL"] == "https://portal.example"
    assert environment["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0


def test_provisional_login_to_docker_recovers_after_first_readiness_timeout(tmp_path, fake_gateway, monkeypatch, capsys):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    argv = ["--path", str(tmp_path), "gateway", "up"]
    fake_gateway.current["ready"] = False
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 120)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="runtime is still waiting for readiness"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.docker[-1][-1] == "down"

    fake_gateway.current["ready"] = True
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    runtime = (directory / "runtime.env").read_text()
    assert "fixture-login-only" not in runtime
    environment = dict(line.split("=", 1) for line in runtime.splitlines())
    assert environment["TENANT_ID"] == "fixture-tenant"
    assert environment["CONTROL_PLANE_URL"] == "https://portal.example"
    assert environment["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0


def test_provisional_login_to_docker_recovers_after_first_runtime_id_mismatch(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    argv = ["--path", str(tmp_path), "gateway", "up"]
    fake_gateway.current["reported_id"] = "other-installation"
    monkeypatch.setattr(gateway.time, "monotonic", iter((0, 0, 120)).__next__)
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="runtime is still waiting for readiness"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.docker[-1][-1] == "down"

    fake_gateway.current.pop("reported_id")
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    runtime = (directory / "runtime.env").read_text()
    assert "fixture-login-only" not in runtime
    environment = dict(line.split("=", 1) for line in runtime.splitlines())
    assert environment["TENANT_ID"] == "fixture-tenant"
    assert environment["CONTROL_PLANE_URL"] == "https://portal.example"
    assert environment["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0


def test_provisional_login_to_docker_recovers_after_first_signed_assignment_pending(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    assert main(["--path", str(tmp_path), "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    argv = ["--path", str(tmp_path), "gateway", "up"]
    fake_gateway.current["status_override"] = {"state": "waiting"}
    ticks = iter((0, 0, 120))
    monkeypatch.setattr(gateway.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(argv)

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert state["portal"] == "https://portal.example"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.docker[-1][-1] == "down"

    fake_gateway.current.pop("status_override")
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main(argv) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    runtime = (directory / "runtime.env").read_text()
    assert "fixture-login-only" not in runtime
    environment = dict(line.split("=", 1) for line in runtime.splitlines())
    assert environment["TENANT_ID"] == "fixture-tenant"
    assert environment["CONTROL_PLANE_URL"] == "https://portal.example"
    assert environment["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert main(["--path", str(tmp_path), "gateway", "down"]) == 0


def test_provisional_login_to_docker_restores_previous_bundle_after_upgrade_assignment_pending(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    assert main([*root_args, "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    first_runtime = (directory / "runtime.env").read_bytes()
    first_compose = (directory / "compose.json").read_bytes()
    first_environment = dict(line.split("=", 1) for line in first_runtime.decode().splitlines())
    assert first_environment["AGENTICDOME_RELEASE_ID"] == "fixture-a"

    fake_gateway.current["digest"] = "c"
    fake_gateway.current["status_override"] = {"state": "waiting"}
    ticks = iter((0, 0, 120))
    monkeypatch.setattr(gateway.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main([*root_args, "gateway", "up"])

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_bytes() == first_runtime
    assert (directory / "compose.json").read_bytes() == first_compose
    assert fake_gateway.docker[-1][-5:] == ["up", "-d", "--no-build", "--pull", "never"]
    assert "fixture-login-only" not in capsys.readouterr().out

    fake_gateway.current.pop("status_override")
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    upgraded_runtime = (directory / "runtime.env").read_text()
    upgraded_environment = dict(line.split("=", 1) for line in upgraded_runtime.splitlines())
    assert upgraded_environment["TENANT_ID"] == "fixture-tenant"
    assert upgraded_environment["CONTROL_PLANE_URL"] == "https://portal.example"
    assert upgraded_environment["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert upgraded_environment["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert upgraded_environment["A2A_DECISION_PUBLIC_KEY_B64"] == first_environment["A2A_DECISION_PUBLIC_KEY_B64"]
    assert "fixture-login-only" not in upgraded_runtime
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 3
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert main([*root_args, "gateway", "down"]) == 0


def test_provisional_login_to_docker_restores_previous_bundle_after_upgrade_readiness_timeout(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    assert main([*root_args, "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    first_runtime = (directory / "runtime.env").read_bytes()
    first_compose = (directory / "compose.json").read_bytes()
    first_environment = dict(line.split("=", 1) for line in first_runtime.decode().splitlines())
    assert first_environment["AGENTICDOME_RELEASE_ID"] == "fixture-a"

    fake_gateway.current.update(digest="c", ready=False)
    ticks = iter((0, 0, 120))
    monkeypatch.setattr(gateway.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="runtime is still waiting for readiness"):
        main([*root_args, "gateway", "up"])

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_bytes() == first_runtime
    assert (directory / "compose.json").read_bytes() == first_compose
    assert fake_gateway.docker[-1][-5:] == ["up", "-d", "--no-build", "--pull", "never"]
    assert "fixture-login-only" not in capsys.readouterr().out

    fake_gateway.current["ready"] = True
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    upgraded_runtime = (directory / "runtime.env").read_text()
    upgraded_environment = dict(line.split("=", 1) for line in upgraded_runtime.splitlines())
    assert upgraded_environment["TENANT_ID"] == "fixture-tenant"
    assert upgraded_environment["CONTROL_PLANE_URL"] == "https://portal.example"
    assert upgraded_environment["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert upgraded_environment["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert upgraded_environment["A2A_DECISION_PUBLIC_KEY_B64"] == first_environment["A2A_DECISION_PUBLIC_KEY_B64"]
    assert "fixture-login-only" not in upgraded_runtime
    assert "assigned to your tenant" in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 3
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1
    assert main([*root_args, "gateway", "down"]) == 0


def test_provisional_login_to_docker_restores_previous_bundle_after_upgrade_assignment_mismatch(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    approved = {}

    def run_login(root, args):
        assert args.scope == "gateway:deploy"
        session = {
            "portal": "https://portal.example",
            "tenant_id": "fixture-tenant",
            "scopes": ["gateway:deploy"],
        }
        session["access_" + "token"] = "fixture-login-only"
        approved[root] = session
        return {key: approved[root][key] for key in ("portal", "tenant_id", "scopes")}

    def read_login_session(root, *, required_scope):
        assert required_scope == "gateway:deploy"
        return approved[root]

    monkeypatch.setitem(sys.modules, "agenticdome_sdk.login", SimpleNamespace(
        LoginError=RuntimeError, SCOPES=("gateway:deploy",), run_login=run_login,
        read_login_session=read_login_session,
    ))
    root_args = ["--path", str(tmp_path)]
    assert main([*root_args, "login", "--scope", "gateway:deploy"]) == 0
    assert "fixture-login-only" not in capsys.readouterr().out

    assert main([*root_args, "gateway", "up"]) == 0
    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    first_runtime = (directory / "runtime.env").read_bytes()
    first_compose = (directory / "compose.json").read_bytes()
    first_environment = dict(line.split("=", 1) for line in first_runtime.decode().splitlines())
    assert first_environment["AGENTICDOME_RELEASE_ID"] == "fixture-a"

    fake_gateway.current.update(digest="c", status_override={"release_id": "other-release"})
    ticks = iter((0, 0, 120))
    monkeypatch.setattr(gateway.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main([*root_args, "gateway", "up"])

    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    assert (directory / "runtime.env").read_bytes() == first_runtime
    assert (directory / "compose.json").read_bytes() == first_compose
    assert fake_gateway.docker[-1][-5:] == ["up", "-d", "--no-build", "--pull", "never"]
    assert fake_gateway.token not in capsys.readouterr().out

    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main([*root_args, "gateway", "status"])
    assert fake_gateway.token not in capsys.readouterr().out

    fake_gateway.current.pop("status_override")
    monkeypatch.setattr(gateway.time, "monotonic", lambda: 0)
    assert main([*root_args, "gateway", "down"]) == 0
    assert main([*root_args, "gateway", "up"]) == 0
    assert main([*root_args, "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key
    upgraded_runtime = (directory / "runtime.env").read_text()
    upgraded_environment = dict(line.split("=", 1) for line in upgraded_runtime.splitlines())
    assert upgraded_environment["TENANT_ID"] == "fixture-tenant"
    assert upgraded_environment["CONTROL_PLANE_URL"] == "https://portal.example"
    assert upgraded_environment["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert upgraded_environment["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert upgraded_environment["A2A_DECISION_PUBLIC_KEY_B64"] == first_environment["A2A_DECISION_PUBLIC_KEY_B64"]
    assert "fixture-login-only" not in upgraded_runtime

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 3
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1


@pytest.mark.parametrize("override", [
    {"state": "waiting"},
    {"deployment_id": "other-installation"},
    {"tenant_id": "other-tenant"},
    {"sidecar_id": "gateway-00000000-0000-4000-8000-000000000000"},
    {"release_id": "other-release"},
    {"deployment_generation": "stale-generation"},
])
def test_up_does_not_call_runtime_assigned_on_mismatched_heartbeat(tmp_path, fake_gateway, monkeypatch, override):
    fake_gateway.current["status_override"] = override
    ticks = iter((0, 0, 120))
    monkeypatch.setattr(gateway.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)
    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "up"])
    directory = tmp_path / ".agenticdome" / "gateway"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.docker[-1][-1] == "down"


def test_first_install_wrong_release_assignment_recovers_without_rotating_private_identity(
    tmp_path, fake_gateway, monkeypatch, capsys,
):
    fake_gateway.current["status_override"] = {"release_id": "other-release"}
    ticks = iter((0, 0, 120))
    monkeypatch.setattr(gateway.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(gateway.time, "sleep", lambda seconds: None)

    with pytest.raises(SystemExit, match="signed assignment is pending"):
        main(["--path", str(tmp_path), "gateway", "up"])

    directory = tmp_path / ".agenticdome" / "gateway"
    state = json.loads((directory / "installation.json").read_text())
    key = (directory / "installation.key").read_text()
    signing_key = (directory / "runtime-signing.pem").read_bytes()
    assert state["tenant_id"] == "fixture-tenant"
    assert not (directory / "runtime.env").exists()
    assert not (directory / "compose.json").exists()
    assert fake_gateway.docker[-1][-1] == "down"
    assert fake_gateway.token not in capsys.readouterr().out

    fake_gateway.current.pop("status_override")
    fake_gateway.current["digest"] = "c"
    ticks = iter((0, 0, 120))
    assert main(["--path", str(tmp_path), "gateway", "up"]) == 0
    assert main(["--path", str(tmp_path), "gateway", "status"]) == 0
    assert json.loads((directory / "installation.json").read_text()) == state
    assert (directory / "installation.key").read_text() == key
    assert (directory / "runtime-signing.pem").read_bytes() == signing_key

    runtime = dict(line.split("=", 1) for line in (directory / "runtime.env").read_text().splitlines())
    assert runtime["TENANT_ID"] == "fixture-tenant"
    assert runtime["SIDECAR_RUNTIME_INSTANCE_ID"] == state["deployment_id"]
    assert runtime["AGENTICDOME_RELEASE_ID"] == "fixture-c"
    assert base64.b64decode(runtime["A2A_DECISION_PRIVATE_KEY_B64"]) == signing_key
    assert fake_gateway.token not in (directory / "runtime.env").read_text()
    assert fake_gateway.token not in capsys.readouterr().out

    enrollments = [data for url, _, data in fake_gateway.requests if url.endswith("/redeem")]
    statuses = [data for url, _, data in fake_gateway.requests if url.endswith("/status")]
    assert len(enrollments) == 2
    assert {data["deployment_id"] for data in enrollments + statuses} == {state["deployment_id"]}
    assert {data["installation_key"] for data in enrollments + statuses} == {key}
    assert len({data["runtime_public_key_b64"] for data in enrollments}) == 1

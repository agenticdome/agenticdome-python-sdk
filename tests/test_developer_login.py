import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from agenticdome_sdk import connect, login
from agenticdome_sdk.onboarding_cli import main


PORTAL = "https://portal.example.test"
WORKLOAD = "78365d01-0ba3-4b8c-88be-8ce95d9cfdac"


@pytest.fixture()
def project(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(login, "_keychain", lambda: None)
    root = tmp_path / "project"
    root.mkdir()
    return root


def session(*, token="1|fixture", since_now=300, refresh_since_now=600, scope="gateway:deploy"):
    now = datetime.now(timezone.utc)
    return {
        "schema": "agenticdome.developer-session.v1",
        "portal": PORTAL,
        "token_type": "Bearer",
        "access_token": token,
        "refresh_token": "a" * 96,
        "tenant_id": "tenant-a",
        "workload_uuid": WORKLOAD if scope == "workload:login" else None,
        "scopes": [scope],
        "expires_at": (now + timedelta(seconds=since_now)).isoformat(),
        "refresh_expires_at": (now + timedelta(seconds=refresh_since_now)).isoformat(),
    }


def store(project, data):
    with login._locked(project) as (account, path):
        login._write(account, path, None, data)
        return path


def test_cli_approves_gateway_and_prints_storage_without_credentials(project, monkeypatch, capsys):
    calls = []

    def request(url, data, **options):
        calls.append(url)
        assert options["no_redirect"] and options["timeout"] == 10
        if url.endswith("/device"):
            assert data["scope"] == "gateway:deploy"
            assert len(data["pkce_challenge"]) == 64
            return {
                "verification_uri_complete": PORTAL + "/agentguard/connect/device?user_code=TEST-CODE",
                "user_code": "TEST-CODE",
                "device_code": "fixture-device-code",
                "expires_in": 60,
            }
        assert data["device_code"] == "fixture-device-code"
        assert len(data["pkce_verifier"]) >= 43
        return session()

    monkeypatch.setattr(connect, "_request", request)
    monkeypatch.setattr(connect.time, "sleep", lambda _: None)
    assert main(["--path", str(project), "login", "--portal", PORTAL, "--scope", "gateway:deploy", "--no-browser"]) == 0
    assert calls == [PORTAL + "/api/agentguard/login/device", PORTAL + "/api/agentguard/login/token"]
    output = capsys.readouterr().out
    assert "private file (0600)" in output
    assert "1|fixture" not in output and "fixture-device-code" not in output and ("a" * 96) not in output
    result = login.read_login_session(project, required_scope="gateway:deploy")
    assert result == {"portal": PORTAL, "tenant_id": "tenant-a", "access_token": "1|fixture", "workload_uuid": None}
    assert not (project / ".agenticdome").exists()


def test_private_file_permissions_symlink_and_project_binding(project):
    path = store(project, session())
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    with pytest.raises(login.LoginError):
        login.read_login_session(project / "other", "gateway:deploy")
    path.chmod(0o644)
    with pytest.raises(login.LoginError, match="private"):
        login.read_login_session(project, "gateway:deploy")
    leaked = path.with_name("credential")
    path.rename(leaked)
    leaked.chmod(0o600)
    path.symlink_to(leaked)
    with pytest.raises(login.LoginError):
        login.read_login_session(project, "gateway:deploy")


def test_keychain_stores_credential_without_file(project, monkeypatch):
    credentials = {}
    keychain = SimpleNamespace(
        set_password=lambda service, account, value: credentials.update({(service, account): value}),
        get_password=lambda service, account: credentials.get((service, account)),
    )
    monkeypatch.setattr(login, "_keychain", lambda: keychain)
    with login._locked(project) as (account, path):
        assert login._write(account, path, keychain, session()) == "OS keychain"
        assert not path.exists()
    assert len(credentials) == 1
    assert login.read_login_session(project, "gateway:deploy")["access_token"] == "1|fixture"


def test_renews_once_and_persists_replacement(project, monkeypatch):
    original = session(since_now=-1)
    store(project, original)
    rotated = session(token="2|replacement")
    rotated.update(refresh_expires_at=original["refresh_expires_at"], refresh_token="b" * 96)
    calls = []

    def request(url, data, **options):
        calls.append((url, data, options))
        return rotated

    monkeypatch.setattr(login, "_request", request)
    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(lambda _: login.read_login_session(project, "gateway:deploy"), range(2)))
    assert [result["access_token"] for result in results] == ["2|replacement", "2|replacement"]
    assert login.read_login_session(project, "gateway:deploy")["access_token"] == "2|replacement"
    assert calls == [(PORTAL + "/api/agentguard/login/refresh", {"refresh_token": "a" * 96}, {
        "no_redirect": True, "timeout": 10,
    })]


@pytest.mark.parametrize("field,new_value", [("tenant_id", "tenant-b"), ("workload_uuid", None), ("scopes", ["gateway:deploy"])])
def test_rejects_refresh_binding_change(project, monkeypatch, field, new_value):
    current = session(scope="workload:login", since_now=-1)
    path = store(project, current)
    rotated = session(scope="workload:login", token="2|replacement")
    rotated.update(refresh_expires_at=current["refresh_expires_at"])
    rotated[field] = new_value
    monkeypatch.setattr(login, "_request", lambda *a, **kw: rotated)
    with pytest.raises(login.LoginError):
        login.read_login_session(project, "workload:login")
    assert json.loads(path.read_text()) == current


def test_expired_and_mismatched_scopes_never_call_portal(project, monkeypatch):
    monkeypatch.setattr(login, "_request", lambda *a, **kw: pytest.fail("Unexpected network request"))
    store(project, session(scope="workload:login", since_now=-60, refresh_since_now=-20))
    with pytest.raises(login.LoginError, match="expired"):
        login.read_login_session(project, "workload:login")
    with pytest.raises(login.LoginError, match="scope"):
        login.read_login_session(project, "gateway:deploy")


def test_approval_cannot_redirect_browser_to_another_origin(project, monkeypatch):
    monkeypatch.setattr(connect, "_request", lambda *a, **kw: {
        "verification_uri_complete": "https://other.example.test/agentguard/connect/device",
    })
    monkeypatch.setattr(connect.webbrowser, "open", lambda _: pytest.fail("Opened a foreign portal"))
    with pytest.raises(login.LoginError, match="different portal"):
        login.run_login(project, SimpleNamespace(
            portal=PORTAL, scope="gateway:deploy", workload=None, no_browser=False, allow_insecure_http=False,
        ))

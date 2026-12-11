"""Install the Action Firewall Gateway or prepare its Kubernetes bundle."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit


_DOCKER_HOST = "unix:///var/run/docker.sock"
_API = "/api/agentguard/gateway/installations"
_IMAGE = re.compile(r"[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}\Z")
_IDENTIFIER = re.compile(r"[a-zA-Z0-9_.-]{1,100}\Z")
_CODE = re.compile(r"[a-f0-9]{64}\Z")
_SECRET = re.compile(r"[a-zA-Z0-9_-]{32,256}\Z")
_UBUNTU = {"22.04": "jammy", "24.04": "noble", "26.04": "resolute", "26.10": "stonking"}
_ARCHITECTURES = {"x86_64", "aarch64", "armv7l", "ppc64le", "s390x"}
_HELM_RELEASE = "agenticdome-gateway"
_NAMESPACE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


class GatewayError(RuntimeError):
    """A safe deployment error with an operator-facing repair."""


class GatewayRevokedError(GatewayError):
    """The control plane explicitly revoked this local Gateway installation."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def _http_error_message(exc: urllib.error.HTTPError) -> str:
    try:
        body = exc.read(65537)
        if len(body) > 65536:
            return ""
        result = json.loads(body)
    except (OSError, ValueError):
        return ""
    message = result.get("message") if isinstance(result, dict) else None
    if not isinstance(message, str) or not message or len(message) > 240 or re.search(r"[\r\n]", message):
        return ""
    return message


def _is_revoked_installation_message(message: str) -> bool:
    lower = message.lower()
    if not re.search(r"\brevoked\b", lower):
        return False
    if re.search(r"\b(?:not|never)\s+(?:been\s+)?revoked\b", lower):
        return False
    if re.search(r"\bno\s+(?:revoked\s+)?(?:gateway\s+)?installation\b", lower):
        return False
    if re.search(
        r"\b(?:not|never|no)\s+(?:an?\s+)?(?:gateway\s+)?(?:installation\s+)?"
        r"(?:has\s+been\s+|was\s+|is\s+)?revoked\b",
        lower,
    ):
        return False
    return bool(re.search(r"\b(?:gateway\s+)?installation\b.*\brevoked\b|\brevoked\b.*\b(?:gateway\s+)?installation\b", lower))


def add_parser(subparsers):
    gateway = subparsers.add_parser("gateway", help="Deploy or manage a local Action Firewall Gateway.")
    commands = gateway.add_subparsers(dest="gateway_command", required=True)
    for name, help_text in {
        "up": "Install, upgrade or repair a local Gateway.",
        "status": "Check the local Gateway's runtime readiness.",
        "prove": "Run the built-in Gateway self-test canary.",
        "down": "Stop the Gateway and keep its configuration and data.",
        "helm-prepare": "Enrol a Kubernetes Gateway and write its private installation files.",
    }.items():
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--directory", type=Path, help="Private deployment directory.")
        if name == "up":
            command.add_argument("--port", type=int, default=None, help="Local Gateway port (default 8792).")
        if name == "helm-prepare":
            command.add_argument("--namespace", default=_HELM_RELEASE, help="Kubernetes namespace (default agenticdome-gateway).")
        if name == "prove":
            command.add_argument("--output", type=Path, default=None, help="Proof output path (default .agenticdome/gateway/selftest-proof.json).")


def _request(url: str, *, token: str = "", data: dict | None = None) -> dict:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        url, headers=headers, data=json.dumps(data).encode("utf-8") if data is not None else None,
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=5) as response:
            body = response.read(65537)
            if len(body) > 65536:
                raise ValueError()
            result = json.loads(body)
    except urllib.error.HTTPError as exc:
        if token and exc.code in {401, 403}:
            raise GatewayError("Gateway approval is missing or expired. Run agenticdome login --scope gateway:deploy.") from None
        message = _http_error_message(exc)
        if token and exc.code == 409 and _is_revoked_installation_message(message):
            raise GatewayRevokedError("This Gateway installation was revoked. Contact your tenant manager.") from None
        raise GatewayError("The Gateway service could not complete the request. Check the connection and try again.") from None
    except (OSError, ValueError):
        raise GatewayError("The Gateway service did not respond. Check the connection and try again.") from None
    if not isinstance(result, dict):
        raise GatewayError("The Gateway service returned an invalid response. Try again or contact your administrator.")
    return result


def _command(*args: str, timeout: int = 30) -> str:
    env = {key: value for key, value in os.environ.items() if not key.startswith("COMPOSE_")}
    if args[0] == "--host":
        env.pop("DOCKER_HOST", None)
        env.pop("DOCKER_CONTEXT", None)
    try:
        return subprocess.run(
            ["docker", *args], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout, check=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        raise GatewayError("Docker could not complete the Gateway command. Check the local daemon, registry access and port availability.") from None


def _local_docker():
    if os.environ.get("DOCKER_HOST") not in {None, "", _DOCKER_HOST}:
        raise GatewayError("Docker points to another host. Select the local Docker context and try again.")
    if _command("context", "inspect", "--format", "{{.Endpoints.docker.Host}}") != _DOCKER_HOST:
        raise GatewayError("The active Docker context is remote or rootless. Select the local system daemon and try again.")


def _minimum(actual: str, minimum: tuple[int, int]) -> bool:
    match = re.fullmatch(r"v?([0-9]+)\.([0-9]+)(?:\.[0-9]+)?(?:-[a-zA-Z0-9.-]+)?", actual)
    return bool(match and tuple(map(int, match.groups())) >= minimum)


def _check_prerequisites():
    try:
        release = platform.freedesktop_os_release()
    except OSError:
        release = {}
    version = _UBUNTU.get(release.get("VERSION_ID", ""))
    if release.get("ID") != "ubuntu" or not version or version != (
        release.get("UBUNTU_CODENAME") or release.get("VERSION_CODENAME")
    ) or platform.machine() not in _ARCHITECTURES:
        raise GatewayError("This host is outside the customer Docker installer support matrix. Use a supported Ubuntu host.")
    _local_docker()
    server = _command("--host", _DOCKER_HOST, "version", "--format", "{{.Server.Version}}")
    compose = _command("--host", _DOCKER_HOST, "compose", "version", "--short")
    if not _minimum(server, (24, 0)) or not _minimum(compose, (2, 20)):
        raise GatewayError("Docker 24 and Compose 2.20 or later are required. Upgrade Docker and Compose before retrying.")


@contextmanager
def _directory_lock(directory: Path, create: bool):
    import fcntl

    if create:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise GatewayError("The deployment directory is not private. Choose an owned directory with mode 0700.")
    with os.fdopen(os.open(directory / ".lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600), "r+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise GatewayError("Another Gateway command is using this directory. Wait for it to finish and try again.") from None
        yield


def _write(path: Path, content: str):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def _private_text(path: Path) -> str:
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), encoding="utf-8") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 65536:
            raise GatewayError("One of the Gateway files is not private. Restore the owned file with mode 0600.")
        return handle.read(65537)


def _state(directory: Path, requested_port: int | None, create: bool) -> dict:
    path = directory / "installation.json"
    if path.exists() or path.is_symlink():
        try:
            state = json.loads(_private_text(path))
            deployment_id = state.get("deployment_id") if isinstance(state, dict) else None
            valid_deployment_id = (
                isinstance(deployment_id, str)
                and str(uuid.UUID(deployment_id, version=4)) == deployment_id
            )
        except (json.JSONDecodeError, ValueError):
            raise GatewayError("The Gateway installation record is invalid. Restore the original installation.json.") from None
        if (not isinstance(state, dict)
                or set(state) not in ({"deployment_id", "port"}, {"deployment_id", "port", "portal", "tenant_id"})
                or not valid_deployment_id
                or ("portal" in state and not all(
                    isinstance(state[name], str) and state[name] for name in ("portal", "tenant_id")
                ))):
            raise GatewayError("The Gateway installation record is invalid. Restore the original installation.json.")
        port = state["port"]
        if requested_port is not None and requested_port != port:
            raise GatewayError("This installation already uses a different port. Reuse its port or select a new directory.")
    elif create:
        port = requested_port if requested_port is not None else 8792
        state = {"deployment_id": str(uuid.uuid4()), "port": port}
    else:
        raise GatewayError("This directory has no Gateway installation. Run agenticdome gateway up first.")
    if type(port) is not int or not 1024 <= port <= 65535:
        raise GatewayError("Choose a local Gateway port between 1024 and 65535.")
    return state


def _login(root: Path) -> tuple[str, str, str]:
    try:
        from .login import read_login_session
        session = read_login_session(root, required_scope="gateway:deploy")
        portal, tenant, token = (session[key] for key in ("portal", "tenant_id", "access_token"))
        workload = session.get("workload_uuid")
        scopes = session.get("scopes")
        if not all(isinstance(value, str) for value in (portal, tenant, token)):
            raise ValueError()
        parts = urlsplit(portal)
        loopback_http = parts.scheme == "http" and parts.hostname == "127.0.0.1"
        if (parts.scheme != "https" and not loopback_http
                or not re.fullmatch(r"[a-zA-Z0-9.-]+(?::[0-9]+)?", parts.netloc)
                or re.search(r"\s", portal) or not parts.hostname or parts.username or parts.password
                or (parts.port is not None and parts.port < 1)
                or parts.path not in {"", "/"} or parts.query or parts.fragment
                or not _IDENTIFIER.fullmatch(tenant) or not token or re.search(r"\s", token)
                or scopes not in (None, ["gateway:deploy"], ("gateway:deploy",))
                or workload not in {None, ""}):
            raise ValueError()
    except (ImportError, TypeError, KeyError, ValueError, RuntimeError, OSError):
        raise GatewayError("A Gateway deployment login is required. Run agenticdome login --scope gateway:deploy.") from None
    return portal.rstrip("/"), tenant, token


def _bind_installation(directory: Path, state: dict, portal: str, tenant: str):
    recorded_portal, recorded_tenant = state.get("portal"), state.get("tenant_id")
    if isinstance(recorded_portal, str):
        recorded_portal = recorded_portal.rstrip("/")
    recorded = (recorded_portal, recorded_tenant)
    legacy = directory / "runtime.env"
    if recorded == (None, None) and (legacy.exists() or legacy.is_symlink()):
        settings = _parse_runtime_environment(_private_text(legacy))
        legacy_portal, legacy_tenant = settings.get("CONTROL_PLANE_URL"), settings.get("TENANT_ID")
        if isinstance(legacy_portal, str):
            legacy_portal = legacy_portal.rstrip("/")
        recorded = (legacy_portal, legacy_tenant)
        if not all(isinstance(value, str) and value for value in recorded):
            raise GatewayError(
                "This legacy Gateway bundle is missing its tenant binding. "
                "Restore runtime.env from the original installation or use a new directory."
            )
    if recorded not in {(None, None), (portal, tenant)}:
        raise GatewayError("This directory belongs to another tenant or control plane. Use the original login or a new directory.")
    if "portal" not in state:
        state.update(portal=portal, tenant_id=tenant)
        _write(directory / "installation.json", json.dumps(state) + "\n")


def _signing_keys(directory: Path, *, create: bool) -> tuple[str, str]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    path = directory / "runtime-signing.pem"
    if not path.exists() and not path.is_symlink():
        if not create:
            raise GatewayError("The Gateway runtime signing key is missing. Restore runtime-signing.pem from the original installation.")
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        _write(path, pem.decode("ascii"))
    try:
        private = _private_text(path).encode("ascii")
    except (OSError, UnicodeError):
        raise GatewayError(
            "The Gateway runtime signing key is missing or unreadable. "
            "Restore runtime-signing.pem from the original installation."
        ) from None
    try:
        key = serialization.load_pem_private_key(private, password=None)
    except (TypeError, ValueError):
        raise GatewayError("The Gateway runtime signing key is invalid. Restore runtime-signing.pem.") from None
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != 2048:
        raise GatewayError("The Gateway runtime signing key is invalid. Restore runtime-signing.pem.")
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(private).decode("ascii"), base64.b64encode(public).decode("ascii")


def _bundle(directory: Path, state: dict, prepared: dict, environment: dict):
    runtime = {
        "image": prepared["sidecar_image"], "env_file": ["runtime.env"], "user": "10001:10001",
        "read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        "restart": "unless-stopped",
        "tmpfs": ["/tmp:rw,nosuid,nodev,size=256m,mode=1777", "/keys:rw,nosuid,nodev,size=1m,mode=0700,uid=10001,gid=10001"],
        "depends_on": {"redis": {"condition": "service_healthy"}},
    }
    gateway = {
        **runtime, "ports": [f"127.0.0.1:{state['port']}:8000"],
        "healthcheck": {
            "test": ["CMD", "python", "-c",
                     "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/readiness', timeout=3)"],
            "interval": "10s", "timeout": "5s", "retries": 6, "start_period": "60s",
        },
    }
    redis = {
        "image": prepared["redis_image"], "user": "redis", "restart": "unless-stopped", "read_only": True,
        "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        "volumes": ["runtime-data:/data"],
        "command": ["redis-server", "--appendonly", "yes"],
        "healthcheck": {"test": ["CMD", "redis-cli", "ping"], "interval": "5s", "timeout": "3s", "retries": 10},
    }
    workers = {
        "behavior-worker": {**runtime, "command": ["python", "-m", "app.behavior_worker"]},
        "identity-worker": {**runtime, "command": ["python", "-m", "app.identity_sync_worker"]},
        "telemetry-worker": {**runtime, "command": ["python", "-m", "app.telemetry_worker"]},
    }
    portal = environment["CONTROL_PLANE_URL"]
    environment = {
        **environment,
        "LARAVEL_API_URL": f"{portal}/api/internal/sync-agent",
        "LARAVEL_AGENT_LOOKUP_URL": f"{portal}/api/internal/get-agent",
        "TRUST_UPSTREAM_REPORT_URL": f"{portal}/api/internal/trust-delta",
        "A2A_DECISION_JWT_ALG": "RS256", "A2A_TOKEN_STATEFUL_ENFORCEMENT": "true",
        "A2A_TOKEN_STATE_REQUIRE_REDIS": "true", "A2A_ALLOW_UNREGISTERED_LEGACY_TOKENS": "false",
        "A2A_ALLOW_THUMBPRINT_ONLY_PROOF": "false", "BEHAVIOR_ENFORCEMENT_ENABLED": "true",
        "BEHAVIOR_REQUIRE_REDIS": "true", "BEHAVIOR_PROCESSING_MODE": "redis_stream",
        "IDENTITY_SYNC_MODE": "redis_stream", "TELEMETRY_EXPORT_MODE": "redis_stream",
        "TELEMETRY_PUSH_ENABLED": "true", "THREAT_SIGNATURE_REQUIRE_SIGNED_BUNDLES": "true",
        "THREAT_SIGNATURE_REQUIRE_PRIVATE_BUNDLE": "true", "TOOL_PROVENANCE_REQUIRE_SIGNED_BUNDLES": "true",
    }
    with tempfile.TemporaryDirectory(prefix=".bundle-", dir=directory) as staging:
        candidate = Path(staging)
        _write(candidate / "runtime.env", "".join(f"{key}={value}\n" for key, value in environment.items()))
        _write(candidate / "compose.json", json.dumps(
            {"services": {"gateway": gateway, "redis": redis, **workers}, "volumes": {"runtime-data": {}}}, indent=2,
        ) + "\n")
        try:
            _compose(candidate, state, "config", "--quiet")
        except GatewayError:
            raise GatewayError("Compose rejected the generated Gateway bundle. Check your Compose version and try again.") from None
        for filename in ("runtime.env", "compose.json"):
            os.replace(candidate / filename, directory / filename)


def _existing_bundle(directory: Path) -> dict[str, bytes] | None:
    files = ("runtime.env", "compose.json")
    if not all((directory / name).exists() or (directory / name).is_symlink() for name in files):
        return None
    try:
        return {name: _private_text(directory / name).encode("utf-8") for name in files}
    except (GatewayError, OSError, UnicodeError):
        return None


def _restore_bundle(directory: Path, bundle: dict[str, bytes]):
    for name, content in bundle.items():
        _write(directory / name, content.decode("utf-8"))


def _remove_candidate_bundle(directory: Path):
    for name in ("runtime.env", "compose.json"):
        try:
            (directory / name).unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass


def _compose(directory: Path, state: dict, *args: str, timeout: int = 30):
    _private_text(directory / "compose.json")
    _private_text(directory / "runtime.env")
    _command(
        "--host", _DOCKER_HOST, "compose", "--project-directory", str(directory), "--env-file", "/dev/null",
        "--project-name", f"agenticdome-gateway-{state['deployment_id']}", "--file", str(directory / "compose.json"),
        *args, timeout=timeout,
    )


def _wait_for_runtime(state: dict, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while True:
        try:
            health = _request(f"http://127.0.0.1:{state['port']}/health/readiness")
            if health.get("ready") is True and health.get("runtime_instance_id") == state["deployment_id"]:
                return True
        except GatewayError:
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(2)


def _revoked_assignment(result: dict, proof: dict, tenant: str, release: str, generation: str | None) -> bool:
    if (
        result.get("deployment_id") != proof["deployment_id"]
        or result.get("tenant_id") != tenant
    ):
        return False
    reported = result.get("deployment_generation")
    sidecar = result.get("sidecar_id")
    return (
        result.get("state") == "revoked"
        and result.get("release_id") == release
        and isinstance(generation, str)
        and generation != ""
        and reported == generation
        and sidecar in {None, f"gateway-{proof['deployment_id']}"}
    )


def _healthy_assignment(result: dict, proof: dict, tenant: str, release: str, generation: str | None) -> bool:
    if (
        result.get("deployment_id") != proof["deployment_id"]
        or result.get("tenant_id") != tenant
    ):
        return False
    reported = result.get("deployment_generation")
    if _revoked_assignment(result, proof, tenant, release, generation):
        raise GatewayRevokedError("This Gateway installation was revoked. Contact your tenant manager.")
    if result.get("sidecar_id") != f"gateway-{proof['deployment_id']}":
        return False
    if result.get("release_id") != release or result.get("state") != "healthy":
        return False
    return isinstance(generation, str) and generation != "" and reported == generation


def _wait_for_assignment(
    portal: str, token: str, proof: dict, tenant: str, release: str, generation: str | None, seconds: float,
) -> bool:
    deadline = time.monotonic() + seconds
    while True:
        result = _request(portal + _API + "/status", token=token, data=proof)
        if _healthy_assignment(result, proof, tenant, release, generation):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(5)


def _persistent_key(directory: Path, file: str, *, create: bool = True) -> str:
    path = directory / file
    if not path.exists() and not path.is_symlink():
        if not create:
            raise GatewayError(f"The Gateway key is missing. Restore the private {file} file from the original installation.")
        _write(path, secrets.token_urlsafe(32))
    try:
        key = _private_text(path)
    except (OSError, UnicodeError):
        raise GatewayError(f"The Gateway key is missing or unreadable. Restore the private {file} file.") from None
    if not _SECRET.fullmatch(key):
        raise GatewayError(f"The Gateway key is invalid. Restore the private {file} file.")
    return key


def _existing_key(directory: Path, file: str) -> str:
    try:
        key = _private_text(directory / file)
    except (OSError, UnicodeError):
        raise GatewayError(f"The Gateway key is missing or unreadable. Restore the private {file} file.") from None
    if not _SECRET.fullmatch(key):
        raise GatewayError(f"The Gateway key is invalid. Restore the private {file} file.")
    return key


def _installation_key(directory: Path, token: str, *, create: bool) -> str:
    key = _persistent_key(directory, "installation.key", create=create)
    if hmac.compare_digest(key, token):
        raise GatewayError("The Gateway installation key is invalid. Restore the private installation.key file.")
    return key


def _private_identity_locked(directory: Path, state: dict) -> bool:
    path = directory / "private-identity.json"
    if not path.exists() and not path.is_symlink():
        return False
    try:
        marker = json.loads(_private_text(path))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise GatewayError(
            "The Gateway private identity marker is invalid. Restore private-identity.json from the original installation."
        ) from None
    if not isinstance(marker, dict) or set(marker) != {"deployment_id"} or marker["deployment_id"] != state["deployment_id"]:
        raise GatewayError(
            "The Gateway private identity marker no longer matches this installation. "
            "Restore private-identity.json from the original installation."
        )
    return True


def _public_key_b64(value: str) -> bool:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        return False
    if not decoded.startswith(b"-----BEGIN PUBLIC KEY-----"):
        return False
    try:
        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        load_pem_public_key(decoded)
    except (TypeError, ValueError):
        return False
    return True


def _runtime_environment_mismatch() -> GatewayError:
    return GatewayError(
        "The local Gateway runtime environment no longer matches the approved bundle. "
        "Run agenticdome gateway up to repair the installation."
    )


def _parse_runtime_environment(content: str) -> dict[str, str]:
    settings = {}
    for line in content.splitlines():
        if not line:
            continue
        if "=" not in line:
            raise _runtime_environment_mismatch()
        key, value = line.split("=", 1)
        if key in settings:
            raise _runtime_environment_mismatch()
        settings[key] = value
    return settings


def _runtime_environment(directory: Path) -> dict[str, str]:
    try:
        return _parse_runtime_environment(_private_text(directory / "runtime.env"))
    except (FileNotFoundError, OSError, UnicodeError):
        raise GatewayError(
            "The local Gateway configuration is missing or unreadable. "
            "Run agenticdome gateway up to repair the installation."
        ) from None


def _require_runtime_signing_binding(directory: Path, runtime: dict[str, str]):
    try:
        _, public = _signing_keys(directory, create=False)
    except GatewayError:
        raise
    except (OSError, UnicodeError):
        raise GatewayError(
            "The Gateway runtime signing key is missing or unreadable. "
            "Restore runtime-signing.pem from the original installation."
        ) from None
    if runtime.get("A2A_DECISION_PUBLIC_KEY_B64") != public:
        raise GatewayError(
            "The local Gateway runtime signing key no longer matches this installation. "
            "Run agenticdome gateway up to repair the installation."
        )


def _require_runtime_environment_binding(runtime: dict[str, str], portal: str):
    derived = {
        "LARAVEL_API_URL": f"{portal}/api/internal/sync-agent",
        "LARAVEL_AGENT_LOOKUP_URL": f"{portal}/api/internal/get-agent",
        "TRUST_UPSTREAM_REPORT_URL": f"{portal}/api/internal/trust-delta",
    }
    expected = {
        **derived,
        "AG_MODE": "sidecar",
        "AGENTICDOME_ACTION_GATEWAY_ENABLED": "true",
        "REDIS_HOST": "redis://redis:6379/0",
        "FASTAPI_WORKERS": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "A2A_DECISION_JWT_ALG": "RS256",
        "A2A_TOKEN_STATEFUL_ENFORCEMENT": "true",
        "A2A_TOKEN_STATE_REQUIRE_REDIS": "true",
        "A2A_ALLOW_UNREGISTERED_LEGACY_TOKENS": "false",
        "A2A_ALLOW_THUMBPRINT_ONLY_PROOF": "false",
        "BEHAVIOR_ENFORCEMENT_ENABLED": "true",
        "BEHAVIOR_REQUIRE_REDIS": "true",
        "BEHAVIOR_PROCESSING_MODE": "redis_stream",
        "IDENTITY_SYNC_MODE": "redis_stream",
        "TELEMETRY_EXPORT_MODE": "redis_stream",
        "TELEMETRY_PUSH_ENABLED": "true",
        "THREAT_SIGNATURE_REQUIRE_SIGNED_BUNDLES": "true",
        "THREAT_SIGNATURE_REQUIRE_PRIVATE_BUNDLE": "true",
        "TOOL_PROVENANCE_REQUIRE_SIGNED_BUNDLES": "true",
    }
    if any(runtime.get(key) != value for key, value in expected.items()):
        raise GatewayError(
            "The local Gateway runtime environment no longer matches the approved bundle. "
            "Run agenticdome gateway up to repair the installation."
        )


def _compose_binding(directory: Path, state: dict, release: str) -> tuple[str, str]:
    try:
        compose = json.loads(_private_text(directory / "compose.json"))
        services = compose["services"]
        service_names = set(services)
        gateway = services["gateway"]
        redis_service = services["redis"]
        sidecar = gateway["image"]
        redis = redis_service["image"]
        worker_images = [
            services[name]["image"] for name in ("behavior-worker", "identity-worker", "telemetry-worker")
        ]
        worker_commands = {
            name: services[name]["command"] for name in ("behavior-worker", "identity-worker", "telemetry-worker")
        }
    except (FileNotFoundError, OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError):
        raise GatewayError(
            "The local Gateway Docker bundle is missing or unreadable. "
            "Run agenticdome gateway up to repair the installation."
        ) from None
    expected_worker_commands = {
        "behavior-worker": ["python", "-m", "app.behavior_worker"],
        "identity-worker": ["python", "-m", "app.identity_sync_worker"],
        "telemetry-worker": ["python", "-m", "app.telemetry_worker"],
    }
    runtime_tmpfs = [
        "/tmp:rw,nosuid,nodev,size=256m,mode=1777",
        "/keys:rw,nosuid,nodev,size=1m,mode=0700,uid=10001,gid=10001",
    ]
    runtime_dependency = {"redis": {"condition": "service_healthy"}}
    gateway_healthcheck = {
        "test": ["CMD", "python", "-c",
                 "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/readiness', timeout=3)"],
        "interval": "10s", "timeout": "5s", "retries": 6, "start_period": "60s",
    }
    redis_healthcheck = {"test": ["CMD", "redis-cli", "ping"], "interval": "5s", "timeout": "3s", "retries": 10}
    runtime_hardening = {
        "env_file": ["runtime.env"],
        "user": "10001:10001",
        "read_only": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "restart": "unless-stopped",
        "tmpfs": runtime_tmpfs,
        "depends_on": runtime_dependency,
    }
    redis_hardening = {
        "user": "redis",
        "read_only": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "restart": "unless-stopped",
        "volumes": ["runtime-data:/data"],
    }
    expected_services = {"gateway", "redis", "behavior-worker", "identity-worker", "telemetry-worker"}
    expected_compose_keys = {"services", "volumes"}
    expected_gateway_keys = {*runtime_hardening, "image", "ports", "healthcheck"}
    expected_worker_keys = {*runtime_hardening, "image", "command"}
    expected_redis_keys = {*redis_hardening, "image", "command", "healthcheck"}
    runtime_services = [
        gateway,
        *(services[name] for name in ("behavior-worker", "identity-worker", "telemetry-worker")),
    ]
    if (
        service_names != expected_services
        or set(compose) != expected_compose_keys
        or set(gateway) != expected_gateway_keys
        or any(set(services[name]) != expected_worker_keys for name in ("behavior-worker", "identity-worker", "telemetry-worker"))
        or set(redis_service) != expected_redis_keys
        or not all(isinstance(image, str) and _IMAGE.fullmatch(image) for image in (sidecar, redis, *worker_images))
        or any(image != sidecar for image in worker_images)
        or worker_commands != expected_worker_commands
        or any(
            any(service.get(key) != value for key, value in runtime_hardening.items())
            for service in runtime_services
        )
        or any(redis_service.get(key) != value for key, value in redis_hardening.items())
        or gateway.get("ports") != [f"127.0.0.1:{state['port']}:8000"]
        or any("ports" in services[name] for name in ("behavior-worker", "identity-worker", "telemetry-worker", "redis"))
        or redis_service.get("command") != ["redis-server", "--appendonly", "yes"]
        or gateway.get("healthcheck") != gateway_healthcheck
        or redis_service.get("healthcheck") != redis_healthcheck
        or compose.get("volumes") != {"runtime-data": {}}
    ):
        raise GatewayError(
            "The local Gateway Docker bundle is missing or unreadable. "
            "Run agenticdome gateway up to repair the installation."
        )
    return hashlib.sha256("\n".join((release, sidecar, redis)).encode("ascii")).hexdigest(), sidecar.split("@", 1)[1]


def _validate_local_bundle_for_compose(directory: Path, state: dict) -> None:
    try:
        runtime = _runtime_environment(directory)
    except (FileNotFoundError, UnicodeError):
        raise GatewayError(
            "The local Gateway configuration is missing or unreadable. "
            "Run agenticdome gateway up to repair the installation."
        ) from None
    portal = runtime.get("CONTROL_PLANE_URL", "").rstrip("/")
    if (
        runtime.get("SIDECAR_RUNTIME_INSTANCE_ID") != state["deployment_id"]
        or runtime.get("SIDECAR_ID") != f"gateway-{state['deployment_id']}"
        or not _IDENTIFIER.fullmatch(runtime.get("TENANT_ID", ""))
        or not _IDENTIFIER.fullmatch(runtime.get("CONTROL_PLANE_ID", ""))
        or not portal
        or not runtime.get("AGENTICDOME_RELEASE_ID")
    ):
        raise GatewayError(
            "The local Gateway configuration no longer matches this installation. "
            "Run agenticdome gateway up to repair the installation."
        )
    if (
        ("tenant_id" in state and runtime.get("TENANT_ID") != state["tenant_id"])
        or ("portal" in state and portal != str(state["portal"]).rstrip("/"))
    ):
        raise GatewayError(
            "The local Gateway configuration no longer matches this tenant. "
            "Run agenticdome gateway up to repair the installation."
        )
    _require_runtime_environment_binding(runtime, portal)
    generation, image_digest = _compose_binding(directory, state, runtime["AGENTICDOME_RELEASE_ID"])
    if (
        runtime.get("SIDECAR_DEPLOYMENT_GENERATION") != generation
        or runtime.get("AGENTICDOME_IMAGE_DIGEST") != image_digest
        or not _public_key_b64(runtime.get("CONTROL_PLANE_PUBLIC_KEY_B64", ""))
        or not _SECRET.fullmatch(runtime.get("SERVICE_SECRET", ""))
        or hmac.compare_digest(runtime.get("SERVICE_SECRET", ""), _existing_key(directory, "installation.key"))
    ):
        raise GatewayError(
            "The local Gateway runtime identity no longer matches this installation. "
            "Run agenticdome gateway up to repair the installation."
        )
    _require_runtime_signing_binding(directory, runtime)


def _enrol(root: Path, directory: Path, state: dict, *, docker: bool) -> tuple[dict, dict, dict, str]:
    existing_bound_installation = "portal" in state or "tenant_id" in state
    portal, tenant, token = _login(root)
    _bind_installation(directory, state, portal, tenant)
    release_artifacts = any((directory / name).exists() or (directory / name).is_symlink() for name in (
        "runtime.env", "compose.json", "gateway-values.json", "gateway-secrets.json",
    ))
    identity_marker = directory / "private-identity.json"
    private_identity_locked = _private_identity_locked(directory, state)
    private_identity_complete = all((directory / name).exists() or (directory / name).is_symlink() for name in (
        "installation.key", "runtime-signing.pem",
    ))
    create_private = (
        not release_artifacts
        and not private_identity_locked
        and (not existing_bound_installation or not private_identity_complete)
    )
    proof = {
        "deployment_id": state["deployment_id"],
        "installation_key": _installation_key(directory, token, create=create_private),
    }
    private, public = _signing_keys(directory, create=create_private)
    if not private_identity_locked:
        _write(identity_marker, json.dumps({"deployment_id": state["deployment_id"]}) + "\n")
    prepared = _request(portal + _API + "/prepare", token=token, data=proof)
    if prepared.get("deployment_id") != state["deployment_id"] or not all(
        isinstance(prepared.get(name), str) and _IMAGE.fullmatch(prepared[name]) and ":latest@" not in prepared[name]
        for name in ("sidecar_image", "redis_image")
    ):
        raise GatewayError("The control plane did not provide digest-pinned images for this installation.")
    release = prepared.get("release_id", "")
    code = prepared.get("enrollment_code", "")
    if not isinstance(release, str) or not _IDENTIFIER.fullmatch(release):
        raise GatewayError("The control plane did not identify the approved Gateway release.")
    if not isinstance(code, str) or not _CODE.fullmatch(code):
        raise GatewayError("The control plane did not provide a valid Gateway enrolment code.")
    if docker:
        for name in ("sidecar_image", "redis_image"):
            _command("--host", _DOCKER_HOST, "pull", prepared[name], timeout=300)
    enrolled = _request(portal + _API + "/redeem", token=token, data={
        **proof, "enrollment_code": code, "runtime_public_key_b64": public,
    })
    sidecar, secret, plane, signer = (enrolled.get(key, "") for key in (
        "sidecar_id", "service_token", "control_plane_id", "control_plane_public_key_b64",
    ))
    if (enrolled.get("deployment_id") != state["deployment_id"] or enrolled.get("tenant_id") != tenant
            or enrolled.get("release_id") != release
            or any(enrolled.get(name) != prepared[name] for name in ("sidecar_image", "redis_image"))
            or not all(isinstance(value, str) for value in (sidecar, secret, plane, signer))
            or sidecar != f"gateway-{state['deployment_id']}" or not _IDENTIFIER.fullmatch(plane) or not _SECRET.fullmatch(secret)
            or hmac.compare_digest(secret, token)
            or hmac.compare_digest(secret, proof["installation_key"])
            or len(signer) > 8192 or not _public_key_b64(signer)):
        raise GatewayError("The control plane did not return credentials bound to this Gateway installation.")
    generation = hashlib.sha256(
        "\n".join((release, prepared["sidecar_image"], prepared["redis_image"])).encode("ascii")
    ).hexdigest()
    return prepared, {
        "SIDECAR_ID": sidecar, "TENANT_ID": tenant, "CONTROL_PLANE_ID": plane, "CONTROL_PLANE_URL": portal,
        "SIDECAR_RUNTIME_INSTANCE_ID": state["deployment_id"], "SIDECAR_DEPLOYMENT_GENERATION": generation,
        "A2A_DECISION_PRIVATE_KEY_B64": private, "A2A_DECISION_PUBLIC_KEY_B64": public,
        "AGENTICDOME_RELEASE_ID": release,
        "CONTROL_PLANE_PUBLIC_KEY_B64": signer, "SERVICE_SECRET": secret,
        "AGENTICDOME_IMAGE_DIGEST": prepared["sidecar_image"].split("@", 1)[1],
    }, proof, token


def _up(root: Path, directory: Path, state: dict) -> str:
    _check_prerequisites()
    previous_bundle = _existing_bundle(directory)
    if previous_bundle is not None:
        try:
            _validate_local_bundle_for_compose(directory, state)
        except GatewayError:
            previous_bundle = None
    activated_candidate = False
    try:
        prepared, environment, proof, token = _enrol(root, directory, state, docker=True)
    except GatewayRevokedError:
        try:
            _compose(directory, state, "down")
        except GatewayError:
            pass
        if previous_bundle is not None:
            _restore_bundle(directory, previous_bundle)
        else:
            _remove_candidate_bundle(directory)
        raise
    try:
        _bundle(directory, state, prepared, {
            **environment, "AG_MODE": "sidecar", "AGENTICDOME_ACTION_GATEWAY_ENABLED": "true",
            "REDIS_HOST": "redis://redis:6379/0", "FASTAPI_WORKERS": "1", "PYTHONDONTWRITEBYTECODE": "1",
        })
        _compose(directory, state, "up", "-d", "--no-build", "--pull", "never", timeout=180)
        activated_candidate = True
        if not _wait_for_runtime(state, 120):
            raise GatewayError("The Gateway started but the runtime is still waiting for readiness. Run agenticdome gateway status to check it.")
        if not _wait_for_assignment(
            environment["CONTROL_PLANE_URL"], token, proof, environment["TENANT_ID"], prepared["release_id"],
            environment["SIDECAR_DEPLOYMENT_GENERATION"], 120,
        ):
            raise GatewayError("The local Gateway is ready but its signed assignment is pending. Check the Gateway installation in the console.")
    except GatewayError as exc:
        if isinstance(exc, GatewayRevokedError):
            try:
                _compose(directory, state, "down")
            except GatewayError:
                pass
            if previous_bundle is not None:
                _restore_bundle(directory, previous_bundle)
            else:
                _remove_candidate_bundle(directory)
        elif previous_bundle is not None:
            _restore_bundle(directory, previous_bundle)
            try:
                _compose(directory, state, "up", "-d", "--no-build", "--pull", "never", timeout=180)
            except GatewayError:
                pass
        else:
            if activated_candidate:
                try:
                    _compose(directory, state, "down")
                except GatewayError:
                    pass
            _remove_candidate_bundle(directory)
        raise
    return f"Gateway runtime ready on port {state['port']} and assigned to your tenant."


def _status(root: Path, directory: Path, state: dict) -> str:
    if not _wait_for_runtime(state, 0):
        _raise_revoked_assignment_if_reported(root, directory, state)
        raise GatewayError("The local Gateway is not ready. Run agenticdome gateway up to repair the installation.")
    portal, tenant, token = _login(root)
    _bind_installation(directory, state, portal, tenant)
    try:
        runtime = _runtime_environment(directory)
    except (FileNotFoundError, UnicodeError):
        raise GatewayError(
            "The local Gateway configuration is missing or unreadable. "
            "Run agenticdome gateway up to repair the installation."
        ) from None
    if (
        runtime.get("TENANT_ID") != tenant
        or runtime.get("CONTROL_PLANE_URL", "").rstrip("/") != portal
        or runtime.get("SIDECAR_RUNTIME_INSTANCE_ID") != state["deployment_id"]
        or not runtime.get("AGENTICDOME_RELEASE_ID")
    ):
        raise GatewayError(
            "The local Gateway configuration no longer matches this tenant. "
            "Run agenticdome gateway up to repair the installation."
        )
    _require_runtime_environment_binding(runtime, portal)
    generation, image_digest = _compose_binding(directory, state, runtime.get("AGENTICDOME_RELEASE_ID", ""))
    if runtime.get("SIDECAR_DEPLOYMENT_GENERATION") != generation:
        raise GatewayError(
            "The local Gateway configuration no longer matches its approved release. "
            "Run agenticdome gateway up to repair the installation."
        )
    if (
        runtime.get("SIDECAR_ID") != f"gateway-{state['deployment_id']}"
        or not _IDENTIFIER.fullmatch(runtime.get("CONTROL_PLANE_ID", ""))
        or not _public_key_b64(runtime.get("CONTROL_PLANE_PUBLIC_KEY_B64", ""))
        or runtime.get("AGENTICDOME_IMAGE_DIGEST") != image_digest
        or not _SECRET.fullmatch(runtime.get("SERVICE_SECRET", ""))
        or hmac.compare_digest(runtime.get("SERVICE_SECRET", ""), token)
        or hmac.compare_digest(runtime.get("SERVICE_SECRET", ""), _existing_key(directory, "installation.key"))
    ):
        raise GatewayError(
            "The local Gateway runtime identity no longer matches this installation. "
            "Run agenticdome gateway up to repair the installation."
        )
    _require_runtime_signing_binding(directory, runtime)
    result = _request(portal + _API + "/status", token=token, data={
        "deployment_id": state["deployment_id"], "installation_key": _installation_key(directory, token, create=False),
    })
    if _healthy_assignment(
        result, {"deployment_id": state["deployment_id"]}, tenant, runtime.get("AGENTICDOME_RELEASE_ID", ""),
        runtime.get("SIDECAR_DEPLOYMENT_GENERATION"),
    ):
        return f"Gateway runtime ready on port {state['port']} and assigned to your tenant."
    raise GatewayError("The local Gateway is ready but its signed assignment is pending. Run agenticdome gateway up to repair the installation.")


def _prove(root: Path, directory: Path, state: dict, output: Path | None) -> str:
    if not _wait_for_runtime(state, 0):
        raise GatewayError("The local Gateway is not ready. Run agenticdome gateway up to repair the installation.")
    try:
        runtime = _runtime_environment(directory)
    except (FileNotFoundError, UnicodeError):
        raise GatewayError(
            "The local Gateway configuration is missing or unreadable. "
            "Run agenticdome gateway up to repair the installation."
        ) from None
    gateway_id = runtime.get("SIDECAR_ID", "")
    token = runtime.get("SERVICE_SECRET", "")
    if not gateway_id.startswith("gateway-") or not _SECRET.fullmatch(token):
        raise GatewayError("The local Gateway runtime credential is missing. Run agenticdome gateway up to repair the installation.")
    nonce = secrets.token_hex(32)
    result = _request(f"http://127.0.0.1:{state['port']}/gateway/v1/selftest/{gateway_id}", token=token, data={"nonce": nonce})
    proof = result.get("proof")
    claims = result.get("claims")
    if (not isinstance(proof, str) or not proof or not isinstance(claims, dict)
            or claims.get("iss") != "agenticdome-action-gateway"
            or claims.get("aud") != "agenticdome-control-plane"
            or claims.get("schema") != "agenticdome.gateway-selftest-proof.v1"
            or claims.get("gateway_id") != gateway_id
            or claims.get("sidecar_id") != gateway_id
            or claims.get("route_id") != "agenticdome.selftest"
            or claims.get("nonce") != nonce
            or not isinstance(claims.get("config_sha256"), str)
            or not _CODE.fullmatch(claims["config_sha256"])
            or claims.get("internal_only") is not True
            or claims.get("excluded_from_metrics") is not True
            or claims.get("excluded_from_siem") is not True
            or claims.get("upstream_requests_sent") != 0
            or claims.get("internal_echo_requests") != 1):
        raise GatewayError("The Gateway self-test did not return a valid proof.")
    decisions = claims.get("decisions")
    expected = [("selftest.allow", "ALLOWED"), ("selftest.block", "BLOCKED")]
    if not isinstance(decisions, list) or [
        (item.get("name"), item.get("actual")) for item in decisions if isinstance(item, dict)
    ] != expected:
        raise GatewayError("The Gateway self-test did not prove both allowed and blocked decisions.")
    if any(not isinstance(item, dict) or not isinstance(item.get("decision_id"), str) or not item["decision_id"] for item in decisions):
        raise GatewayError("The Gateway self-test proof is missing retained decision evidence.")
    for item, (name, _) in zip(decisions, expected):
        if (not isinstance(item, dict)
                or item.get("route_id") != "agenticdome.selftest"
                or item.get("decision_id") != _selftest_decision_id(name, claims)
                or not isinstance(item.get("retained_decision_id"), str)
                or not item["retained_decision_id"]):
            raise GatewayError("The Gateway self-test proof is not bound to this runtime path.")
    retained_ids = [item["retained_decision_id"] for item in decisions]
    if len(set(retained_ids)) != len(retained_ids):
        raise GatewayError("The Gateway self-test proof reused retained decision evidence.")
    proof_ids = {item["decision_id"] for item in decisions}
    if any(retained_id in proof_ids for retained_id in retained_ids):
        raise GatewayError("The Gateway self-test proof is missing retained runtime evidence.")
    _verify_selftest_proof_signature(proof, claims, runtime)
    target = (output or (root / ".agenticdome" / "gateway" / "selftest-proof.json")).expanduser().absolute()
    if target.exists() and not target.is_file():
        raise GatewayError("Choose a regular file for the Gateway proof output.")
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _write(target, json.dumps({"proof": proof, "claims": claims}, indent=2, sort_keys=True) + "\n")
    return f"Gateway decision path proven. Self-test proof written to {target}. This does not prove each customer route."


def _selftest_decision_id(action: str, claims: dict) -> str:
    bound = "|".join((
        "agenticdome.gateway-selftest-proof.v1",
        "agenticdome.selftest",
        action,
        str(claims.get("tenant_id") or ""),
        str(claims.get("gateway_id") or ""),
        str(claims.get("sidecar_id") or ""),
        str(claims.get("config_sha256") or ""),
        str(claims.get("nonce") or ""),
    ))
    return "agenticdome.selftest:" + action + ":" + hashlib.sha256(bound.encode("utf-8")).hexdigest()


def _b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _verify_selftest_proof_signature(proof: str, claims: dict, runtime: dict[str, str]) -> None:
    try:
        header_b64, payload_b64, signature_b64 = proof.split(".", 2)
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(signature_b64)
        public_key_pem = base64.b64decode(runtime["A2A_DECISION_PUBLIC_KEY_B64"], validate=True)
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        public_key = serialization.load_pem_public_key(public_key_pem)
        public_key.verify(signature, f"{header_b64}.{payload_b64}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    except (KeyError, ValueError, TypeError, json.JSONDecodeError, ImportError):
        raise GatewayError("The Gateway self-test did not return a valid proof.") from None
    except Exception:
        raise GatewayError("The Gateway self-test proof is not signed by this runtime.") from None
    if header.get("alg") != "RS256" or payload != claims:
        raise GatewayError("The Gateway self-test did not return a valid proof.")


def _raise_revoked_assignment_if_reported(root: Path, directory: Path, state: dict) -> None:
    try:
        portal, tenant, token = _login(root)
        _bind_installation(directory, state, portal, tenant)
        runtime = _runtime_environment(directory)
        if (
            runtime.get("TENANT_ID") != tenant
            or runtime.get("CONTROL_PLANE_URL", "").rstrip("/") != portal
            or runtime.get("SIDECAR_RUNTIME_INSTANCE_ID") != state["deployment_id"]
        ):
            return
        _validate_local_bundle_for_compose(directory, state)
        result = _request(portal + _API + "/status", token=token, data={
            "deployment_id": state["deployment_id"],
            "installation_key": _installation_key(directory, token, create=False),
        })
    except GatewayRevokedError:
        raise
    except GatewayError:
        return
    if _revoked_assignment(
        result,
        {"deployment_id": state["deployment_id"]},
        tenant,
        runtime.get("AGENTICDOME_RELEASE_ID", ""),
        runtime.get("SIDECAR_DEPLOYMENT_GENERATION"),
    ):
        raise GatewayRevokedError("This Gateway installation was revoked. Contact your tenant manager.")


def _helm_prepare(root: Path, directory: Path, state: dict, namespace: str) -> str:
    if not _NAMESPACE.fullmatch(namespace):
        raise GatewayError("Choose a valid Kubernetes namespace using lowercase letters, digits and hyphens.")
    target = directory / "helm-namespace.txt"
    namespace_bound = target.exists() or target.is_symlink()
    if target.exists() or target.is_symlink():
        if _private_text(target) != namespace:
            raise GatewayError("This directory belongs to another Kubernetes namespace. Use a new directory for a new installation.")

    prepared, environment, _, _ = _enrol(root, directory, state, docker=False)
    if not namespace_bound:
        _write(target, namespace)
    redis_key = _persistent_key(directory, "redis.key")
    runtime_secrets = {
        "SERVICE_SECRET": environment["SERVICE_SECRET"],
        "A2A_DECISION_PRIVATE_KEY_B64": environment["A2A_DECISION_PRIVATE_KEY_B64"],
        "REDIS_HOST": f"redis://:{redis_key}@{_HELM_RELEASE}-redis:6379/0",
    }
    secret_checksum = hashlib.sha256(json.dumps(
        {"runtime": runtime_secrets, "redis": {"REDISCLI_AUTH": redis_key}},
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")).hexdigest()
    values = {
        "namespace": namespace, "sidecarImage": prepared["sidecar_image"], "redisImage": prepared["redis_image"],
        "secretChecksum": secret_checksum,
        "installation": {
            "id": state["deployment_id"], "tenant": environment["TENANT_ID"],
            "controlPlane": environment["CONTROL_PLANE_ID"], "portal": environment["CONTROL_PLANE_URL"],
            "portalSigningKey": environment["CONTROL_PLANE_PUBLIC_KEY_B64"],
            "runtimeSigningKey": environment["A2A_DECISION_PUBLIC_KEY_B64"], "release": prepared["release_id"],
        },
    }
    secrets_manifest = {"apiVersion": "v1", "kind": "List", "items": [
        {"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
         "metadata": {"name": _HELM_RELEASE + "-runtime", "namespace": namespace},
         "data": {key: base64.b64encode(value.encode()).decode() for key, value in runtime_secrets.items()}},
        {"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
         "metadata": {"name": _HELM_RELEASE + "-redis", "namespace": namespace},
         "data": {"REDISCLI_AUTH": base64.b64encode(redis_key.encode()).decode()}},
    ]}
    _write(directory / "gateway-secrets.json", json.dumps(secrets_manifest, indent=2) + "\n")
    _write(directory / "gateway-values.json", json.dumps(values, indent=2) + "\n")
    return f"Gateway enrolled. Private Kubernetes files are ready in {directory}. Apply the Secret and install the Helm chart in {namespace}."


def run_gateway(root: Path, args) -> str:
    helm = args.gateway_command == "helm-prepare"
    name = "gateway-kubernetes" if helm else "gateway"
    directory = (args.directory or root / ".agenticdome" / name).expanduser().absolute()
    up = args.gateway_command == "up"
    try:
        with _directory_lock(directory, create=up or helm):
            other = directory / ("compose.json" if helm else "helm-namespace.txt")
            if other.exists() or other.is_symlink():
                raise GatewayError("This directory belongs to a different Gateway installation type. Choose another directory.")
            state = _state(directory, getattr(args, "port", None), create=up or helm)
            if helm:
                return _helm_prepare(root, directory, state, args.namespace)
            if up:
                return _up(root, directory, state)
            if args.gateway_command == "down":
                _local_docker()
                _validate_local_bundle_for_compose(directory, state)
                _compose(directory, state, "down")
                return "Gateway stopped. Configuration and runtime data retained."
            if args.gateway_command == "prove":
                return _prove(root, directory, state, args.output)
            return _status(root, directory, state)
    except (OSError, ValueError, KeyError, TypeError):
        raise GatewayError("The local Gateway configuration could not be loaded. Verify the directory and its private files.") from None

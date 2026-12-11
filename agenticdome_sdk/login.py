"""Browser-approved developer credentials for local management commands."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .connect import _request, approve_cli_device

SCOPES = ("gateway:deploy", "workload:login")
_SERVICE = "AgenticDome CLI developer login"
_SCHEMA = "agenticdome.developer-session.v1"
_MAX_BYTES = 8192


class LoginError(RuntimeError):
    pass


def _origin(url: str, *, local_http: bool = False, approval: bool = False) -> str:
    parts = urlsplit(url)
    if (re.search(r"[\x00-\x20\x7f\\]", url) or parts.username is not None or parts.password is not None
            or not parts.hostname or parts.port == 0 or parts.fragment
            or (parts.scheme != "https" and not (
                local_http and parts.scheme == "http" and parts.hostname in {"127.0.0.1", "::1"}
            ))
            or (approval and parts.path != "/agentguard/connect/device")
            or (not approval and (parts.path not in {"", "/"} or parts.query))):
        raise LoginError("Use an HTTPS AgenticDome portal origin.")
    return f"{parts.scheme}://{parts.netloc.lower()}"


def _keychain():
    try:
        import keyring
        backend = keyring.get_keyring()
        # Accept only OS-backed implementations, never third-party plaintext keyrings.
        if type(backend).__module__ in {
            "keyring.backends.SecretService", "keyring.backends.macOS",
            "keyring.backends.Windows", "keyring.backends.kwallet", "keyring.backends.libsecret",
        }:
            return backend
    except Exception:
        pass
    return None


def _check_private(info: os.stat_result, *, directory: bool = False) -> None:
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
        raise LoginError("The developer login storage path is unsafe.")
    if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise LoginError("Developer login storage must be private and owned by the current user.")


@contextmanager
def _locked(root: Path):
    directory = Path.home() / ".agenticdome-login"
    directory.mkdir(mode=0o700, exist_ok=True)
    _check_private(directory.lstat(), directory=True)
    account = hashlib.sha256(os.fsencode(root.resolve())).hexdigest()
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(directory / (account + ".lock"), flags, 0o600), "r+b") as handle:
        _check_private(os.fstat(handle.fileno()))
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX)
        yield account, directory / (account + ".json")


def _read(account: str, path: Path, keychain) -> dict:
    try:
        raw = keychain.get_password(_SERVICE, account) if keychain else None
    except Exception:
        raw = None
    if raw is None and os.name == "posix":
        try:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(path, flags), encoding="utf-8") as handle:
                info = os.fstat(handle.fileno())
                _check_private(info)
                if info.st_size > _MAX_BYTES:
                    raise LoginError("The stored developer login is invalid.")
                raw = handle.read(_MAX_BYTES + 1)
        except FileNotFoundError:
            pass
    if not raw:
        raise LoginError("Run agenticdome login for this directory first.")
    if len(raw) > _MAX_BYTES:
        raise LoginError("The stored developer login is invalid.")
    return json.loads(raw)


def _write(account: str, path: Path, keychain, session: dict) -> str:
    content = json.dumps(session, separators=(",", ":"))
    if keychain is not None:
        try:
            keychain.set_password(_SERVICE, account, content)
        except Exception:
            try:
                if keychain.get_password(_SERVICE, account) is not None:
                    raise LoginError("The OS keychain could not be updated. Unlock it and try again.")
            except LoginError:
                raise
            except Exception:
                raise LoginError("The OS keychain could not be updated. Unlock it and try again.") from None
        else:
            path.unlink(missing_ok=True)
            return "OS keychain"
    if os.name != "posix":
        raise LoginError("A working OS keychain is required on this system.")
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".login-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)
    return "private file (0600)"


def _expiry(value: str) -> datetime:
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError()
    return result


def _validate(session: dict, scope: str) -> None:
    if (not isinstance(session, dict) or session.get("schema") != _SCHEMA
            or session.get("token_type") != "Bearer" or session.get("scopes") != [scope]
            or not isinstance(session.get("tenant_id"), str)
            or not re.fullmatch(r"[A-Za-z0-9_:.@-]{1,128}", session["tenant_id"])
            or not re.fullmatch(r"[0-9]{1,20}\|[A-Za-z0-9_.-]{1,128}", session.get("access_token", ""))
            or not re.fullmatch(r"[A-Za-z0-9]{96}", session.get("refresh_token", ""))
            or _origin(session["portal"], local_http=True) != session["portal"]
            or _expiry(session["expires_at"]) > _expiry(session["refresh_expires_at"])):
        raise LoginError("The developer login has an invalid scope or credential binding.")
    workload = session.get("workload_uuid")
    if (scope == "gateway:deploy" and workload is not None) or (
        scope == "workload:login" and (not isinstance(workload, str) or str(uuid.UUID(workload)) != workload)
    ):
        raise LoginError("The developer login has an invalid workload binding.")


def read_login_session(root: Path, required_scope: str) -> dict:
    """Give a management command a scoped, current bearer for this directory."""
    if required_scope not in SCOPES:
        raise LoginError("An explicit developer scope is required.")
    try:
        with _locked(root) as (account, path):
            keychain = _keychain()
            session = _read(account, path, keychain)
            _validate(session, required_scope)
            now = datetime.now(timezone.utc)
            if _expiry(session["expires_at"]) <= now + timedelta(seconds=30):
                if _expiry(session["refresh_expires_at"]) <= now:
                    raise LoginError("The developer login expired. Run agenticdome login again.")
                try:
                    rotated = _request(
                        session["portal"] + "/api/agentguard/login/refresh",
                        {"refresh_token": session["refresh_token"]}, no_redirect=True, timeout=10,
                    )
                except (RuntimeError, OSError, ValueError):
                    raise LoginError("Could not refresh the developer login. Run agenticdome login again if it has expired.") from None
                rotated["portal"] = session["portal"]
                _validate(rotated, required_scope)
                if any(rotated[key] != session[key] for key in ("tenant_id", "workload_uuid", "refresh_expires_at")):
                    raise LoginError("The refreshed developer login changed its binding.")
                if _expiry(rotated["expires_at"]) <= datetime.now(timezone.utc):
                    raise LoginError("The developer login expired. Run agenticdome login again.")
                _write(account, path, keychain, rotated)
                session = rotated
    except (AttributeError, KeyError, OSError, TypeError, ValueError, json.JSONDecodeError):
        raise LoginError("Could not read the developer login. Check storage permissions or log in again.") from None
    return {key: session[key] for key in ("portal", "tenant_id", "workload_uuid", "access_token")}


def run_login(root: Path, args) -> dict:
    try:
        portal = _origin(args.portal, local_http=args.allow_insecure_http)
        workload = str(uuid.UUID(args.workload)) if args.workload else None
        if (args.scope == "workload:login") != (workload is not None):
            raise LoginError("Use --workload UUID with the workload:login scope only.")

        def confirm_approval_origin(url: str) -> None:
            if _origin(url, approval=True, local_http=args.allow_insecure_http) != portal:
                raise LoginError("The browser approval link used a different portal.")

        try:
            session = approve_cli_device(
                portal, {"scope": args.scope, "workload_uuid": workload}, no_browser=args.no_browser,
                developer_login=True, validate_browser_url=confirm_approval_origin,
            )
        except LoginError:
            raise
        except (RuntimeError, OSError, ValueError):
            raise LoginError("The portal could not complete device approval. Run agenticdome login again.") from None
        if session is None:
            raise LoginError("Device approval expired. Run agenticdome login again.")
        session["portal"] = portal
        _validate(session, args.scope)
        if session["workload_uuid"] != workload or _expiry(session["expires_at"]) <= datetime.now(timezone.utc):
            raise LoginError("The approved developer session was expired or bound to a different workload.")
        with _locked(root) as (account, path):
            storage = _write(account, path, _keychain(), session)
    except (AttributeError, KeyError, OSError, TypeError, ValueError):
        raise LoginError("Could not save the developer login. Check the portal, workload and private storage.") from None
    return {key: session[key] for key in ("portal", "tenant_id", "workload_uuid", "scopes", "expires_at")} | {
        "credential_storage": storage,
    }

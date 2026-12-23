"""Keep recent attachment reports in the local user's private cache."""

import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path
from time import time
from uuid import uuid4

SCHEMA = "agenticdome.python-hooks.v1"
_NODE_SCHEMA = "agenticdome.typescript-hooks.v1"
_NODE_REPORT = re.compile(r"ts-(\d+)-(\d+)")
_MAX_REPORTS = 128
_MAX_BYTES = 64 * 1024
_WORKLOAD_ENV = "AGENTICDOME_HOOK_WORKLOAD"
_LAUNCH_ENV = "AGENTICDOME_HOOK_LAUNCH"
_START_ENV = "AGENTICDOME_HOOK_STARTED_AT"


def workload_key(root: Path) -> str:
    return hashlib.sha256(os.fsencode(root.resolve())).hexdigest()


def launch_environment(root: Path) -> dict[str, str]:
    return {_WORKLOAD_ENV: workload_key(root), _LAUNCH_ENV: uuid4().hex, _START_ENV: str(time())}


def launch_details():
    launch = os.getenv(_LAUNCH_ENV, "")
    if re.fullmatch(r"[a-f0-9]{32}", launch):
        try:
            started = float(os.getenv(_START_ENV, ""))
            if 0 < started <= time():
                return launch, started
        except ValueError:
            pass
    return uuid4().hex, time()


def _cache_directory(key: str, *, create: bool = False) -> Path:
    configured = Path(os.environ.get("XDG_CACHE_HOME", ""))
    cache = configured if configured.is_absolute() else Path.home() / ".cache"
    path = cache / "agenticdome" / "hooks" / key
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise OSError("The hook report cache must be a directory")
    if os.name == "posix" and (info.st_mode & 0o077 or info.st_uid != os.getuid()):
        raise OSError("The hook report cache must be private")
    return path


def _recent_files(directory: Path):
    files = []
    for path in directory.glob("*.json"):
        if not path.stem.isdecimal() and _NODE_REPORT.fullmatch(path.stem) is None:
            continue
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode):
            files.append((info.st_mtime_ns, path))
    return [path for _, path in sorted(files, reverse=True)]


def save(report: dict) -> None:
    key = os.environ.get(_WORKLOAD_ENV, "")
    try:
        if not re.fullmatch(r"[a-f0-9]{64}", key):
            key = workload_key(Path.cwd())
        cache = _cache_directory(key, create=True)
        path = cache / f"{os.getpid()}.json"
        first = not path.exists()
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=cache, delete=False) as handle:
            temporary = Path(handle.name)
            try:
                json.dump(report, handle)
                handle.close()
                temporary.replace(path)
            finally:
                temporary.unlink(missing_ok=True)
        if first:
            for old_report in _recent_files(cache)[_MAX_REPORTS:]:
                old_report.unlink(missing_ok=True)
    except OSError:
        # Report persistence is an optional local surface. The startup stream
        # still carries attachment state when the cache is unavailable.
        pass


def status(root: Path) -> dict:
    workers = []
    supervisors = []
    state = "empty"
    try:
        cache = _cache_directory(workload_key(root))
        for path in _recent_files(cache)[:_MAX_REPORTS]:
            try:
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                with os.fdopen(os.open(path, flags), "rb") as handle:
                    if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                        continue
                    content = handle.read(_MAX_BYTES + 1)
                if len(content) > _MAX_BYTES:
                    continue
                row = json.loads(content)
                if not isinstance(row, dict) or not isinstance(row.get("observed_at"), (int, float)):
                    continue
                if path.stem.isdecimal():
                    valid = row.get("schema") == SCHEMA and row.get("pid") == int(path.stem)
                else:
                    match = _NODE_REPORT.fullmatch(path.stem)
                    valid = (
                        match is not None and row.get("schema") == _NODE_SCHEMA
                        and row.get("pid") == int(match[1]) and row.get("thread_id") == int(match[2])
                    )
                if not valid:
                    continue
                keys = ("schema", "pid", "thread_id", "observed_at", "launch_id", "started_at", "hooked", "skipped", "not_found",
                        "not_available", "disabled", "observe_queue", "canary_proof")
                target = supervisors if row.get("process_role") == "supervisor" else workers
                target.append({key: row[key] for key in keys if key in row})
            except (OSError, ValueError):
                continue
    except FileNotFoundError:
        pass
    except OSError:
        state = "cache_unavailable"
    return {
        "schema": "agenticdome.python-hook-status.v1", "state": "seen" if workers else state,
        "workers": workers, "new_since_last_start": _new_hooks(workers),
        **({"supervisors": supervisors} if supervisors else {}),
    }


def _new_hooks(workers):
    launches = {}
    for worker in workers:
        identifier, started_at = worker.get("launch_id"), worker.get("started_at")
        if not isinstance(identifier, str) or not isinstance(started_at, (int, float)) or not 0 < started_at <= time():
            continue
        _, hooks = launches.setdefault(identifier, (started_at, {}))
        entries = worker.get("hooked")
        for entry in entries if isinstance(entries, list) else ():
            if isinstance(entry, dict) and all(isinstance(entry.get(key), str) for key in ("framework", "entry_point")):
                hooks.setdefault((entry["framework"], entry["entry_point"]), entry)
    newest = sorted(launches.values(), key=lambda row: row[0], reverse=True)[:2]
    if len(newest) < 2:
        return []
    current, previous = newest[0][1], newest[1][1]
    return [current[key] for key in sorted(current.keys() - previous.keys())]

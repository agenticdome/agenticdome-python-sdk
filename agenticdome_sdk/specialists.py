"""Optional, bounded specialist discovery. Names are hints, never authority."""
from __future__ import annotations

import ast
import json
import os
import re
import threading
from pathlib import Path

_FIELDS = ("id", "framework", "parent", "tool", "task")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.:-]{0,95}")
_SECRET = re.compile(r"(?:admi_|addc_|sk-|ghp_|github_pat_|AKIA|eyJ)|[A-Fa-f0-9]{32}", re.I)


def valid(value):
    return type(value) is str and bool(_NAME.fullmatch(value)) and not _SECRET.search(value)


def _row(source, item):
    if (not isinstance(item, dict) or set(item) - set(_FIELDS) or not valid(item.get("id"))
            or not all(valid(value) for value in item.values()) or len(item.get("framework", "")) > 64):
        raise ValueError("Use stable, non-secret caller and task identifiers only.")
    return dict(item, source=source)


def manifest(root):
    """Only the fixed, regular project file is read. Never import application code."""
    path = root / "agenticdome.specialists.json"
    if not path.exists():
        return []
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 32768:
        raise ValueError("Use a regular specialist manifest of at most 32 KiB.")
    data = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(data, dict) or set(data) != {"schema", "specialists"}
            or data["schema"] != "agenticdome.specialists.v1"
            or not isinstance(data["specialists"], list) or len(data["specialists"]) > 40):
        raise ValueError("Expected agenticdome.specialists.v1 and up to 40 specialists.")
    rows = [_row("manifest", item) for item in data["specialists"]]
    if any(not row.get("framework") for row in rows):
        raise ValueError("Each specialist declaration needs a framework.")
    return rows


def inspect_config(text, found):
    """Read literal IDs from agents.json and routing keys from agent_routes.json."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return
    if not isinstance(data, dict):
        return
    routes = data.get("routes")
    agents = data.get("agents")
    if isinstance(agents, list):
        for entry in agents:
            if len(found) >= 41:
                return
            if not isinstance(entry, dict) or not valid(entry.get("id")):
                continue
            row = {"id": entry["id"], "source": "definition"}
            if valid(entry.get("framework")) and len(entry["framework"]) <= 64:
                row["framework"] = entry["framework"]
            if row not in found:
                found.append(row)
    if isinstance(routes, dict):
        for label in routes:
            if len(found) >= 41:
                return
            row = {"id": label, "source": "route"}
            if valid(label) and row not in found:
                found.append(row)


def inspect_tree(tree, found):
    """Python literal definitions only. Handler labels are not necessarily agent IDs."""
    modules = {node.module.split(".")[0] for node in tree.body if isinstance(node, ast.ImportFrom) and node.module}
    modules.update(a.name.split(".")[0] for node in tree.body if isinstance(node, ast.Import) for a in node.names)

    def add(source, **fields):
        if len(found) >= 41 or not valid(fields.get("id")):
            return
        row = _row(source, {k: v for k, v in fields.items() if valid(v) and (k != "framework" or len(v) <= 64)})
        if row not in found:
            found.append(row)

    for node in ast.walk(tree):
        if len(found) >= 41:
            break
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Dict):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(getattr(t, "id", "") in {"AGENT_HANDLERS", "AGENT_ROUTES", "SPECIALISTS", "AGENTS"} for t in targets):
                for key in node.value.keys:
                    add("route", id=getattr(key, "value", None))
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "id", None) or getattr(node.func, "attr", "")
        args = {k.arg: k.value.value for k in node.keywords if isinstance(k.value, ast.Constant)}
        if name in {"Agent", "AssistantAgent", "ConversableAgent", "LlmAgent"}:
            framework = "openai_agents_sdk" if "agents" in modules and "crewai" not in modules else None
            add("definition", id=args.get("agent_id") or args.get("name") or args.get("id"), framework=framework)
        elif name == "add_node" and node.args:
            add("route", id=getattr(node.args[0], "value", None))
        elif name in {"authorize_manager_handoff", "a2a_authorize_tool", "mesh_validate", "guardrail_validate", "enrol_identity"}:
            add("definition", id=args.get("specialist_agent_id") or args.get("agent_id"),
                parent=args.get("manager_agent_id") or args.get("source_agent_id"),
                tool=args.get("tool_name"), framework=args.get("platform") or args.get("framework"))


# Keep collection local to this process. Only a signed startup report can deliver it.
_rows = []
_lock = threading.Lock()
_notify = None
_opted = None


def enabled():
    global _opted
    if "AGENTICDOME_SPECIALIST_DISCOVERY" in os.environ:
        return os.environ["AGENTICDOME_SPECIALIST_DISCOVERY"] == "1"
    if _opted is None:
        try:
            from ._startup_report import _small_file
            state = json.loads(_small_file(Path(".agenticdome/connect-session.json"), 16384, private=True))
            _opted = (state.get("schema") == "agenticdome.connect-state.v1" and state.get("specialists") is True
                      and all(os.getenv(env, state[key]) == state[key] for env, key in (
                          ("AGENTICDOME_WORKLOAD_UUID", "workload_uuid"), ("AGENTICDOME_TENANT_ID", "tenant_id"),
                          ("AGENTICDOME_CONTROL_PLANE_URL", "portal"))))
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            _opted = False
    return _opted


def register_specialist(agent_id, framework, *, parent=None, tool=None, task=None):
    """Call at registration time for custom handler registries. Never pass arguments or user data."""
    return observe("startup", agent_id, framework, parent=parent, tool=tool, task=task)


def register_handlers(handlers, framework, *, parent=None):
    """Publish exact caller IDs from an application-owned registry. Never inspect or run handlers."""
    if not enabled() or type(handlers) is not dict:
        return 0
    from itertools import islice
    return sum(register_specialist(name, framework, parent=parent) for name in islice(handlers, 41))


def observe(source, agent_id, framework, **extra):
    try:
        if not enabled() or not framework or source not in ("startup", "framework", "runtime"):
            return False
        row = _row(source, dict(id=agent_id, framework=framework, **{k: v for k, v in extra.items() if v}))
        with _lock:
            if row in _rows:
                return False
            _rows.insert(0, row)
            del _rows[41:]
        if _notify:
            _notify()
        return True
    except Exception:
        # Inventory must never interrupt the protected operation.
        return False


def bind(notify):
    global _notify
    _notify = notify


def snapshot():
    if not enabled():
        return []
    with _lock:
        return list(_rows)


def _after_fork():
    global _lock, _notify
    _lock = threading.Lock()
    _notify = None


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)

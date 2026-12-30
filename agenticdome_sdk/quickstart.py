"""Source-free recommendations for Connect. Never execute a discovered command."""
from __future__ import annotations

import ast
import importlib.metadata
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from .hook_catalog import FRAMEWORK_HOOK_CATALOG, certification_label, version_satisfies_certification

# Construct suggestions locally from known launchers. Never copy a package script,
# command line, path, source string, URL or tool argument into the assessment.
STARTS = {
    "app": "python app.py", "main": "python main.py", "agent": "python agent.py",
    "server": "python server.py", "client": "python client.py",
    "node": "node server.js", "node_client": "node client.js", "npm": "npm start",
}


class Signals:
    def __init__(self):
        self.starts = set()
        self.bootstrap = False
        self.launcher = False
        self.node_client = False
        self.custom = False
        self.fastmcp = False
        self.client = False
        self.desktop = False
        self.include_tool_inputs = False
        self.tool_inputs = []
        self.include_specialists = False
        self.specialists = []

    def observe(self, relative, text):
        parts = Path(relative).parts
        if any(p in {"tests", "test", "examples", "fixtures"} for p in parts):
            return
        if relative == "package.json":
            try:
                scripts = json.loads(text).get("scripts", {})
                if isinstance(scripts.get("start"), str):
                    self.starts.add("npm")
            except (ValueError, AttributeError, RecursionError):
                pass
        if relative in {"server.js", "client.js"}:
            self.starts.add("node" if relative == "server.js" else "node_client")
        if relative.endswith((".js", ".ts", ".mjs", ".tsx")):
            self.node_client |= "@modelcontextprotocol/sdk/client" in text
            self.custom |= bool(re.search(r"\b(?:dispatchTool|executeTool|invokeTool)\s*\(", text))
        if self.include_specialists and parts[-1] in {"agents.json", "agent_routes.json"}:
            from .specialists import inspect_config
            inspect_config(text, self.specialists)
        if relative.endswith(".json") and '"mcpServers"' in text:
            self.desktop = True
        if not relative.endswith(".py"):
            return
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            return
        if self.include_specialists:
            from .specialists import inspect_tree
            inspect_tree(tree, self.specialists)
        if self.include_tool_inputs:
            _collect_inputs(tree, self.tool_inputs)
        # Detect a service that already invokes the launcher in a wrapper.
        for node in ast.walk(tree):
            if isinstance(node, (ast.Tuple, ast.List)) and len(node.elts) >= 3:
                first, run, separator = node.elts[:3]
                if (isinstance(run, ast.Constant) and run.value == "run"
                        and isinstance(separator, ast.Constant) and separator.value == "--"
                        and ((isinstance(first, ast.Constant) and first.value == "agenticdome")
                             or (isinstance(first, ast.Name) and "agenticdome" in text))):
                    self.launcher = True
        modules = set()
        functions = set()
        for node in tree.body:
            if isinstance(node, ast.Import):
                modules.update(a.asname or a.name for a in node.names if a.name in {"agenticdome", "agenticdome_sdk"})
            if isinstance(node, ast.ImportFrom):
                if node.module in {"agenticdome", "agenticdome_sdk"}:
                    functions.update(a.asname or a.name for a in node.names if a.name == "protect")
                if node.module in {"mcp", "mcp.client.session"}:
                    self.client |= any(a.name == "ClientSession" for a in node.names)
                self.fastmcp |= node.module == "mcp.server.fastmcp" and any(a.name == "FastMCP" for a in node.names)
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                fn = node.value.func
                self.bootstrap |= (isinstance(fn, ast.Name) and fn.id in functions) or (
                    isinstance(fn, ast.Attribute) and fn.attr == "protect"
                    and isinstance(fn.value, ast.Name) and fn.value.id in modules)
            if (isinstance(node, ast.If) and isinstance(node.test, ast.Compare)
                    and isinstance(node.test.left, ast.Name) and node.test.left.id == "__name__"
                    and len(node.test.ops) == 1 and isinstance(node.test.ops[0], ast.Eq)
                    and isinstance(node.test.comparators[0], ast.Constant)
                    and node.test.comparators[0].value == "__main__"):
                key = Path(relative).stem
                if STARTS.get(key) == "python " + relative:
                    self.starts.add(key)
        self.custom |= any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name in {
            "dispatch_tool", "execute_tool", "invoke_tool", "run_tool", "guarded_tool_executor",
        } for n in ast.walk(tree))


def _node_version(root, package):
    path = root / "node_modules" / package / "package.json"
    try:
        if path.stat().st_size <= 262144:
            return json.loads(path.read_text(encoding="utf-8")).get("version")
    except (OSError, ValueError, AttributeError, RecursionError):
        pass
    return None


def assess(report, facts, root, fixed=False):
    from .auto import _TARGETS
    available = {t.framework for t in _TARGETS.values()}
    frameworks = {item["key"] for item in report["frameworks"]}
    mcp = report.get("mcp_protection", {})
    roles = set(mcp.get("roles", []))
    if facts.client or facts.node_client:
        roles.add("client")
    if facts.fastmcp:
        roles.add("server")
    if mcp.get("detected") or roles or facts.desktop:
        frameworks.add("mcp")
    candidates = frameworks & available
    reasons = []
    if "mcp" in frameworks:
        if not (facts.client or facts.node_client or facts.fastmcp):
            candidates.discard("mcp")
        if (not (facts.client or facts.node_client or facts.fastmcp) or roles & {"gateway", "host"}
                or ("server" in roles and not facts.fastmcp) or facts.desktop
                or mcp.get("bypass_findings")):
            reasons.append("routing")
    versions = {}
    for key in sorted(candidates):
        if key == "mcp" and facts.node_client:
            for package in ("agenticdome-sdk", "@modelcontextprotocol/sdk"):
                versions[package] = _node_version(root, package)
                if not versions[package]:
                    reasons.append("dependencies")
            # Match the TypeScript preload contract (src/auto.ts).
            if versions["@modelcontextprotocol/sdk"] != "1.32.1":
                reasons.append("dependencies")
                versions["@modelcontextprotocol/sdk"] = "Check installed version against the certified 1.32.1 client"
            if not (facts.client or facts.fastmcp):
                continue
        for package, limits in FRAMEWORK_HOOK_CATALOG[key]["packages"].items():
            try:
                version = importlib.metadata.version(package)
            except importlib.metadata.PackageNotFoundError:
                version = None
            versions[package] = version
            if not version or version_satisfies_certification(version, limits) is not True:
                reasons.append("dependencies")
                versions[package] = f"{version or 'missing'} (requires {certification_label(limits)})"
    existing = report.get("existing_integration", {})
    explicit = existing.get("sdk_call_candidates", 0) + existing.get("local_wrapper_call_candidates", 0)
    if facts.custom or frameworks - available - {"custom-python", "mcp"} or (not candidates and "routing" not in reasons):
        reasons.append("custom")
    if existing.get("python_parse_gaps"):
        reasons.append("scope")
    if explicit:
        reasons.append("existing")
    starts = set(facts.starts)
    if "npm" in starts:
        starts -= {"node", "node_client"}
    target = report.get("launch_target")
    if target and re.fullmatch(r"(?:app|main):[a-zA-Z_][a-zA-Z_0-9]*", target):
        starts.add("python -m uvicorn " + target)
    if len(starts) != 1 and not facts.launcher and (candidates or "routing" not in reasons):
        reasons.append("entrypoint")
    method = ("launcher" if facts.launcher else
              "existing" if facts.bootstrap else
              "protect" if fixed and "python" in report["languages"] else
              "manual" if fixed else
              "gateway" if not candidates and "routing" in reasons else "run")
    start = next(iter(starts)) if len(starts) == 1 else None
    command = STARTS.get(start, start)
    if method in {"gateway", "launcher"}:
        command = None
    elif method == "run" and command:
        command = "agenticdome run -- " + command
    return {
        "method": method, "reasons": sorted(set(reasons)),
        "automatic": len(candidates), "explicit": min(100000, explicit),
        "mcp": "mcp" in frameworks, "roles": sorted(roles & {"gateway", "host", "client", "server"}),
        "frameworks": sorted(frameworks), "packages": versions, "command": command,
    }


def origin(url, local=False):
    u = urlsplit(url)
    if (not u.hostname or u.username is not None or u.password is not None or u.query or u.fragment
            or u.path not in ("", "/") or "\\" in url or any(c.isspace() for c in url)
            or not (u.scheme == "https" or (local and u.scheme == "http" and u.hostname in {"localhost", "127.0.0.1", "::1"}))):
        raise SystemExit("Use the HTTPS origin of your AgenticDome portal.")
    return url.rstrip("/")


def guidance(plan, session, portal, registration, workload):
    runtime = session["runtime"]
    result = [f"Workload {workload} · tenant {session['tenant_id']} · runtime {runtime['api_base']}"]
    result.append("Set AGENTICDOME_TENANT_ID and AGENTICDOME_API_BASE to the values above in the service environment. Use approved workload identity or load AGENTICDOME_API_KEY from a secret manager. Browser approval is for registration only.")
    if not plan["automatic"]:
        result.append("No supported automatic framework was identified. Startup reporting alone cannot guard custom actions.")
    for family, target in (registration.get("sdk_targets") or {}).items():
        if family == "python" or (family == "typescript" and "agenticdome-sdk" in plan["packages"]):
            result.append(f"Published {family} SDK target: {target}. Compare the local package check and test upgrades before rollout.")
    if not registration.get("sdk_targets"):
        result.append("Release comparison unavailable. Check SDK Health & Updates before deployment.")
    if runtime.get("configuration_pending"):
        result.append("Wait for runtime configuration to finish before testing.")
    if "dependencies" in plan["reasons"]:
        result.append("Resolve the missing or incompatible packages in a test environment before launch.")
    if plan["method"] == "launcher":
        result.append("Existing agenticdome run launcher detected. Confirm the service uses it and keep its normal startup command. Do not wrap it again.")
    elif plan["method"] == "protect":
        result.append("Fixed Python startup: add import agenticdome and agenticdome.protect() before framework imports, then start normally.")
    elif plan["method"] == "existing":
        result.append("Found protect(). Confirm it runs before framework imports in this process. Keep the normal startup command.")
    elif plan["method"] == "manual":
        result.append("Fixed startup: use the supported platform preload or review explicit SDK guards.")
    elif plan["method"] == "run" and not plan["command"]:
        result.append("Confirm the service entry point. Prefix its existing command with agenticdome run -- and keep its arguments.")
    if plan["command"]:
        result.append("Suggested start (confirm the entry point and retain your deployment flags): " + plan["command"])
    if plan["method"] == "manual":
        result.append("Enable your approved platform integration before relying on hooks.")
    if "routing" in plan["reasons"]:
        result.append("For desktop stdio use agenticdome mcp wrap --help. For remote MCP configure the client with the approved Gateway URL. Review custom forwarders in MCP onboarding.")
    if plan["method"] == "manual" or set(plan["reasons"]) & {"custom", "existing", "routing", "scope"}:
        result.append("Review AI Instruction below for uncovered paths. A dependency or entry point issue alone does not require new guards.")
    result.append("Check startup reports. In an enforcing test environment confirm one allowed call runs once, one blocked call runs zero times and both decisions are retained.")
    key = registration.get("workload_key")
    path = "mcp-onboarding" if registration.get("journey") == "mcp" else "onboarding"
    if isinstance(key, str) and re.fullmatch("[a-f0-9]{64}", key):
        stage = "discover" if plan["method"] in {"gateway", "manual"} else "run"
        result.append(f"{portal}/agentguard/{path}?workload={key}#stage-{stage}")
    else:
        result.append("Open SDK Health & Updates and select the registered workload by its SDK ID.")
    return result


def instruction(plan, workload):
    if plan["method"] != "manual" and not set(plan["reasons"]) & {"custom", "existing", "routing", "scope"}:
        return None
    return (
        f"Assess only workload {workload} ({', '.join(plan['frameworks']) or 'unknown framework'}). "
        "First review and update the SDK in a test copy, check dependency compatibility and lock the tested version. "
        f"Keep one startup method ({plan['method']}) and preserve working explicit guards. "
        "Compare signed startup hooks against actual tool dispatch, model inputs, outputs and handoffs. "
        + ("Trace MCP client, server and forwarder calls including returned content and direct routes. " if plan["mcp"] else "")
        + "Add explicit SDK checks only where coverage is missing. Never duplicate a guard or weaken policy. "
        "Exercise harmless allowed and denied actions with a handler spy and match both decisions on the assigned plane. "
        "Record remaining gaps and evidence in AgenticDome_Integration.md using this workload’s portal AI Instruction."
    )


# Only literal identifiers and fixed type labels may cross the Connect boundary.
# Never evaluate annotations, import the inspected project or serialise defaults.
def _collect_inputs(tree, collected):
    def name(value):
        if (isinstance(value, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,79}", value)
                and not re.search(r"(?i)password|secret|token|credential|authorization|cookie|private.?key|api.?key|sk-|ghp_|AKIA", value)):
            return value
        return None

    def literal(node):
        return node.value if isinstance(node, ast.Constant) else None

    types = {"str": "string", "int": "integer", "float": "number", "bool": "boolean",
             "list": "array", "dict": "object", "List": "array", "Dict": "object"}

    def add(tool, source, fields, platform=None):
        if not name(tool) or not fields or len(collected) >= 25:
            return
        row = {"tool": tool, "source": source, "fields": fields}
        if name(platform) and platform == platform.lower():
            row["platform"] = platform
        if row not in collected:
            collected.append(row)

    for node in ast.walk(tree):
        if len(collected) >= 25:
            break
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                fn = dec.func if isinstance(dec, ast.Call) else dec
                label = getattr(fn, "attr", getattr(fn, "id", ""))
                if label not in {"tool", "function_tool", "secure_tool", "tool_guard"}:
                    continue
                opts = {k.arg: literal(k.value) for k in dec.keywords} if isinstance(dec, ast.Call) else {}
                fallback = literal(dec.args[0]) if isinstance(dec, ast.Call) and dec.args else node.name
                tool = opts.get("tool_name", opts.get("name", opts.get("name_override", fallback)))
                fields = []
                positional = node.args.posonlyargs + node.args.args
                required = len(positional) - len(node.args.defaults)
                for i, arg in enumerate(positional + node.args.kwonlyargs):
                    if arg.arg in {"self", "cls", "ctx", "context"} or not name(arg.arg):
                        continue
                    annotation = arg.annotation
                    if isinstance(annotation, ast.Subscript):
                        annotation = annotation.value
                    needed = i < required if i < len(positional) else node.args.kw_defaults[i - len(positional)] is None
                    fields.append({"name": arg.arg, "type": types.get(getattr(annotation, "id", ""), "unknown"),
                                   "required": needed})
                add(tool, "signature", fields[:20], opts.get("tool_platform"))
        elif isinstance(node, ast.Call):
            opts = {k.arg: k.value for k in node.keywords}
            args = opts.get("tool_args")
            if isinstance(args, ast.Dict) and "tool_name" in opts:
                fields = [{"name": literal(key), "type": "unknown"} for key in args.keys if name(literal(key))]
                add(literal(opts["tool_name"]), "call", fields[:20], literal(opts.get("tool_platform")))

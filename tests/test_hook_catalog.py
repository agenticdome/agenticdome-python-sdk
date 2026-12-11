import json
import re
import copy
import tomllib
import pytest
from pathlib import Path

from agenticdome_sdk.hook_catalog import (
    CATALOG_SCHEMA,
    FRAMEWORK_HOOK_CATALOG,
    PUBLISHED_AGENTICDOME_PACKAGES,
    _OPENCLAW_NODE_RANGE,
    catalog_digest,
    framework_contract,
    harness_compatibility_manifest,
    version_satisfies_certification,
)
from agenticdome_sdk.onboarding_cli import FRAMEWORK_MARKERS


PYTHON_SDK_ROOT = Path(__file__).resolve().parents[1]
MONOREPO_SDK_ROOT = PYTHON_SDK_ROOT.parent


def test_action_adapter_catalog_matches_real_python_exports_and_qualifies_npm():
    from agenticdome_sdk import AgenticDomeClient, OwnershipGuard
    contract = framework_contract('custom-python')
    for method in ('execute_http', 'execute_graphql'):
        assert method in contract['attachment_methods']
        assert callable(getattr(AgenticDomeClient, method))
        assert method in harness_compatibility_manifest()['custom_python']['firewall_methods']
    assert callable(OwnershipGuard)
    typescript = framework_contract('typescript')['action_adapters']
    assert typescript['graphql'] == 'executeGraphql'
    assert 'does not certify an npm release' in typescript['qualification']


def test_every_detectable_framework_has_a_versioned_hook_contract() -> None:
    assert CATALOG_SCHEMA == "agenticdome.hook-catalog.v1"
    missing = set(FRAMEWORK_MARKERS) - set(FRAMEWORK_HOOK_CATALOG)
    assert missing == set()
    for key in FRAMEWORK_MARKERS:
        contract = framework_contract(key)
        assert contract is not None
        assert contract["adapter_module"]
        assert contract["attachment_methods"]


def test_harness_manifest_is_derived_for_every_python_contract() -> None:
    manifest = harness_compatibility_manifest()
    assert len(manifest) == 15
    crewai_source = FRAMEWORK_HOOK_CATALOG["crewai"]["packages"]["crewai"]
    crewai_certification = manifest["crewai"]["certified_packages"]["crewai"]
    assert crewai_certification["certified_by"] == "AgenticDome SDK Harness"
    assert crewai_certification["certified_at"]
    assert crewai_certification["certified_min_version"] == crewai_source["min"]
    assert crewai_certification["certified_max_version"] == crewai_source["max"]
    assert manifest["mcp"]["firewall_methods"] == [
        "screen_upstream_prompt",
        "authorize_mcp_tool_call",
        "authorize_mcp_method",
        "sanitize_text",
        "sanitize_mcp_result",
        "review_forwarded_response",
        "forward_with_firewall",
    ]
    assert all(
        certification["certified_at"]
        for row in manifest.values()
        for certification in row["certified_packages"].values()
    )
    assert "CrewAI 1.15.x" in manifest["mcp"]["certified_packages"]["mcp"]["compatibility_note"]
    assert FRAMEWORK_HOOK_CATALOG["mcp"]["label"] == "MCP Host / Gateway Firewall (Python)"
    assert FRAMEWORK_HOOK_CATALOG["mcp"]["integration_scope"] == "external_sdk_host_gateway"
    assert FRAMEWORK_HOOK_CATALOG["mcp"]["external_sdk"]["relationship"] == "certified_dependency"
    assert all(row["catalog_digest"] == catalog_digest() for row in manifest.values())


def test_published_typescript_openclaw_and_mcp_contracts_are_versioned() -> None:
    pyproject = (PYTHON_SDK_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    python_version = re.search(r"(?m)^version\s*=\s*\"([^\"]+)\"", pyproject).group(1)
    typescript_version = PUBLISHED_AGENTICDOME_PACKAGES["agenticdome-sdk"]["version"]
    openclaw_version = PUBLISHED_AGENTICDOME_PACKAGES["agenticdome-openclaw-security"]["version"]


    from agenticdome_sdk.hook_catalog import RELEASE_CANDIDATE_PACKAGES
    published_python = PUBLISHED_AGENTICDOME_PACKAGES["agenticdome-python-sdk"]["version"]
    if published_python != python_version:
        assert RELEASE_CANDIDATE_PACKAGES['agenticdome-python-sdk'] == {'version': python_version, 'status': 'unpublished'}
    assert PUBLISHED_AGENTICDOME_PACKAGES["agenticdome-sdk"]["version"] == typescript_version
    assert PUBLISHED_AGENTICDOME_PACKAGES["agenticdome-openclaw-security"]["version"] == openclaw_version
    for package, metadata in PUBLISHED_AGENTICDOME_PACKAGES.items():
        assert metadata["version"] in metadata["url"], package

    openclaw = framework_contract("openclaw")
    assert openclaw["packages"]["agenticdome-sdk"]["exact"] == typescript_version
    assert openclaw["packages"]["agenticdome-openclaw-security"]["exact"] == openclaw_version
    published_openclaw_version = PUBLISHED_AGENTICDOME_PACKAGES["openclaw"]["version"]
    certified_openclaw_range = openclaw["packages"]["openclaw"]
    assert version_satisfies_certification(published_openclaw_version, certified_openclaw_range)
    assert certified_openclaw_range["max"] == published_openclaw_version
    assert openclaw["native_hooks"] == ["before_agent_run", "before_tool_call", "after_tool_call", "tool_result_persist"]
    # Certification updates this authoritative range from the exact npm release.
    # Do not freeze a second, obsolete Node release literal in Python SDK tests.
    node_range = openclaw["runtime"]["node"]
    assert node_range == _OPENCLAW_NODE_RANGE
    assert all(re.fullmatch(r">=\d+\.\d+\.\d+(?: <\d+)?", branch.strip()) for branch in node_range.split("||"))
    # The public Python checkout has no sibling TypeScript repository. When the
    # release authority has both, prove their certified runtime contracts agree.
    plugin = MONOREPO_SDK_ROOT / "openclaw" / "ts" / "openclaw-agenticdome-security"
    if (plugin / "package.json").is_file():
        manifest = json.loads((plugin / "package.json").read_text(encoding="utf-8"))
        lock = json.loads((plugin / "package-lock.json").read_text(encoding="utf-8"))
        assert node_range == manifest["engines"]["node"]
        assert node_range == lock["packages"][""]["engines"]["node"]
    mcp_ts = framework_contract("mcp", "typescript")
    assert mcp_ts["packages"]["agenticdome-sdk"]["exact"] == typescript_version
    assert mcp_ts["adapter_class"] == "AgenticDomeMCPGateway"
    assert mcp_ts["attachment_methods"] == [
        "forward", "preflight", "mcpToolCall", "mcpGuardrailValidate", "mcpListTools",
    ]
    assert mcp_ts["label"] == "MCP Host / Gateway Firewall (TypeScript)"
    assert mcp_ts["native_hooks"] == []
    assert mcp_ts["protocol_methods"] == ["tools/call", "tools/list"]
    assert mcp_ts["external_sdk"] == {
        "package": "@modelcontextprotocol/sdk",
        "relationship": "not_a_dependency",
        "certification": "not_applicable",
        "note": "AgenticDomeMCPGateway wraps an injected customer MCP transport without depending on it; customer transports may use @modelcontextprotocol/sdk independently.",
    }


def test_typescript_release_versions_do_not_change_python_hook_contract_digest(monkeypatch) -> None:
    before = catalog_digest()
    monkeypatch.setitem(PUBLISHED_AGENTICDOME_PACKAGES["agenticdome-sdk"], "version", "999.0.0")
    monkeypatch.setitem(
        PUBLISHED_AGENTICDOME_PACKAGES["agenticdome-openclaw-security"], "version", "999.0.1"
    )
    assert catalog_digest() == before


def test_python_contract_retains_the_published_1250_binding_identity(monkeypatch) -> None:
    import agenticdome_sdk.hook_catalog as catalog
    fixture = json.loads((PYTHON_SDK_ROOT / "tests/fixtures/python_1250_hook_contract.json").read_text())
    monkeypatch.setattr(catalog, "FRAMEWORK_HOOK_CATALOG", fixture)
    assert catalog_digest() == "sha256:f138edf5cbbb47a77d2f9d268281bf29bd8dbe18a397de1c874b0b066d1d57b4"


def test_certification_dates_and_npm_runtime_changes_do_not_invalidate_python_clients(monkeypatch) -> None:
    import agenticdome_sdk.hook_catalog as catalog
    before = catalog_digest()
    monkeypatch.setattr(catalog, "CATALOG_VERIFIED_AT", "2099-12-31")
    for key in ("typescript", "openclaw", "mcp-ts"):
        changed = copy.deepcopy(FRAMEWORK_HOOK_CATALOG[key])
        changed["packages"] = {"new-package": {"exact": "999.0.0"}}
        changed["runtime"] = {"node": ">=999", "openclaw": "2099.1.1"}
        monkeypatch.setitem(FRAMEWORK_HOOK_CATALOG, key, changed)
    assert catalog_digest() == before


@pytest.mark.parametrize("field,value", [
    ("attachment_methods", ["a_different_hook"]),
    ("packages", {"crewai": {"min": "1.15.5", "max": "999.0.0"}}),
])
def test_changed_python_hook_contract_cannot_reuse_the_legacy_binding(monkeypatch, field, value) -> None:
    before = catalog_digest()
    changed = copy.deepcopy(FRAMEWORK_HOOK_CATALOG["crewai"])
    changed[field] = value
    monkeypatch.setitem(FRAMEWORK_HOOK_CATALOG, "crewai", changed)
    assert catalog_digest() != before


def test_certification_bounds_fail_closed() -> None:
    certified = {"min": "1.2.0", "max": "1.4.0"}
    assert version_satisfies_certification("1.2.0", certified) is True
    assert version_satisfies_certification("1.4.0", certified) is True
    assert version_satisfies_certification("1.4.1", certified) is False
    assert version_satisfies_certification("unknown", certified) is None


def test_mcp_documentation_tracks_certified_range_and_language_specific_scope() -> None:
    mcp = FRAMEWORK_HOOK_CATALOG["mcp"]["packages"]["mcp"]
    range_text = f"mcp>={mcp['min']},<={mcp['max']}"
    with (PYTHON_SDK_ROOT / "pyproject.toml").open("rb") as package:
        extras = tomllib.load(package)["project"]["optional-dependencies"]
    for extra in ("mcp", "all"):
        assert range_text in extras[extra], f"The [{extra}] extra must match the certified MCP range"

    python_readme = (PYTHON_SDK_ROOT / "README.md").read_text(encoding="utf-8")
    python_guide = (PYTHON_SDK_ROOT / "docs" / "mcp-integration.md").read_text(encoding="utf-8")

    assert "(pyproject.toml)" in python_readme
    assert "(../pyproject.toml)" in python_guide
    for guide in (python_readme, python_guide):
        assert not re.search(r"`mcp\s*(?:>=|==|<=)\s*\d", guide), "Read the release's MCP range from package metadata"
    for guide in (python_readme, python_guide):
        assert re.search(
            r"MCP 2\.0 removed the (?:catalogued )?`mcp\.server\.fastmcp` import surface",
            guide,
        )

    typescript_root = MONOREPO_SDK_ROOT / "js" / "agentguard_sdk" / "src"
    if typescript_root.is_dir():
        typescript_readme = (typescript_root / "README.md").read_text(encoding="utf-8")
        typescript_guide = (typescript_root / "docs" / "mcp-integration.md").read_text(encoding="utf-8")
        assert "AgenticDomeMCPGateway" in typescript_readme
        assert "does not open a proxy port" in typescript_readme
        assert "or depend on `@modelcontextprotocol/sdk`" in typescript_readme
        assert "You inject the application's existing stdio" in typescript_guide
        assert "does not depend on or certify" in typescript_guide.replace("\n", " ")

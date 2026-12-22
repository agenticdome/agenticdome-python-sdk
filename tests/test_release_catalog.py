"""Release metadata checks use deterministic registry fixtures in unit tests."""

import importlib.util
import json
from pathlib import Path
import zipfile

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/verify_release_catalog.py"
spec = importlib.util.spec_from_file_location("verify_release_catalog", SCRIPT)
release_catalog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release_catalog)


def snapshot():
    versions = {"agenticdome-python-sdk": "1.2.50", "agenticdome-sdk": "0.6.17",
                "agenticdome-openclaw-security": "1.0.15"}
    return {"schema": "agenticdome.catalog-snapshot.v1", "catalog_schema": "agenticdome.hook-catalog.v1",
            "python_sdk_version": "1.2.51", "published_packages": {
                package: release_catalog.package_row(package, version) for package, version in versions.items()
            }}, versions


@pytest.mark.parametrize("package", ["agenticdome-sdk", "agenticdome-openclaw-security"])
def test_new_registry_release_blocks_stale_catalog(package):
    catalog, versions = snapshot()
    versions[package] = "9.0.0"
    with pytest.raises(ValueError, match="stale or invalid"):
        release_catalog.validate_snapshot(catalog, versions, "1.2.51")


def test_source_candidate_is_separate_from_verified_published_versions():
    catalog, versions = snapshot()
    release_catalog.validate_snapshot(catalog, versions, "1.2.51")
    catalog["published_packages"]["agenticdome-python-sdk"] = release_catalog.package_row("agenticdome-python-sdk", "1.2.51")
    with pytest.raises(ValueError, match="stale or invalid"):
        release_catalog.validate_snapshot(catalog, versions, "1.2.51")
    release_catalog.validate_snapshot(catalog, versions, "1.2.51", "1.2.51")
    with pytest.raises(ValueError, match="must match"):
        release_catalog.validate_snapshot(catalog, versions, "1.2.51", "99.0.0")


def test_correct_version_with_wrong_registry_url_is_rejected():
    catalog, versions = snapshot()
    catalog["published_packages"]["agenticdome-sdk"]["url"] = "https://unverified.example/package"
    with pytest.raises(ValueError, match="stale or invalid"):
        release_catalog.validate_snapshot(catalog, versions, "1.2.51")


def test_registry_responses_must_identify_the_requested_package(monkeypatch):
    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def read(self, limit):
            return json.dumps({"info": {"name": "wrong-package", "version": "1.2.50"}}).encode()
    monkeypatch.setattr(release_catalog.urllib.request, "urlopen", lambda *args, **kwargs: Response())
    with pytest.raises(ValueError, match="requested package"):
        release_catalog.registry_versions()


def test_registry_outage_cannot_be_reported_as_success(monkeypatch):
    def unavailable(*args, **kwargs):
        raise OSError("registry unavailable")
    monkeypatch.setattr(release_catalog.urllib.request, "urlopen", unavailable)
    with pytest.raises(OSError, match="registry unavailable"):
        release_catalog.registry_versions()


def test_source_version_mismatch_is_rejected():
    catalog, versions = snapshot()
    with pytest.raises(ValueError, match="source version"):
        release_catalog.validate_snapshot(catalog, versions, "1.2.52")


def test_registry_success_uses_the_exact_official_package_metadata(monkeypatch):
    _, versions = snapshot()
    calls = []
    class Response:
        def __init__(self, package): self.package = package
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def read(self, limit):
            metadata = {"name": self.package, "version": versions[self.package]}
            return json.dumps({"info": metadata} if self.package == "agenticdome-python-sdk" else metadata).encode()
    def fetch(request, **kwargs):
        calls.append(request.full_url)
        package = next(package for package, (_, url) in release_catalog.REGISTRIES.items() if url == request.full_url)
        return Response(package)
    monkeypatch.setattr(release_catalog.urllib.request, "urlopen", fetch)
    assert release_catalog.registry_versions() == versions
    assert set(calls) == {url for _, url in release_catalog.REGISTRIES.values()}


@pytest.mark.parametrize("change", ["changed", "missing", "added", "changed_template", "unexpected_data", "missing_alias", "changed_alias", "wheel_without_alias"])
def test_matching_version_cannot_hide_wheel_source_drift(tmp_path, change):
    certification_spec = importlib.util.spec_from_file_location("certify_installed_wheel", SCRIPT.with_name("certify_installed_wheel.py"))
    certification = importlib.util.module_from_spec(certification_spec)
    certification_spec.loader.exec_module(certification)
    (tmp_path / "pyproject.toml").write_text(
        '[tool.setuptools]\npy-modules = ["agenticdome"]\n[tool.setuptools.package-data]\nagenticdome_sdk = ["ci_templates/*.yml"]\n', encoding="utf-8"
    )
    alias = tmp_path / "agenticdome.py"
    alias.write_text("from agenticdome_sdk import *\n")
    package = tmp_path / "agenticdome_sdk"
    templates = package / "ci_templates"
    templates.mkdir(parents=True)
    template = templates / "integration.yml"
    template.write_text("name: SDK integration\n", encoding="utf-8")
    (package / "local.yml").write_text("name: Local configuration\n", encoding="utf-8")
    (package / "client.py").write_text("original = True\n")
    wheel = tmp_path / "sdk.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        if change != "wheel_without_alias":
            archive.write(alias, "agenticdome.py")
        archive.writestr("agenticdome_sdk/client.py", "original = True\n")
        archive.write(template, "agenticdome_sdk/ci_templates/integration.yml")
    if change == "wheel_without_alias":
        with pytest.raises(ValueError, match="rebuild the wheel"):
            certification.verify_wheel_source(wheel, tmp_path)
        return
    certification.verify_wheel_source(wheel, tmp_path)
    if change == "missing_alias":
        alias.unlink()
    elif change == "changed_alias":
        alias.write_text("different = True\n")
    elif change == "changed":
        (package / "client.py").write_text("original = False\n")
    elif change == "missing":
        (package / "client.py").unlink()
    elif change == "added":
        (package / "new_hook.py").write_text("added = True\n")
    elif change == "changed_template":
        template.write_text("name: Modified integration\n", encoding="utf-8")
    else:
        with zipfile.ZipFile(wheel, "a") as archive:
            archive.write(package / "local.yml", "agenticdome_sdk/local.yml")
    with pytest.raises(ValueError, match="rebuild the wheel"):
        certification.verify_wheel_source(wheel, tmp_path)

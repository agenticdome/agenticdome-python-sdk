"""Check or refresh release metadata against the official package registries.

Run before packaging. Ordinary SDK calls and unit tests never query registries.
An existing wheel is immutable: use --wheel to check it, never to rewrite it.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
import tomllib
import urllib.request
import zipfile


REGISTRIES = {
    "agenticdome-python-sdk": ("pypi", "https://pypi.org/pypi/agenticdome-python-sdk/json"),
    "agenticdome-sdk": ("npm", "https://registry.npmjs.org/agenticdome-sdk/latest"),
    "agenticdome-openclaw-security": ("npm", "https://registry.npmjs.org/agenticdome-openclaw-security/latest"),
}


def version_tuple(value: str) -> tuple[int, ...]:
    if not re.fullmatch(r"\d+\.\d+\.\d+", value):
        raise ValueError(f"Expected a stable release version, got {value!r}")
    return tuple(map(int, value.split(".")))


def package_row(package: str, version: str) -> dict[str, str]:
    registry = REGISTRIES[package][0]
    return {
        "registry": registry, "version": version,
        "url": f"https://pypi.org/project/{package}/{version}/" if registry == "pypi"
        else f"https://www.npmjs.com/package/{package}/v/{version}",
    }


def registry_versions() -> dict[str, str]:
    result = {}
    for package, (registry, url) in REGISTRIES.items():
        request = urllib.request.Request(url, headers={"User-Agent": "AgenticDome-release-catalog-check/1"})
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read(5_000_001)
        if len(body) > 5_000_000:
            raise ValueError(f"Registry response for {package} is too large")
        document = json.loads(body)
        metadata = document.get("info") if registry == "pypi" else document
        if not isinstance(metadata, dict) or metadata.get("name") != package:
            raise ValueError(f"Registry did not identify the requested package {package}")
        version = str(metadata.get("version") or "")
        version_tuple(version)
        result[package] = version
    return result


def validate_snapshot(snapshot: dict, versions: dict[str, str], source_version: str,
                      candidate_python_version: str | None = None) -> None:
    if (snapshot.get("schema") != "agenticdome.catalog-snapshot.v1"
            or snapshot.get("catalog_schema") != "agenticdome.hook-catalog.v1"
            or snapshot.get("python_sdk_version") != source_version):
        raise ValueError("Catalog snapshot schema/source version does not match pyproject.toml")
    if candidate_python_version is not None:
        if candidate_python_version != source_version:
            raise ValueError("The Python release candidate must match pyproject.toml")
        if version_tuple(candidate_python_version) < version_tuple(versions["agenticdome-python-sdk"]):
            raise ValueError("The Python release candidate is older than the registry release")
    packages = snapshot.get("published_packages") or {}
    for package, latest in versions.items():
        row = packages.get(package) or {}
        expected_version = latest
        if (package == "agenticdome-python-sdk" and candidate_python_version is not None
                and row.get("version") == candidate_python_version):
            expected_version = candidate_python_version
        expected = package_row(package, expected_version)
        if any(row.get(key) != value for key, value in expected.items()):
            raise ValueError(f"Catalog metadata for {package} is stale or invalid; registry version is {latest}. "
                             "Run scripts/verify_release_catalog.py --sync before building.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify metadata without modifying source (default)")
    mode.add_argument("--sync", action="store_true", help="Refresh source snapshot from verified registry metadata")
    parser.add_argument("--wheel", type=Path, help="Also check the exact packaged snapshot in this wheel")
    parser.add_argument("--candidate-python-version", help="Permit this exact Python release candidate before PyPI upload")
    args = parser.parse_args(argv)
    if args.sync and args.wheel:
        parser.error("A built wheel cannot be rewritten; sync source and rebuild instead")
    root = Path(__file__).resolve().parents[1]
    snapshot_path = root / "agenticdome_sdk/catalog_snapshot.json"
    try:
        source_version = tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"]
        snapshot = json.loads(snapshot_path.read_text())
        versions = registry_versions()
        if args.sync:
            # Published versions come only from registries, never local npm
            # candidate manifests. The Python source version remains separate.
            for package, version in versions.items():
                snapshot["published_packages"][package] = package_row(package, version)
            snapshot["python_sdk_version"] = source_version
            snapshot["verified_at"] = datetime.now(timezone.utc).date().isoformat()
        validate_snapshot(snapshot, versions, source_version, args.candidate_python_version)
        if args.wheel:
            with zipfile.ZipFile(args.wheel) as archive:
                packaged = json.loads(archive.read("agenticdome_sdk/catalog_snapshot.json"))
            validate_snapshot(packaged, versions, source_version, args.candidate_python_version)
            if packaged != snapshot:
                raise ValueError("Wheel snapshot differs from the release source; rebuild the wheel")
        if args.sync:
            snapshot_path.write_text(json.dumps(snapshot, indent=4, ensure_ascii=False) + "\n")
        print(json.dumps({"status": "verified", "source_version": source_version,
                          "registry_versions": versions, "wheel": str(args.wheel) if args.wheel else None}))
        return 0
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        print(f"Release catalog verification failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

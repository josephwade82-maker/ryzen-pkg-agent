#!/usr/bin/env python3
"""Check a built .deb file against provenance.json and print a review summary.

The command verifies the SHA-256 checksum, package name, version, and
architecture. On success it prints the applied CVE patches, build flags, and
benchmark result from the manifest.

Usage: python3 verify_provenance.py FILE.deb [--provenance provenance.json]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ryzen_pkg_agent import redact_secrets, redacting_output, run, sha256_file


def read_deb_metadata(deb: Path) -> dict[str, str]:
    """Read package name, version, and architecture from a .deb file."""
    rc, out, err = run(["dpkg-deb", "-f", str(deb), "Package", "Version", "Architecture"])
    if rc != 0:
        raise RuntimeError(f"dpkg-deb -f failed: {(err or out).strip()[:500]}")
    fields = {}
    for line in out.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
    missing = [key for key in ("Package", "Version", "Architecture") if not fields.get(key)]
    if missing:
        raise RuntimeError("dpkg-deb output is missing: " + ", ".join(missing))
    return fields


def find_artifact(deb: Path, manifest: dict) -> dict:
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list):
        raise ValueError("manifest has no artifacts list")
    matches = [
        item for item in artifacts
        if isinstance(item, dict) and item.get("filename") == deb.name
    ]
    if not matches:
        raise ValueError(f"{deb.name} is not listed in the manifest")
    return matches[0]


def compare_artifact(deb: Path, artifact: dict, metadata: dict[str, str]) -> tuple[list[str], str]:
    """Return (problems, actual_sha256) for one artifact entry."""
    actual_sha = sha256_file(deb)
    expected_sha = artifact.get("sha256")
    if expected_sha != actual_sha:
        problems = [f"checksum mismatch: manifest says {expected_sha!r}, file has {actual_sha}"]
    else:
        problems = []
    checks = (
        ("package", artifact.get("package"), metadata.get("Package")),
        ("version", artifact.get("version"), metadata.get("Version")),
        ("architecture", artifact.get("architecture"), metadata.get("Architecture")),
    )
    for label, expected, actual in checks:
        if expected != actual:
            problems.append(f"{label} mismatch: manifest says {expected!r}, file has {actual!r}")
    return problems, actual_sha


def manifest_section(manifest: dict, key: str) -> dict:
    """Return a manifest object value, or raise ValueError for a bad type."""
    value = manifest.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"manifest {key} is not a JSON object")
    return value


def manifest_items(section: dict, key: str, label: str) -> list:
    """Return a manifest list value, or raise ValueError for a bad type."""
    value = section.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"manifest {label} is not a list")
    return value


def format_review(deb: Path, manifest: dict, metadata: dict[str, str],
                  actual_sha: str) -> list[str]:
    lines = [
        f"OK: {deb.name}",
        f"  sha256: {actual_sha}",
        f"  package: {metadata.get('Package')}",
        f"  version: {metadata.get('Version')}",
        f"  architecture: {metadata.get('Architecture')}",
        f"  source version: {manifest.get('source_version')}",
        f"  target arch: {manifest.get('arch')}",
    ]
    cves = manifest_section(manifest, "cve_patches")
    applied = manifest_items(cves, "applied", "cve_patches.applied")
    lines.append("Applied CVE patches: " +
                 (", ".join(str(name) for name in applied) if applied else "none"))
    for item in manifest_items(cves, "official", "cve_patches.official"):
        if not isinstance(item, dict):
            continue
        patches = manifest_items(item, "patches", "cve_patches.official patches")
        extra = f", patches: {', '.join(str(p) for p in patches)}" if patches else ""
        lines.append(f"  {item.get('cve')}: source {item.get('source')}{extra}")
    for item in manifest_items(cves, "local", "cve_patches.local"):
        if isinstance(item, dict):
            lines.append(f"  {item.get('name')}: {item.get('message')}")

    flags = manifest_section(manifest, "build_flags")
    lines.append("Build flags:")
    for key in ("arch", "cflags", "cxxflags", "fflags", "ldflags", "rustflags", "linker",
                "builder", "deb_build_options", "pgo_build", "pgo_workload"):
        if flags.get(key) not in (None, ""):
            lines.append(f"  {key}: {flags[key]}")
    plan = flags.get("plan")
    if isinstance(plan, dict):
        for key, value in plan.items():
            if value not in (None, ""):
                lines.append(f"  plan.{key}: {value}")

    bench = manifest.get("benchmark")
    lines.append("Benchmark:")
    if not isinstance(bench, dict):
        lines.append("  none recorded")
    else:
        if bench.get("error"):
            lines.append(f"  error: {bench['error']}")
        for key in ("command", "verdict", "reliable", "noisy", "change_percent",
                    "runs", "pinned_cpu", "stock_version", "tuned_version"):
            if bench.get(key) not in (None, ""):
                lines.append(f"  {key}: {bench[key]}")
        for key in ("stock_median_seconds", "tuned_median_seconds"):
            value = bench.get(key)
            if isinstance(value, (int, float)):
                lines.append(f"  {key}: {value * 1000:.2f} ms")

    profile = manifest.get("performance_profile")
    if isinstance(profile, dict):
        lines.append("Performance profile:")
        for key in ("available", "requested", "tool", "fallback", "reason", "ok", "skipped", "log", "data"):
            if profile.get(key) not in (None, ""):
                lines.append(f"  {key}: {profile[key]}")
    repo = manifest.get("repository")
    if isinstance(repo, dict):
        lines.append("Repository:")
        for key in ("path", "codename", "ok", "skipped", "log"):
            if repo.get(key) not in (None, ""):
                lines.append(f"  {key}: {repo[key]}")
    return lines


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("deb", type=Path, help="built .deb file to check")
    parser.add_argument("provenance_pos", nargs="?", type=Path,
                        help="path to provenance.json (default: next to the .deb)")
    parser.add_argument("--provenance", "--manifest", dest="provenance", type=Path,
                        help="path to provenance.json (default: next to the .deb)")
    args = parser.parse_args(argv)

    with redacting_output():
        try:
            deb = args.deb.resolve()
            if not deb.is_file():
                raise ValueError(f".deb file not found: {deb}")
            manifest_arg = args.provenance or args.provenance_pos
            manifest_path = (
                manifest_arg.resolve() if manifest_arg else deb.parent / "provenance.json"
            )
            if not manifest_path.is_file():
                raise ValueError(f"provenance file not found: {manifest_path}")
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise ValueError(f"could not read provenance file: {exc}") from exc
            if not isinstance(manifest, dict):
                raise ValueError("provenance file is not a JSON object")
            artifact = find_artifact(deb, manifest)
            metadata = read_deb_metadata(deb)
            problems, actual_sha = compare_artifact(deb, artifact, metadata)
            if problems:
                for problem in problems:
                    print(f"FAIL: {problem}")
                return 1
            for line in format_review(deb, manifest, metadata, actual_sha):
                print(line)
            print(f"PASS: {deb.name} matches {manifest_path}")
            return 0
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"FAIL: {redact_secrets(str(exc))}", file=sys.stderr)
            return 1


if __name__ == "__main__":
    raise SystemExit(main())

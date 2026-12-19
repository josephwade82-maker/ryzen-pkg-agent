#!/usr/bin/env python3
"""Run every chroot-backed self-check in order.

Runs the test gate, full offline pipeline, CVE patch sandbox, Build-Depends
baseline cleanup, and Launchpad fallback download checks. Each check must exit
with code 0. The checks run one at a time and share one work directory, so
they use the same clean chroot. The Launchpad check needs network access.

Before each check, this script saves the installed package list of each existing
chroot from /var/lib/dpkg/status. After each check, it compares the package list
and looks for a Build-Depends journal (.ryzen-build-deps.json) or backup folder
(.ryzen-build-deps-debs). A chroot with a changed package list or either one of
those is dirty. The script reports it and fails. When --sysroot is not given,
the script finds chroots under the work directory, including chroots in
per-check subdirectories.

Pass --report FILE to write a JSON report with pass/fail, time per check,
dirty paths, package changes, and host tool versions.

Usage: python3 check_chroot.py [--work-dir DIR] [--sysroot DIR] [--arch native] [--report FILE]
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from ryzen_pkg_agent import redact_data, redact_secrets

CHECKS = (
    ("test gate", "check_test_gate.py", True),
    ("full pipeline", "check_pipeline.py", True),
    ("CVE patch sandbox", "check_cve_sandbox.py", True),
    ("Build-Depends cleanup", "check_build_deps_cleanup.py", False),
    ("Launchpad fallback", "check_launchpad_fallback.py", False),
)

JOURNAL = ".ryzen-build-deps.json"
BACKUP_DIR = ".ryzen-build-deps-debs"
STATUS = Path("var/lib/dpkg/status")


def chroot_roots(work: Path, sysroot: str | None) -> list[Path]:
    if sysroot:
        return [Path(sysroot).resolve()]
    if not work.is_dir():
        return []
    found = []
    for dirpath, dirnames, _ in os.walk(work):
        current = Path(dirpath)
        if (current / ".ryzen-chroot").exists():
            found.append(current)
            dirnames[:] = []
        elif current.name == "sysroot":
            # Keep a sysroot child even when it has no marker file.
            for path in current.iterdir():
                if path.is_dir() and any(
                    (path / name).exists() for name in (".ryzen-chroot", JOURNAL, BACKUP_DIR)
                ):
                    found.append(path)
            dirnames[:] = []
    return sorted(found)


def chroot_packages(root: Path) -> dict[str, str]:
    """Read package names, architectures, states, and versions from dpkg status."""
    path = root / STATUS
    if not path.is_file():
        return {}
    packages = {}
    for block in path.read_text(encoding="utf-8", errors="replace").split("\n\n"):
        fields = {}
        for line in block.splitlines():
            if line[:1].isspace() or ":" not in line:
                continue
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
        if "Package" not in fields or "Version" not in fields:
            continue
        key = fields["Package"]
        if fields.get("Architecture"):
            key += ":" + fields["Architecture"]
        packages[key] = fields.get("Status", "") + " " + fields["Version"]
    return packages


def package_diff(before: dict[str, str], after: dict[str, str]) -> str:
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = [
        f"{name}: {before[name]} -> {after[name]}"
        for name in sorted(set(before) & set(after))
        if before[name] != after[name]
    ]
    parts = []
    if added:
        parts.append("added: " + ", ".join(added))
    if removed:
        parts.append("removed: " + ", ".join(removed))
    if changed:
        parts.append("changed: " + ", ".join(changed))
    return "; ".join(parts)


def dirty_entries(roots: list[Path]) -> list[Path]:
    found = []
    for root in roots:
        if not root.is_dir():
            continue
        for name in (JOURNAL, BACKUP_DIR):
            path = root / name
            if path.exists() or path.is_symlink():
                found.append(path)
    return found


def tool_versions() -> dict[str, str | None]:
    """Return versions of the host tools used by the checks."""
    versions: dict[str, str | None] = {"python": platform.python_version()}
    for command in ("gcc", "hyperfine", "dpkg-buildpackage", "unshare"):
        path = shutil.which(command)
        if not path:
            versions[command] = None
            continue
        try:
            proc = subprocess.run(
                [path, "--version"], capture_output=True, text=True, timeout=10
            )
        except (OSError, subprocess.SubprocessError):
            versions[command] = None
            continue
        lines = (proc.stdout or proc.stderr).strip().splitlines()
        versions[command] = lines[0].strip() if proc.returncode == 0 and lines else None
    return versions


def write_report(path: str | Path | None, report: dict) -> None:
    if not path:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    safe = redact_data(report)
    target.write_text(redact_secrets(json.dumps(safe, indent=2)) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-dir", help="work directory (default: a temporary directory)")
    parser.add_argument("--sysroot", help="clean chroot directory (default: under work dir)")
    parser.add_argument("--arch", default="native", help="Ryzen target for the build checks")
    parser.add_argument("--report", help="write a JSON report to this file")
    args = parser.parse_args()

    base = tempfile.mkdtemp(prefix="chroot-checks-") if not args.work_dir else args.work_dir
    work = Path(base).resolve()
    work.mkdir(parents=True, exist_ok=True)
    here = Path(__file__).resolve().parent
    failed = []
    checks_report = []

    for label, script, uses_arch in CHECKS:
        started = time.monotonic()
        roots = chroot_roots(work, args.sysroot)
        dirty = dirty_entries(roots)
        if dirty:
            dirty_paths = [str(path) for path in dirty]
            print(f"FAIL: dirty chroot before {label}: "
                  + ", ".join(dirty_paths), flush=True)
            failed.append(label)
            checks_report.append({
                "name": label, "script": script, "ok": False, "returncode": None,
                "seconds": round(time.monotonic() - started, 3),
                "dirty_paths": dirty_paths, "package_changes": [],
            })
            continue

        packages_before = {root: chroot_packages(root) for root in roots}

        cmd = [sys.executable, str(here / script), "--work-dir", str(work)]
        if args.sysroot:
            cmd += ["--sysroot", args.sysroot]
        if uses_arch:
            cmd += ["--arch", args.arch]
        print(f"=== {label} ({script}) ===", flush=True)
        proc = subprocess.run(cmd)

        after_roots = chroot_roots(work, args.sysroot)
        dirty = dirty_entries(after_roots)
        changed = []
        for root in after_roots:
            if root in packages_before:
                diff = package_diff(packages_before[root], chroot_packages(root))
                if diff:
                    changed.append(f"{root}: {diff}")
        ok = False
        if dirty:
            print(f"FAIL: dirty chroot after {label}: a Build-Depends journal or "
                  "backup folder was left behind: "
                  + ", ".join(str(path) for path in dirty), flush=True)
        elif changed:
            print(f"FAIL: dirty chroot after {label}: package list changed: "
                  + "; ".join(changed), flush=True)
        elif proc.returncode == 0:
            ok = True
            print(f"PASS: {label}\n", flush=True)
        else:
            print(f"FAIL: {label} exited with code {proc.returncode}\n", flush=True)
        if not ok:
            failed.append(label)
        checks_report.append({
            "name": label, "script": script, "ok": ok, "returncode": proc.returncode,
            "seconds": round(time.monotonic() - started, 3),
            "dirty_paths": [str(path) for path in dirty],
            "package_changes": changed,
        })

    report = {
        "runner": "check_chroot.py",
        "ok": not failed,
        "work_dir": str(work),
        "sysroot": str(Path(args.sysroot).resolve()) if args.sysroot else None,
        "arch": args.arch,
        "failed": failed,
        "tools": tool_versions(),
        "checks": checks_report,
    }
    write_report(args.report, report)
    if failed:
        print("FAIL: chroot self-checks failed: " + ", ".join(failed))
        return 1
    print(f"PASS: all chroot-backed self-checks passed. Work dir: {work}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

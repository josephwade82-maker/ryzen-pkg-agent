#!/usr/bin/env python3
"""Run every chroot-backed self-check in order.

Runs the test gate, full offline pipeline, CVE patch sandbox, Build-Depends
baseline cleanup, and Launchpad fallback download checks. Each check must exit
with code 0. The checks run one at a time and share one work directory, so
they use the same clean chroot. The Launchpad check needs network access.

Before and after each check, this script looks for a Build-Depends journal
(`.ryzen-build-deps.json`) or backup folder (`.ryzen-build-deps-debs`) in the
chroot. A chroot with either one is dirty. The script reports it and fails.
When --sysroot is not given, the script finds chroots under the work directory,
including chroots in per-check subdirectories.

Usage: python3 check_chroot.py [--work-dir DIR] [--sysroot DIR] [--arch native]
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

CHECKS = (
    ("test gate", "check_test_gate.py", True),
    ("full pipeline", "check_pipeline.py", True),
    ("CVE patch sandbox", "check_cve_sandbox.py", True),
    ("Build-Depends cleanup", "check_build_deps_cleanup.py", False),
    ("Launchpad fallback", "check_launchpad_fallback.py", False),
)

JOURNAL = ".ryzen-build-deps.json"
BACKUP_DIR = ".ryzen-build-deps-debs"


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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-dir", help="work directory (default: a temporary directory)")
    parser.add_argument("--sysroot", help="clean chroot directory (default: under work dir)")
    parser.add_argument("--arch", default="native", help="Ryzen target for the build checks")
    args = parser.parse_args()

    base = tempfile.mkdtemp(prefix="chroot-checks-") if not args.work_dir else args.work_dir
    work = Path(base).resolve()
    work.mkdir(parents=True, exist_ok=True)
    here = Path(__file__).resolve().parent
    failed = []

    for label, script, uses_arch in CHECKS:
        roots = chroot_roots(work, args.sysroot)
        dirty = dirty_entries(roots)
        if dirty:
            print(f"FAIL: dirty chroot before {label}: "
                  + ", ".join(str(path) for path in dirty), flush=True)
            failed.append(label)
            continue

        cmd = [sys.executable, str(here / script), "--work-dir", str(work)]
        if args.sysroot:
            cmd += ["--sysroot", args.sysroot]
        if uses_arch:
            cmd += ["--arch", args.arch]
        print(f"=== {label} ({script}) ===", flush=True)
        proc = subprocess.run(cmd)

        dirty = dirty_entries(chroot_roots(work, args.sysroot))
        if dirty:
            print(f"FAIL: dirty chroot after {label}: a Build-Depends journal or "
                  "backup folder was left behind: "
                  + ", ".join(str(path) for path in dirty), flush=True)
            failed.append(label)
        elif proc.returncode == 0:
            print(f"PASS: {label}\n", flush=True)
        else:
            print(f"FAIL: {label} exited with code {proc.returncode}\n", flush=True)
            failed.append(label)

    if failed:
        print("FAIL: chroot self-checks failed: " + ", ".join(failed))
        return 1
    print(f"PASS: all chroot-backed self-checks passed. Work dir: {work}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

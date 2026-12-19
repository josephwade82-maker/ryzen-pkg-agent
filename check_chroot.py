#!/usr/bin/env python3
"""Run every chroot-backed self-check in order.

Runs the test gate, CVE patch sandbox, Build-Depends baseline cleanup, and
Launchpad fallback download checks. Each check must exit with code 0. The
checks run one at a time and share one work directory, so they use the same
clean chroot. The Launchpad check needs network access.

Usage: python3 check_chroot.py [--work-dir DIR] [--sysroot DIR] [--arch native]
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

CHECKS = (
    ("test gate", "check_test_gate.py", True),
    ("CVE patch sandbox", "check_cve_sandbox.py", True),
    ("Build-Depends cleanup", "check_build_deps_cleanup.py", False),
    ("Launchpad fallback", "check_launchpad_fallback.py", False),
)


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
        cmd = [sys.executable, str(here / script), "--work-dir", str(work)]
        if args.sysroot:
            cmd += ["--sysroot", args.sysroot]
        if uses_arch:
            cmd += ["--arch", args.arch]
        print(f"=== {label} ({script}) ===", flush=True)
        proc = subprocess.run(cmd)
        if proc.returncode == 0:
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

#!/usr/bin/env python3
"""Check that a CVE patch cannot follow a source-tree symlink out of the tree.

The check uses the same read-only chroot runner as the CVE stage. It creates a
source tree with a symlink to a writable path in the chroot, /tmp, and a patch
that would overwrite that target through the symlink. The patch must be
rejected before the runner is called: no runner calls, no host target file, and
no change to the source tree. A control patch to a regular file in the tree
must then dry-run and apply through the same runner.

Usage: python3 check_cve_sandbox.py [--work-dir DIR] [--sysroot DIR] [--arch native]
"""

from __future__ import annotations

import argparse
import os
import shutil
import tempfile
from pathlib import Path

import cve_patch
from ryzen_pkg_agent import DebianOptimizerAgent, parse_args

SYMLINK_PATCH = "--- a/link\n+++ b/link\n@@ -1 +1 @@\n-old\n+new\n"
CONTROL_PATCH = "--- a/file.txt\n+++ b/file.txt\n@@ -1 +1 @@\n-old\n+new\n"


def make_runner(agent: DebianOptimizerAgent, pkg_dir: Path, calls: list[list[str]]):
    def runner(cmd, text):
        calls.append(cmd)
        # Same settings as the runner in DebianOptimizerAgent.check_cves().
        return agent.chroot.run(
            cmd, env=agent.clean_env(), cwd=pkg_dir,
            bind=pkg_dir, readonly=True, stdin_text=text,
        )
    return runner


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-dir", help="work directory (default: a temporary directory)")
    parser.add_argument("--sysroot", help="clean chroot directory (default: under work dir)")
    parser.add_argument("--arch", default="native", help="Ryzen target")
    args = parser.parse_args()

    base = tempfile.mkdtemp(prefix="cve-sandbox-") if not args.work_dir else args.work_dir
    work = Path(base).resolve()
    work.mkdir(parents=True, exist_ok=True)
    argv = ["--package", "cvecheck", "--arch", args.arch, "--default-flags",
            "--sandbox", "chroot", "--work-dir", str(work)]
    if args.sysroot:
        argv += ["--sysroot", args.sysroot]
    agent = DebianOptimizerAgent(parse_args(argv))
    agent.prepare_sandbox()
    if not agent.chroot:
        print("FAIL: no clean chroot was prepared")
        return 1

    # A target in /tmp is writable inside the read-only chroot.
    target = f"/tmp/ryzen-cve-sandbox-{os.getpid()}"
    source = work / "source"
    shutil.rmtree(source, ignore_errors=True)
    source.mkdir()
    link = source / "link"
    link.symlink_to(target)
    calls: list[list[str]] = []
    ok, msg = cve_patch.apply_text(
        source, SYMLINK_PATCH, "CVE-2099-0001.patch", register=False,
        runner=make_runner(agent, source, calls),
    )
    symlink_msg = msg
    if ok or "escapes the source tree" not in symlink_msg:
        print(f"FAIL: the symlink patch was not rejected as unsafe ({ok}, {symlink_msg})")
        return 1
    if calls:
        print(f"FAIL: the runner was called {len(calls)} time(s) for the rejected patch: {calls}")
        return 1
    if not link.is_symlink() or os.readlink(link) != target:
        print("FAIL: the source-tree symlink changed")
        return 1
    if Path(target).exists():
        print(f"FAIL: the patch wrote to {target}")
        return 1

    control = work / "control"
    shutil.rmtree(control, ignore_errors=True)
    control.mkdir()
    (control / "file.txt").write_text("old\n", encoding="utf-8")
    calls.clear()
    ok, msg = cve_patch.apply_text(
        control, CONTROL_PATCH, "CVE-2099-0002.patch", register=False,
        runner=make_runner(agent, control, calls),
    )
    if not ok or len(calls) != 2 or "--dry-run" not in calls[0] or "--dry-run" in calls[1]:
        print(f"FAIL: the control patch did not use the runner for dry-run and apply ({ok}, {msg}, {calls})")
        return 1
    if (control / "file.txt").read_text(encoding="utf-8") != "new\n":
        print("FAIL: the control patch did not change the file in the source tree")
        return 1

    print(f"symlink patch: rejected before the runner: {symlink_msg}")
    print("control patch: dry-run and apply through the chroot runner")
    print(f"PASS: CVE patches cannot follow a symlink outside the source tree. Work dir: {work}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

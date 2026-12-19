#!/usr/bin/env python3
"""Check that failed or killed Build-Depends installs are cleaned by a fresh agent.

The check runs two cases against a clean chroot:
  failed: install_build_deps installs test packages, then fails before it can
          record them in the journal
  killed: a child process runs install_build_deps and is killed while
          apt-get satisfy is changing packages

In both cases a fresh agent must clean up from the saved journal, restore the
starting package versions, and remove the test packages.

Usage: python3 check_build_deps_cleanup.py [--work-dir DIR] [--sysroot DIR] [--timeout SEC]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from ryzen_pkg_agent import DebianOptimizerAgent, parse_args

PKG = "bdepscheck"
TEST_PACKAGES = ("cowsay", "hello")

WORKER = """
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from ryzen_pkg_agent import DebianOptimizerAgent, parse_args

work, sysroot = Path(sys.argv[2]), sys.argv[3]
args = parse_args([
    "--package", %r, "--default-flags", "--sandbox", "chroot",
    "--work-dir", str(work), "--sysroot", sysroot,
])
agent = DebianOptimizerAgent(args)
agent.pkg_work = work / %r
agent.pkg_dir = agent.pkg_work / "src"
agent.install_build_deps()
""" % (PKG, PKG)


class CheckFailure(RuntimeError):
    pass


def make_agent(work: Path, sysroot: str | None) -> DebianOptimizerAgent:
    argv = ["--package", PKG, "--default-flags", "--sandbox", "chroot", "--work-dir", str(work)]
    if sysroot:
        argv += ["--sysroot", sysroot]
    agent = DebianOptimizerAgent(parse_args(argv))
    agent.pkg_work = work / PKG
    agent.pkg_dir = agent.pkg_work / "src"
    return agent


def write_fixture(work: Path) -> Path:
    src = work / PKG / "src"
    (src / "debian").mkdir(parents=True, exist_ok=True)
    deps = ", ".join(TEST_PACKAGES)
    (src / "debian" / "control").write_text(
        "Source: bdepscheck\n"
        "Maintainer: Test <test@example.com>\n"
        f"Build-Depends: {deps}\n"
        "Standards-Version: 4.6.0\n\n"
        "Package: bdepscheck\n"
        "Architecture: all\n"
        "Description: Build-Depends cleanup self-check\n"
        " Test package for check_build_deps_cleanup.py.\n",
        encoding="utf-8",
    )
    return src


def session_commands(session_id: int) -> list[str]:
    """Command lines of processes in this session."""
    commands = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            fields = stat.rsplit(")", 1)[1].split()
            if len(fields) < 4 or int(fields[3]) != session_id:
                continue
            raw = (entry / "cmdline").read_bytes()
        except (OSError, ValueError, IndexError):
            continue
        commands.append(raw.replace(b"\0", b" ").decode("utf-8", "replace"))
    return commands


def status_has_package(status: Path, packages: tuple[str, ...]) -> bool:
    try:
        text = status.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return any(re.search(rf"^Package: {re.escape(pkg)}$", text, re.M) for pkg in packages)


def version_diff(expected: dict[str, str], actual: dict[str, str]) -> str:
    added = sorted(set(actual) - set(expected))
    removed = sorted(set(expected) - set(actual))
    changed = [f"{name}: {expected[name]} -> {actual[name]}"
               for name in sorted(set(expected) & set(actual)) if expected[name] != actual[name]]
    return f"added={added} removed={removed} changed={changed}"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


def check_clean(baseline: dict[str, str], actual: dict[str, str], journal: Path,
                backup_dir: Path, label: str) -> None:
    require(actual == baseline,
            f"{label}: chroot does not match the starting baseline ({version_diff(baseline, actual)})")
    left = [pkg for pkg in TEST_PACKAGES if pkg in actual]
    require(not left, f"{label}: test packages were not removed: {left}")
    require(not journal.exists(), f"{label}: the Build-Depends journal was not removed")
    require(not backup_dir.exists(), f"{label}: the backup folder was not removed")


def check_journal(journal: Path, baseline: dict[str, str], label: str) -> None:
    require(journal.exists(), f"{label}: no Build-Depends journal was saved")
    saved = json.loads(journal.read_text(encoding="utf-8"))
    require(saved.get("baseline") == baseline,
            f"{label}: saved journal baseline does not match the starting package list")


def rescue_cleanup(work: Path, sysroot: str | None) -> None:
    """Remove test packages from the chroot if the check failed part way."""
    try:
        fresh = make_agent(work, sysroot)
        if not fresh.chroot or not fresh.chroot.exists():
            return
        journal = fresh.chroot_journal_path()
        if not journal or not journal.exists():
            print("rescue cleanup: no journal to clean")
            return
        ok = fresh.cleanup_chroot_packages()
        after = fresh.chroot.package_versions()
        left = [pkg for pkg in TEST_PACKAGES if pkg in after]
        print(f"rescue cleanup: ok={ok}, journal={journal.exists()}, test packages left={left}")
    except Exception as exc:
        print(f"rescue cleanup failed: {type(exc).__name__}: {exc}")


def run_failed_install_case(work: Path, sysroot: str | None, baseline: dict[str, str],
                            journal: Path, backup_dir: Path) -> None:
    agent = make_agent(work, sysroot)
    real_satisfy = agent.chroot.apt_satisfy

    def fail_after_install(specs, update=True):
        real_satisfy(specs, update=False)
        raise RuntimeError("simulated apt-get satisfy failure after packages changed")

    agent.chroot.apt_satisfy = fail_after_install
    error = None
    try:
        agent.install_build_deps()
    except RuntimeError as exc:
        error = exc
    require(error is not None, "failed install: install_build_deps did not fail")
    check_journal(journal, baseline, "failed install")
    data = json.loads(journal.read_text(encoding="utf-8"))
    require(data.get("added") == [] and data.get("changed") == {},
            "failed install: journal already recorded packages before cleanup")
    mid = agent.chroot.package_versions()
    have = [pkg for pkg in TEST_PACKAGES if pkg in mid]
    require(len(have) == len(TEST_PACKAGES),
            f"failed install: test packages were not installed before the failure ({have})")
    print(f"failed install: installed {have}; journal kept only the baseline")

    fresh = make_agent(work, sysroot)
    ok = fresh.cleanup_chroot_packages()
    require(ok, "failed install: cleanup from a fresh agent failed")
    after = fresh.chroot.package_versions()
    check_clean(baseline, after, journal, backup_dir, "failed install cleanup")
    print(f"failed install cleanup: removed {have}; chroot matches the baseline")


def run_killed_install_case(work: Path, sysroot: str | None, baseline: dict[str, str],
                            journal: Path, backup_dir: Path, timeout: int) -> None:
    agent = make_agent(work, sysroot)
    status = agent.chroot.root / "var/lib/dpkg/status"
    log_path = work / "worker.log"
    with open(log_path, "w", encoding="utf-8") as log_file:
        proc = subprocess.Popen(
            [sys.executable, "-c", WORKER, str(Path(__file__).resolve().parent), str(work),
             str(agent.chroot.root)],
            stdout=log_file, stderr=subprocess.STDOUT,
            start_new_session=True, env=os.environ.copy(),
        )
    killed = False
    seen_satisfy = False
    try:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            commands = session_commands(proc.pid)
            if any("apt-get" in cmd and "satisfy" in cmd for cmd in commands):
                seen_satisfy = True
                if status_has_package(status, TEST_PACKAGES):
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                        killed = True
                    except ProcessLookupError:
                        pass
                    break
            time.sleep(0.01)
        if not killed:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=30)
            print(log_path.read_text(encoding="utf-8", errors="replace"))
            if not seen_satisfy:
                raise CheckFailure("killed install: apt-get satisfy did not start before the timeout")
            raise CheckFailure("killed install: apt-get satisfy finished before a package changed")
        proc.wait(timeout=30)
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=30)

    require(proc.returncode == -signal.SIGKILL,
            f"killed install: worker exit code was {proc.returncode}, not SIGKILL")
    check_journal(journal, baseline, "killed install")
    mid = agent.chroot.package_versions()
    diff = version_diff(baseline, mid)
    print(f"killed install: apt-get satisfy was killed; {diff}")
    require(mid != baseline, "killed install: the kill happened before any package changed")

    fresh = make_agent(work, sysroot)
    ok = fresh.cleanup_chroot_packages()
    require(ok, "killed install: cleanup from a fresh agent failed")
    after = fresh.chroot.package_versions()
    check_clean(baseline, after, journal, backup_dir, "killed install cleanup")
    print("killed install cleanup: chroot matches the baseline and test packages are removed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-dir", help="work directory (default: a temporary directory)")
    parser.add_argument("--sysroot", help="clean chroot directory (default: under work dir)")
    parser.add_argument("--timeout", type=int, default=300, help="seconds to wait for apt-get satisfy")
    args = parser.parse_args()

    base = tempfile.mkdtemp(prefix="bdeps-cleanup-") if not args.work_dir else args.work_dir
    work = Path(base).resolve()
    if args.work_dir:
        shutil.rmtree(work / PKG, ignore_errors=True)
    write_fixture(work)
    agent = make_agent(work, args.sysroot)
    if not agent.chroot or not agent.chroot.exists():
        print("FAIL: no prepared clean chroot was found")
        return 1
    journal = agent.chroot_journal_path()
    backup_dir = agent.chroot_backup_dir()
    if journal.exists() or backup_dir.exists():
        print("FAIL: the chroot already has a Build-Depends journal or backup folder")
        return 1

    baseline = agent.chroot.package_versions()
    for pkg in TEST_PACKAGES:
        if pkg in baseline:
            print(f"FAIL: test package {pkg} is already installed in the chroot")
            return 1
    print(f"chroot: {agent.chroot.root}; baseline: {len(baseline)} packages")

    try:
        run_failed_install_case(work, args.sysroot, baseline, journal, backup_dir)
        run_killed_install_case(work, args.sysroot, baseline, journal, backup_dir, args.timeout)
        check_clean(baseline, agent.chroot.package_versions(), journal, backup_dir, "final check")
    except Exception as exc:
        message = str(exc) if isinstance(exc, CheckFailure) else f"{type(exc).__name__}: {exc}"
        print(f"FAIL: {message}")
        rescue_cleanup(work, args.sysroot)
        return 1

    print(f"PASS: failed and killed Build-Depends installs were cleaned from the baseline; "
          f"test packages are removed. Work dir: {work}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

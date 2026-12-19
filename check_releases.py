#!/usr/bin/env python3
"""Build or reuse a clean chroot for each supported Ubuntu release and run the
chroot-backed self-checks on each release.

For each release, the runner reuses <work-dir>/sysroot/<series>-<arch> when it
exists. Otherwise it builds the chroot with CleanChroot.bootstrap. It then runs
check_chroot.py on that chroot and keeps the per-release check work in
<work-dir>/runs/<series>-<arch>. Old chroots under <work-dir>/sysroot that are
not for a supported release are removed first. Pass --report FILE to write a
JSON report with pass/fail, time per check, dirty paths, and tool versions.

Usage: python3 check_releases.py [--work-dir DIR] [--releases LIST] [--arch native] [--mirror URL] [--report FILE]
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from datetime import date
from pathlib import Path

from check_chroot import tool_versions, write_report
from ryzen_pkg_agent import CleanChroot, host_deb_arch

# Supported Ubuntu releases: (codename, version, end-of-life month).
# Add a new release here when it starts, and remove an entry at its end-of-life
# month. Source: https://wiki.ubuntu.com/Releases and the ubuntu-distro-info
# data in the distro-info-data package. The unit test fails when an entry is
# past its end-of-life month.
SUPPORTED_RELEASES = (
    ("noble", "24.04 LTS", "2029-04"),
    ("resolute", "26.04 LTS", "2031-04"),
    ("stonking", "26.10", "2027-07"),
)
DEFAULT_MIRROR = "http://archive.ubuntu.com/ubuntu"


def stale_releases(today: date | None = None) -> list[str]:
    """Return supported release names that reached their end-of-life month."""
    month = (today or date.today()).strftime("%Y-%m")
    return [series for series, _, end_of_life in SUPPORTED_RELEASES if month >= end_of_life]


def parse_releases(text: str | None) -> list[str]:
    if not text:
        return [series for series, _, _ in SUPPORTED_RELEASES]
    known = {series for series, _, _ in SUPPORTED_RELEASES}
    wanted = [part for part in text.replace(",", " ").split() if part]
    unknown = [part for part in wanted if part not in known]
    if unknown:
        raise ValueError(
            "unknown or unsupported release(s): " + ", ".join(unknown)
            + ". Supported: " + ", ".join(series for series, _, _ in SUPPORTED_RELEASES)
        )
    # Keep the supported order and drop duplicates.
    return [series for series, _, _ in SUPPORTED_RELEASES if series in wanted]


def old_chroots(work: Path, arch: str) -> list[Path]:
    """Return chroot directories under work/sysroot for old releases."""
    base = work / "sysroot"
    if not base.is_dir():
        return []
    supported = {series for series, _, _ in SUPPORTED_RELEASES}
    suffix = f"-{arch}"
    old = []
    for path in sorted(base.iterdir()):
        if not path.is_dir() or not path.name.endswith(suffix):
            continue
        series = path.name[:-len(suffix)]
        if series and series not in supported:
            old.append(path)
    return old


def cleanup_old_chroots(work: Path, arch: str) -> list[Path]:
    removed = []
    for path in old_chroots(work, arch):
        shutil.rmtree(path)
        (path.parent / f".{path.name}.lock").unlink(missing_ok=True)
        removed.append(path)
    return removed


def prepare_chroot(work: Path, series: str, arch: str, mirror: str) -> tuple[CleanChroot, bool]:
    """Reuse or build the chroot for one release. Return (chroot, created)."""
    root = work / "sysroot" / f"{series}-{arch}"
    chroot = CleanChroot(root, series, mirror, arch, work / "sandbox")
    if chroot.exists():
        print(f"chroot {series}: reuse {root}", flush=True)
        return chroot, False
    ok, why = CleanChroot.supported()
    if not ok:
        raise RuntimeError(
            "clean chroot needs unprivileged user namespaces (or root): "
            + (why or "unshare failed")
        )
    print(f"chroot {series}: build {root}", flush=True)
    chroot.bootstrap()
    return chroot, True


def run_checks(work: Path, chroot: CleanChroot, series: str, arch: str,
               report_path: Path) -> int:
    checks_work = work / "runs" / f"{series}-{arch}"
    cmd = [
        sys.executable, str(Path(__file__).resolve().parent / "check_chroot.py"),
        "--work-dir", str(checks_work),
        "--sysroot", str(chroot.root),
        "--arch", arch,
        "--report", str(report_path),
    ]
    print(f"checks {series}: {' '.join(cmd)}", flush=True)
    return subprocess.run(cmd).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-dir", default="/tmp/ryzen-chroot-checks",
                        help="work directory with sysroot/ and runs/")
    parser.add_argument("--releases", help="comma or space separated release names "
                        "(default: all supported releases)")
    parser.add_argument("--arch", default="native", help="Ryzen target for the build checks")
    parser.add_argument("--mirror", default=DEFAULT_MIRROR, help="Ubuntu mirror for new chroots")
    parser.add_argument("--report", help="write a JSON report to this file")
    args = parser.parse_args()

    try:
        releases = parse_releases(args.releases)
    except ValueError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    work = Path(args.work_dir).resolve()
    work.mkdir(parents=True, exist_ok=True)
    arch = host_deb_arch()

    try:
        removed = cleanup_old_chroots(work, arch)
        for path in removed:
            print(f"cleanup: removed old chroot {path}", flush=True)
    except OSError as exc:
        print(f"FAIL: could not remove an old chroot: {exc}")
        return 1

    failed = []
    releases_report = []
    for series in releases:
        print(f"=== release {series} ({arch}) ===", flush=True)
        started = time.monotonic()
        try:
            chroot, created = prepare_chroot(work, series, arch, args.mirror)
        except (RuntimeError, OSError) as exc:
            print(f"FAIL: chroot {series}: {exc}\n", flush=True)
            failed.append(series)
            releases_report.append({
                "series": series, "target_arch": args.arch, "ok": False,
                "seconds": round(time.monotonic() - started, 3),
                "error": str(exc), "dirty_paths": [], "checks": [],
            })
            continue
        report_path = work / "runs" / f"{series}-{arch}" / "report.json"
        report_path.unlink(missing_ok=True)
        rc = run_checks(work, chroot, series, args.arch, report_path)
        seconds = round(time.monotonic() - started, 3)
        checks = []
        if report_path.is_file():
            try:
                data = json.loads(report_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("checks"), list):
                    checks = data["checks"]
            except (OSError, ValueError) as exc:
                print(f"warning: could not read check report: {exc}", flush=True)
        dirty_paths = [
            path for check in checks if isinstance(check, dict)
            for path in check.get("dirty_paths", [])
        ]
        releases_report.append({
            "series": series, "target_arch": args.arch, "ok": rc == 0,
            "seconds": seconds, "chroot": str(chroot.root),
            "chroot_created": created, "dirty_paths": dirty_paths,
            "check_report": str(report_path), "checks": checks,
        })
        if rc == 0:
            print(f"PASS: release {series}\n", flush=True)
        else:
            print(f"FAIL: release {series}: check_chroot.py exited with code {rc}\n", flush=True)
            failed.append(series)

    report = {
        "runner": "check_releases.py",
        "ok": not failed,
        "work_dir": str(work),
        "arch": args.arch,
        "host_arch": arch,
        "failed": failed,
        "tools": tool_versions(),
        "releases": releases_report,
    }
    write_report(args.report, report)
    if failed:
        print("FAIL: releases failed: " + ", ".join(failed))
        return 1
    print(f"PASS: all selected releases passed: {', '.join(releases)}. Work dir: {work}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Build or reuse a clean chroot for each supported Ubuntu release and run the
chroot-backed self-checks on each release.

For each release, the runner reuses <work-dir>/sysroot/<series>-<arch> when it
exists. Otherwise it builds the chroot with CleanChroot.bootstrap. It then runs
check_chroot.py on that chroot and keeps each run in a new timestamped folder
under <work-dir>/runs/<series>-<arch>/. Old chroots and run folders for
unsupported releases are removed first. Pass --report FILE to write a JSON
report with pass/fail, time per check, dirty paths, and tool versions.
Use --clean to remove selected releases' chroots and runs before the run.
Use --keep-runs and --keep-chroots to limit retained folders. A disk-use
summary is printed at the end.

Usage: python3 check_releases.py [--work-dir DIR] [--releases LIST] [--arch native] [--mirror URL] [--report FILE] [--clean] [--keep-runs N] [--keep-chroots N]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import date, datetime, timezone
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
DEFAULT_MIRROR = "https://archive.ubuntu.com/ubuntu"
RUN_STAMP_RE = re.compile(r"^[0-9]{8}T[0-9]{12}Z$")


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


def cleanup_old_runs(work: Path) -> list[Path]:
    """Remove run folders under work/runs for unsupported release names."""
    base = work / "runs"
    if not base.is_dir():
        return []
    supported = {series for series, _, _ in SUPPORTED_RELEASES}
    removed = []
    for path in sorted(base.iterdir()):
        if not path.is_dir():
            continue
        series = path.name.rsplit("-", 1)[0]
        if series and series not in supported:
            shutil.rmtree(path)
            removed.append(path)
    return removed


def clean_release_artifacts(work: Path, series: str) -> list[Path]:
    """Remove one release's chroots and run folders from the work directory."""
    removed = []
    for parent in (work / "sysroot", work / "runs"):
        if not parent.is_dir():
            continue
        for path in sorted(parent.iterdir()):
            if path.is_dir() and path.name.rsplit("-", 1)[0] == series:
                shutil.rmtree(path)
                (parent / f".{path.name}.lock").unlink(missing_ok=True)
                removed.append(path)
    return removed


def prune_chroots(work: Path, protected: set[str], keep: int) -> list[Path]:
    """Keep at most keep newest chroots outside the protected set."""
    base = work / "sysroot"
    if not base.is_dir():
        return []
    candidates = [
        path for path in base.iterdir()
        if path.is_dir() and path.name not in protected
    ]
    candidates.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    removed = []
    for path in candidates[keep:]:
        shutil.rmtree(path)
        (base / f".{path.name}.lock").unlink(missing_ok=True)
        removed.append(path)
    return removed


def prune_run_folders(work: Path, keep: int) -> list[Path]:
    """Keep at most keep newest timestamped run folders per release and target."""
    base = work / "runs"
    if not base.is_dir():
        return []
    removed = []
    for series_dir in sorted(base.iterdir()):
        if not series_dir.is_dir():
            continue
        runs = sorted(
            (path for path in series_dir.iterdir()
             if path.is_dir() and RUN_STAMP_RE.match(path.name)),
            key=lambda path: path.name, reverse=True,
        )
        for path in runs[keep:]:
            shutil.rmtree(path)
            removed.append(path)
    return removed


def directory_size(path: Path) -> int:
    if not path.exists():
        return 0
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += (Path(root) / name).lstat().st_size
            except OSError:
                pass
    return total


def human_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"


def disk_summary(work: Path) -> dict:
    def child_sizes(base: Path) -> dict[str, int]:
        if not base.is_dir():
            return {}
        return {
            path.name: directory_size(path)
            for path in sorted(base.iterdir()) if path.is_dir()
        }

    chroots = child_sizes(work / "sysroot")
    runs = child_sizes(work / "runs")
    return {
        "work_bytes": directory_size(work),
        "free_bytes": shutil.disk_usage(work).free,
        "sysroot_bytes": sum(chroots.values()),
        "runs_bytes": sum(runs.values()),
        "chroots": chroots,
        "runs": runs,
    }


def print_disk_summary(work: Path, summary: dict) -> None:
    print(f"Disk use under {work}: work {human_size(summary['work_bytes'])} "
          f"(free: {human_size(summary['free_bytes'])})", flush=True)
    print(f"  chroots: {human_size(summary['sysroot_bytes'])}", flush=True)
    for name, size in summary["chroots"].items():
        print(f"    {name}: {human_size(size)}", flush=True)
    print(f"  runs: {human_size(summary['runs_bytes'])}", flush=True)
    for name, size in summary["runs"].items():
        print(f"    {name}: {human_size(size)}", flush=True)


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


def new_run_dir(work: Path, series: str, arch: str) -> Path:
    base = work / "runs" / f"{series}-{arch}"
    base.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    run_dir = base / stamp
    run_dir.mkdir()
    return run_dir


def run_checks(chroot: CleanChroot, series: str, arch: str, run_dir: Path,
               report_path: Path) -> int:
    cmd = [
        sys.executable, str(Path(__file__).resolve().parent / "check_chroot.py"),
        "--work-dir", str(run_dir),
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
    parser.add_argument("--clean", action="store_true",
                        help="remove selected release chroots and run folders first")
    parser.add_argument("--keep-runs", type=int, default=3, metavar="N",
                        help="keep at most N newest run folders per release (default: 3)")
    parser.add_argument("--keep-chroots", type=int, default=3, metavar="N",
                        help="keep at most N newest chroots outside selected releases (default: 3)")
    args = parser.parse_args()
    if args.keep_runs < 0 or args.keep_chroots < 0:
        parser.error("--keep-runs and --keep-chroots must be 0 or more")

    try:
        releases = parse_releases(args.releases)
    except ValueError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    work = Path(args.work_dir).resolve()
    work.mkdir(parents=True, exist_ok=True)
    arch = host_deb_arch()

    try:
        removed = cleanup_old_chroots(work, arch) + cleanup_old_runs(work)
        if args.clean:
            for series in releases:
                removed += clean_release_artifacts(work, series)
        protected = {f"{series}-{arch}" for series in releases}
        removed += prune_chroots(work, protected, args.keep_chroots)
        removed += prune_run_folders(work, args.keep_runs)
        for path in removed:
            print(f"cleanup: removed {path}", flush=True)
    except OSError as exc:
        print(f"FAIL: could not clean the work directory: {exc}")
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
        run_dir = new_run_dir(work, series, args.arch)
        report_path = run_dir / "report.json"
        rc = run_checks(chroot, series, args.arch, run_dir, report_path)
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
            "run_dir": str(run_dir), "check_report": str(report_path),
            "checks": checks,
        })
        try:
            for path in prune_run_folders(work, args.keep_runs):
                print(f"cleanup: removed old run {path}", flush=True)
        except OSError as exc:
            print(f"warning: could not clean old runs: {exc}", flush=True)
        if rc == 0:
            print(f"PASS: release {series}\n", flush=True)
        else:
            print(f"FAIL: release {series}: check_chroot.py exited with code {rc}\n", flush=True)
            failed.append(series)

    summary = disk_summary(work)
    print_disk_summary(work, summary)
    report = {
        "runner": "check_releases.py",
        "ok": not failed,
        "work_dir": str(work),
        "arch": args.arch,
        "host_arch": arch,
        "failed": failed,
        "tools": tool_versions(),
        "disk_use": summary,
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

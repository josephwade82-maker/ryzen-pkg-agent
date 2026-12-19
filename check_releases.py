#!/usr/bin/env python3
"""Build or reuse a clean chroot for each supported Ubuntu release and run the
chroot-backed self-checks on each release.

For each release, the runner reuses <work-dir>/sysroot/<series>-<arch> when it
exists. Otherwise it builds the chroot with CleanChroot.bootstrap. It then runs
check_chroot.py on that chroot and keeps the per-release check work in
<work-dir>/runs/<series>-<arch>. Old chroots under <work-dir>/sysroot that are
not for a supported release are removed first.

Usage: python3 check_releases.py [--work-dir DIR] [--releases LIST] [--arch native] [--mirror URL]
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

from ryzen_pkg_agent import CleanChroot, host_deb_arch

# Ubuntu releases supported by this starter (Ubuntu 24.04 and newer, in support).
SUPPORTED_RELEASES = (
    ("noble", "24.04 LTS"),
    ("resolute", "26.04 LTS"),
    ("stonking", "26.10"),
)
DEFAULT_MIRROR = "http://archive.ubuntu.com/ubuntu"


def parse_releases(text: str | None) -> list[str]:
    if not text:
        return [series for series, _ in SUPPORTED_RELEASES]
    known = {series for series, _ in SUPPORTED_RELEASES}
    wanted = [part for part in text.replace(",", " ").split() if part]
    unknown = [part for part in wanted if part not in known]
    if unknown:
        raise ValueError(
            "unknown or unsupported release(s): " + ", ".join(unknown)
            + ". Supported: " + ", ".join(series for series, _ in SUPPORTED_RELEASES)
        )
    # Keep the supported order and drop duplicates.
    return [series for series, _ in SUPPORTED_RELEASES if series in wanted]


def old_chroots(work: Path, arch: str) -> list[Path]:
    """Return chroot directories under work/sysroot for old releases."""
    base = work / "sysroot"
    if not base.is_dir():
        return []
    supported = {series for series, _ in SUPPORTED_RELEASES}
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


def run_checks(work: Path, chroot: CleanChroot, series: str, arch: str) -> int:
    checks_work = work / "runs" / f"{series}-{arch}"
    cmd = [
        sys.executable, str(Path(__file__).resolve().parent / "check_chroot.py"),
        "--work-dir", str(checks_work),
        "--sysroot", str(chroot.root),
        "--arch", arch,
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
    for series in releases:
        print(f"=== release {series} ({arch}) ===", flush=True)
        try:
            chroot, _created = prepare_chroot(work, series, arch, args.mirror)
        except (RuntimeError, OSError) as exc:
            print(f"FAIL: chroot {series}: {exc}\n", flush=True)
            failed.append(series)
            continue
        rc = run_checks(work, chroot, series, args.arch)
        if rc == 0:
            print(f"PASS: release {series}\n", flush=True)
        else:
            print(f"FAIL: release {series}: check_chroot.py exited with code {rc}\n", flush=True)
            failed.append(series)

    if failed:
        print("FAIL: releases failed: " + ", ".join(failed))
        return 1
    print(f"PASS: all selected releases passed: {', '.join(releases)}. Work dir: {work}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

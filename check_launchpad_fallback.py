#!/usr/bin/env python3
"""Check that cleanup restores a package with the real Launchpad fallback.

The check finds a package in the clean chroot whose installed version is no
longer in the APT repositories. It writes a Build-Depends journal with the old
version marked as changed and no saved backup, then upgrades that package to an
APT version. Cleanup must fail the APT restore, download the old .deb from
Launchpad, check its package data, install it, and remove the journal and
backup folder.

This check needs network access to Launchpad.

Usage: python3 check_launchpad_fallback.py [--work-dir DIR] [--sysroot DIR]
"""

from __future__ import annotations

import argparse
import contextlib
import io
import shutil
import tempfile
from pathlib import Path

from ryzen_pkg_agent import DebianOptimizerAgent, parse_args, run

PACKAGE = "lpfallback"


class CheckFailure(RuntimeError):
    pass


def make_agent(work: Path, sysroot: str | None) -> DebianOptimizerAgent:
    argv = ["--package", PACKAGE, "--default-flags", "--sandbox", "chroot", "--work-dir", str(work)]
    if sysroot:
        argv += ["--sysroot", sysroot]
    return DebianOptimizerAgent(parse_args(argv))


def version_diff(expected: dict[str, str], actual: dict[str, str]) -> str:
    added = sorted(set(actual) - set(expected))
    removed = sorted(set(expected) - set(actual))
    changed = [f"{name}: {expected[name]} -> {actual[name]}"
               for name in sorted(set(expected) & set(actual)) if expected[name] != actual[name]]
    return f"added={added} removed={removed} changed={changed}"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


def choose_candidate(agent: DebianOptimizerAgent,
                     baseline: dict[str, str]) -> tuple[str, str, str, set[str]]:
    """Return (name, installed version, APT version, all APT versions)."""
    chroot = agent.chroot
    available = chroot.available_versions(sorted(baseline))
    for name in sorted(baseline):
        old = baseline[name]
        offered = available.get(name, set())
        if old in offered or not offered:
            continue
        for new in sorted(offered):
            rc, _, _ = run(["dpkg", "--compare-versions", new, "gt", old])
            if rc != 0:
                continue
            simulated = chroot.run(
                chroot.apt("install", "-s", "--no-install-recommends", f"{name}={new}"),
                preload=chroot.use_preload,
            )
            if simulated[0] != 0:
                continue
            lines = simulated[1].splitlines()
            installed = [line.split()[1] for line in lines if line.startswith("Inst ")]
            removed = [line for line in lines if line.startswith("Remv ")]
            if installed == [name] and not removed:
                return name, old, new, offered
    raise CheckFailure(
        "no package in the chroot has an installed version that APT no longer offers "
        "and an APT version that only upgrades that package"
    )


def check_deb(path: Path, name: str, old: str, arch: str) -> tuple[int, str]:
    size = path.stat().st_size
    rc, out, err = run(["dpkg-deb", "-f", str(path), "Package", "Version", "Architecture"])
    require(rc == 0, f"dpkg-deb could not read the downloaded file: {err or out}")
    fields = {}
    for line in out.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
    require(fields.get("Package") == name,
            f"downloaded file Package is {fields.get('Package')!r}, not {name!r}")
    require(fields.get("Version") == old,
            f"downloaded file Version is {fields.get('Version')!r}, not {old!r}")
    actual = fields.get("Architecture")
    require(actual in (arch, "all"),
            f"downloaded file Architecture is {actual!r}, not {arch!r} or 'all'")
    expected = f"{name}_{old.split(':', 1)[-1]}_{actual}.deb"
    require(path.name == expected,
            f"downloaded file has an unexpected name: {path.name} (expected {expected})")
    return size, actual


def rescue_cleanup(work: Path, sysroot: str | None) -> None:
    """Run cleanup from a fresh agent if the check failed part way."""
    try:
        fresh = make_agent(work, sysroot)
        if not fresh.chroot or not fresh.chroot.exists():
            return
        journal = fresh.chroot_journal_path()
        if not journal or not journal.exists():
            print("rescue cleanup: no journal to clean")
            return
        ok = fresh.cleanup_chroot_packages()
        print(f"rescue cleanup: ok={ok}, journal={journal.exists()}")
    except Exception as exc:
        print(f"rescue cleanup failed: {type(exc).__name__}: {exc}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-dir", help="work directory (default: a temporary directory)")
    parser.add_argument("--sysroot", help="clean chroot directory (default: under work dir)")
    args = parser.parse_args()

    base = tempfile.mkdtemp(prefix="lp-fallback-") if not args.work_dir else args.work_dir
    work = Path(base).resolve()
    work.mkdir(parents=True, exist_ok=True)
    agent = make_agent(work, args.sysroot)
    if not agent.chroot or not agent.chroot.exists():
        print("FAIL: no prepared clean chroot was found")
        return 1
    journal = agent.chroot_journal_path()
    backup_dir = agent.chroot_backup_dir()
    if journal.exists() or backup_dir.exists():
        print("FAIL: the chroot already has a Build-Depends journal or backup folder")
        return 1

    chroot = agent.chroot
    baseline = chroot.package_versions()
    print(f"chroot: {chroot.root}; baseline: {len(baseline)} packages")
    try:
        with agent.hold_chroot_lock():
            name, old, new, offered = choose_candidate(agent, baseline)
            print(f"candidate: {name} {old} (installed version not in APT; "
                  f"APT offers {', '.join(sorted(offered))})")

            # Save the journal first, so cleanup can also undo a failed upgrade.
            agent.write_chroot_journal({
                "baseline": baseline, "added": [], "changed": {name: old}, "backups": {},
            })
            print(f"journal: baseline saved; {name} marked changed; no saved backup")

            rc, out, err = chroot.run(
                chroot.apt("install", "-y", "--no-install-recommends", f"{name}={new}"),
                preload=chroot.use_preload,
            )
            require(rc == 0, f"simulated Build-Depends upgrade failed: {(err or out).strip()}")
            upgraded = chroot.package_versions()
            require(upgraded.get(name) == new,
                    f"simulated upgrade did not install {name}={new}")
            print(f"simulated Build-Depends upgrade: {name} {old} -> {new}")

            real_download = chroot.download_old_deb
            downloads = []

            def record_download(pkg, version, dest_dir):
                path = real_download(pkg, version, dest_dir)
                info = {"package": pkg, "version": version, "path": path}
                downloads.append(info)
                if path is None:
                    return path
                try:
                    info["in_backup_dir"] = path.parent.resolve() == backup_dir.resolve()
                    info["parts"] = [p.name for p in path.parent.iterdir()
                                     if p.name.endswith(".part")]
                    info["name"] = path.name
                    info["size"], info["arch"] = check_deb(path, pkg, version, chroot.arch)
                except Exception as exc:
                    # Stop cleanup before it installs a file that failed validation.
                    raise CheckFailure(f"downloaded file failed validation: {exc}") from exc
                return path

            chroot.download_old_deb = record_download
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                ok = agent.cleanup_chroot_packages()
            log = buf.getvalue()
            for line in log.splitlines():
                print("  " + line)
            require(ok, "cleanup returned False instead of restoring the package (see cleanup log above)")
            require("fetching from Launchpad" in log,
                    "cleanup did not use the Launchpad fallback; APT restored the old version")
            require(len(downloads) == 1
                    and (downloads[0]["package"], downloads[0]["version"]) == (name, old),
                    f"unexpected download calls: "
                    f"{[(d['package'], d['version']) for d in downloads]}")
            info = downloads[0]
            require(info["path"] is not None, f"Launchpad did not return {name}={old}")
            require(info["in_backup_dir"],
                    f"downloaded file is not in the chroot backup folder: {info['path']}")
            require(not info["parts"],
                    f"partial download files were left behind: {info['parts']}")
            print(f"downloaded: {info['name']} ({info['size']} bytes, {info['arch']}); "
                  f"package data matches")

            final = chroot.package_versions()
            require(final == baseline,
                    f"chroot does not match the baseline ({version_diff(baseline, final)})")
            require(not journal.exists(), "the Build-Depends journal was not removed")
            require(not backup_dir.exists(), "the backup folder was not removed")
            print("cleanup: chroot matches the baseline; journal and backup folder removed")
    except Exception as exc:
        message = str(exc) if isinstance(exc, CheckFailure) else f"{type(exc).__name__}: {exc}"
        print(f"FAIL: {message}")
        rescue_cleanup(work, args.sysroot)
        return 1

    print(f"PASS: APT could not restore {name}; the Launchpad fallback downloaded and "
          f"installed the old version. Work dir: {work}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

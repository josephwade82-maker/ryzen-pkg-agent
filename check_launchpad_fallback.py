#!/usr/bin/env python3
"""Check that cleanup restores a package with the real Launchpad fallback.

The check finds a package in the clean chroot whose installed version is no
longer in the APT repositories. On a fresh chroot, it first installs an old
version of a package from Launchpad, so the chroot has such a package. Before
the test upgrade, it checks that Launchpad has the old .deb. It writes a
Build-Depends journal with the old version marked as changed and no saved
backup, then upgrades that package to an APT version. Cleanup must fail the
APT restore, download the old .deb from Launchpad, check its package data,
install it, and remove the journal and backup folder. At the end, the chroot
is put back in its original state.

This check needs network access to Launchpad.

Usage: python3 check_launchpad_fallback.py [--work-dir DIR] [--sysroot DIR]
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import shutil
import tempfile
import urllib.parse
from pathlib import Path

import cve_patch
from ryzen_pkg_agent import DebianOptimizerAgent, parse_args, run

PACKAGE = "lpfallback"
LAUNCHPAD_API = "https://api.launchpad.net/1.0/ubuntu/+archive/primary"
PREFERRED_SETUP_PACKAGES = (
    "libpcre2-8-0", "libzstd1", "libssl3t64", "libcurl4t64", "libexpat1",
    "libxml2", "libnghttp2-14", "openssl", "tzdata",
)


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
            installed, removed = parse_apt_simulation(simulated[1])
            if installed == [name] and not removed:
                return name, old, new, offered
    raise CheckFailure(
        "no package in the chroot has an installed version that APT no longer offers "
        "and an APT version that only upgrades that package"
    )


def parse_apt_simulation(out: str) -> tuple[list[str], list[str]]:
    lines = out.splitlines()
    installed = [line.split()[1] for line in lines if line.startswith("Inst ")]
    removed = [line for line in lines if line.startswith("Remv ")]
    return installed, removed


def chroot_series(chroot) -> str:
    """Return the Ubuntu series recorded in the chroot, else the host series."""
    root = getattr(chroot, "root", None)
    if isinstance(root, (str, Path)):
        try:
            data = json.loads((Path(root) / ".ryzen-chroot").read_text(encoding="utf-8"))
            series = data.get("series")
            if isinstance(series, str) and series:
                return series
        except (OSError, ValueError, AttributeError):
            pass
    return getattr(chroot, "series", None) or ""


def superseded_versions(chroot, name: str) -> list[str]:
    """Return old Launchpad binary versions for name in the chroot series."""
    series = chroot_series(chroot)
    if not series:
        return []
    arch_series = f"https://api.launchpad.net/1.0/ubuntu/{series}/{chroot.arch}"
    query = urllib.parse.urlencode({
        "ws.op": "getPublishedBinaries", "binary_name": name, "exact_match": "true",
        "status": "Superseded", "distro_arch_series": arch_series,
    })
    raw = cve_patch.http_get(f"{LAUNCHPAD_API}?{query}", timeout=30)
    if raw is None:
        raise CheckFailure(f"could not ask Launchpad for old versions of {name}")
    try:
        entries = json.loads(raw).get("entries", [])
    except (ValueError, AttributeError) as exc:
        raise CheckFailure(f"bad Launchpad answer for old versions of {name}: {exc}") from exc
    versions = {
        str(entry.get("binary_package_version"))
        for entry in entries
        if entry.get("pocket") in ("Release", "Updates", "Security")
        and entry.get("binary_package_version")
    }
    return cve_patch.sort_versions(versions)


def check_old_deb_available(chroot, name: str, old: str, work: Path) -> None:
    """Check that Launchpad still has the old .deb before the test upgrade."""
    with tempfile.TemporaryDirectory(dir=work, prefix="preflight-") as tmp:
        path = chroot.download_old_deb(name, old, Path(tmp))
        require(path is not None,
                f"Launchpad has no old .deb for {name}={old}; the upgrade was not started")
        check_deb(path, name, old, chroot.arch)


def restore_package(agent: DebianOptimizerAgent, name: str, version: str) -> None:
    """Install a package version from APT, with the chroot lock held."""
    chroot = agent.chroot
    with agent.hold_chroot_lock():
        rc, out, err = chroot.run(
            chroot.apt("install", "-y", "--no-install-recommends", "--allow-downgrades",
                       f"{name}={version}"),
            preload=chroot.use_preload,
        )
    require(rc == 0, f"could not restore {name}={version}: {(err or out).strip()}")


def setup_old_version(agent: DebianOptimizerAgent,
                      baseline: dict[str, str],
                      work: Path) -> tuple[tuple[str, str, str, set[str]], dict[str, str]]:
    """Install an old Launchpad version of a package for the test to restore."""
    chroot = agent.chroot
    available = chroot.available_versions(sorted(baseline))
    names = [name for name in PREFERRED_SETUP_PACKAGES if name in baseline]
    names += [
        name for name in sorted(baseline, key=lambda n: (not n.startswith("lib"), n))
        if name not in names
    ]
    setup_dir = work / "setup-debs"
    setup_dir.mkdir(exist_ok=True)
    try:
        for name in names:
            orig = baseline[name]
            offered = available.get(name, set())
            if orig not in offered:
                continue
            for old in reversed(superseded_versions(chroot, name)):
                if old in offered or not cve_patch.dpkg_compare(orig, "gt", old):
                    continue
                deb = chroot.download_old_deb(name, old, setup_dir)
                if deb is None:
                    continue
                inside = chroot.root / "tmp" / deb.name
                spec = f"/tmp/{deb.name}"
                try:
                    try:
                        check_deb(deb, name, old, chroot.arch)
                    except CheckFailure:
                        continue
                    shutil.copyfile(deb, inside)
                    rc, out, _ = chroot.run(
                        chroot.apt("install", "-s", "--no-install-recommends",
                                   "--allow-downgrades", spec),
                        preload=chroot.use_preload,
                    )
                    installed, removed = parse_apt_simulation(out)
                    if rc != 0 or installed != [name] or removed:
                        continue
                    rc, out, err = chroot.run(
                        chroot.apt("install", "-y", "--no-install-recommends",
                                   "--allow-downgrades", spec),
                        preload=chroot.use_preload,
                    )
                finally:
                    inside.unlink(missing_ok=True)
                    deb.unlink(missing_ok=True)
                if rc != 0:
                    restore_package(agent, name, orig)
                    raise CheckFailure(
                        f"could not install old version {name}={old} from Launchpad: "
                        f"{(err or out).strip()}"
                    )
                try:
                    expected = dict(baseline)
                    expected[name] = old
                    test_baseline = chroot.package_versions()
                    if test_baseline != expected:
                        raise CheckFailure(
                            f"installing {name}={old} changed other packages "
                            f"({version_diff(expected, test_baseline)})"
                        )
                    candidate = choose_candidate(agent, test_baseline)
                    if candidate[0] != name:
                        raise CheckFailure("another package became the candidate")
                except CheckFailure:
                    restore_package(agent, name, orig)
                    continue
                except Exception:
                    restore_package(agent, name, orig)
                    raise
                return candidate, test_baseline
    finally:
        shutil.rmtree(setup_dir, ignore_errors=True)
    raise CheckFailure(
        "no package in the chroot has a stale installed version, and no package "
        "could be downgraded to an old Launchpad version"
    )


def prepare_candidate(agent: DebianOptimizerAgent, baseline: dict[str, str],
                      work: Path) -> tuple[tuple[str, str, str, set[str]], dict[str, str],
                                           tuple[str, str] | None]:
    """Return (candidate, test baseline, original version to restore or None)."""
    try:
        return choose_candidate(agent, baseline), baseline, None
    except CheckFailure:
        pass
    candidate, test_baseline = setup_old_version(agent, baseline, work)
    name = candidate[0]
    return candidate, test_baseline, (name, baseline[name])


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
    setup_restore = None
    try:
        with agent.hold_chroot_lock():
            candidate, test_baseline, setup_restore = prepare_candidate(agent, baseline, work)
            name, old, new, offered = candidate
            if setup_restore:
                print(f"setup: installed old version from Launchpad: {name} "
                      f"{baseline[name]} -> {old} (temporary)")
            print(f"candidate: {name} {old} (installed version not in APT; "
                  f"APT offers {', '.join(sorted(offered))})")

            check_old_deb_available(chroot, name, old, work)
            print(f"preflight: Launchpad has {name}={old}; the upgrade can be undone")

            # Save the journal first, so cleanup can also undo a failed upgrade.
            agent.write_chroot_journal({
                "baseline": test_baseline, "added": [], "changed": {name: old}, "backups": {},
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
            require(final == test_baseline,
                    f"chroot does not match the test baseline "
                    f"({version_diff(test_baseline, final)})")
            require(not journal.exists(), "the Build-Depends journal was not removed")
            require(not backup_dir.exists(), "the backup folder was not removed")
            print("cleanup: chroot matches the test baseline; journal and backup folder removed")

            if setup_restore:
                restore_name, restore_version = setup_restore
                restore_package(agent, restore_name, restore_version)
                final = chroot.package_versions()
                require(final == baseline,
                        f"chroot does not match the original baseline "
                        f"({version_diff(baseline, final)})")
                print(f"restored: {restore_name}={restore_version}; "
                      f"chroot matches the original baseline")
    except Exception as exc:
        message = str(exc) if isinstance(exc, CheckFailure) else f"{type(exc).__name__}: {exc}"
        print(f"FAIL: {message}")
        rescue_cleanup(work, args.sysroot)
        if setup_restore:
            restore_name, restore_version = setup_restore
            try:
                restore_package(agent, restore_name, restore_version)
                print(f"rescue restore: {restore_name}={restore_version}")
            except Exception as restore_exc:
                print(f"rescue restore failed: {restore_exc}")
        return 1

    restored = " Chroot restored to its original state." if setup_restore else ""
    print(f"PASS: APT could not restore {name}; the Launchpad fallback downloaded and "
          f"installed the old version.{restored} Work dir: {work}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

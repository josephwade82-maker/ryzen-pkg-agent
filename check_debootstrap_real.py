#!/usr/bin/env python3
"""Real check: bootstrap a chroot with debootstrap and build a small package.

This check uses the real Ubuntu mirror and network access with no mocks. It
verifies the bundled pinned local keyring against its expected SHA-256 and
uses real gpgv to verify the Ubuntu InRelease signature with that keyring. It
downloads, checksum-verifies, and extracts the real debootstrap package. Then
it runs real debootstrap with --force-check-gpg and the trusted keyring. It
installs build-essential and fakeroot inside the new chroot and builds a tiny
fixture package with dpkg-buildpackage.

It needs gpgv, dpkg-deb, network access, and either root or working user
namespaces. It uses no fake wrappers and no LLM key.

Usage: python3 check_debootstrap_real.py [--work-dir DIR] [--dist DIST]
                                         [--mirror URL]
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import tempfile
from pathlib import Path

import ryzen_pkg_agent
from ryzen_pkg_agent import CleanChroot, host_deb_arch, os_release_field, tail

DEFAULT_MIRROR = "https://archive.ubuntu.com/ubuntu"
PKG = "chrootcheck"
VERSION = "1.0"

PROGRAM = """\
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--version") == 0) {
        puts("chrootcheck 1.0");
        return 0;
    }
    puts("ok");
    return 0;
}
"""

MAKEFILE = """\
CFLAGS ?= -O2
chrootcheck: chrootcheck.c
\t$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o chrootcheck chrootcheck.c
clean:
\trm -f chrootcheck
"""

CONTROL = """\
Source: chrootcheck
Section: devel
Priority: optional
Maintainer: Test <test@example.com>
Build-Depends: gcc, make
Standards-Version: 4.6.0
Rules-Requires-Root: no

Package: chrootcheck
Architecture: any
Description: real chroot setup check
 Test package for check_debootstrap_real.py.
"""

RULES = """\
#!/usr/bin/make -f
.PHONY: build binary clean
ARCH := $(shell dpkg-architecture -qDEB_HOST_ARCH)

build:
\t$(MAKE) chrootcheck

binary: build
\tinstall -D -m0755 chrootcheck debian/chrootcheck/usr/bin/chrootcheck
\tmkdir -p debian/chrootcheck/DEBIAN
\tprintf 'Package: chrootcheck\\nVersion: 1.0\\nArchitecture: %s\\nSection: devel\\nPriority: optional\\nMaintainer: Test <test@example.com>\\nDescription: real chroot setup check\\n' "$(ARCH)" > debian/chrootcheck/DEBIAN/control
\tdpkg-deb --root-owner-group --build debian/chrootcheck ../chrootcheck_1.0_$(ARCH).deb
\techo "chrootcheck_1.0_$(ARCH).deb devel optional" > debian/files

clean:
\trm -f chrootcheck
\trm -rf debian/chrootcheck debian/files
"""


class CheckFailure(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


def write_fixture(pkg: Path, series: str) -> None:
    (pkg / "debian" / "source").mkdir(parents=True)
    (pkg / "chrootcheck.c").write_text(PROGRAM, encoding="utf-8")
    (pkg / "Makefile").write_text(MAKEFILE, encoding="utf-8")
    (pkg / "debian" / "control").write_text(CONTROL, encoding="utf-8")
    (pkg / "debian" / "rules").write_text(RULES, encoding="utf-8")
    (pkg / "debian" / "rules").chmod(0o755)
    (pkg / "debian" / "source" / "format").write_text("3.0 (native)\n", encoding="utf-8")
    (pkg / "debian" / "changelog").write_text(
        f"{PKG} ({VERSION}) {series}; urgency=low\n\n  * Initial.\n\n"
        " -- Test <test@example.com>  Thu, 01 Jan 2026 00:00:00 +0000\n",
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-dir", help="work directory (default: a temporary directory)")
    parser.add_argument("--dist", help="chroot release (default: host release codename)")
    parser.add_argument("--mirror", default=DEFAULT_MIRROR, help="Ubuntu mirror for debootstrap")
    args = parser.parse_args()

    temp = None
    try:
        for tool in ("gpgv", "dpkg-deb"):
            require(shutil.which(tool) is not None, f"{tool} is not installed")
        ok, why = CleanChroot.supported()
        require(
            ok,
            "clean chroot needs unprivileged user namespaces (or root): "
            + (why or "unshare failed"),
        )
        series = args.dist or os_release_field("VERSION_CODENAME") or "noble"
        arch = host_deb_arch()
        if args.work_dir:
            root = Path(args.work_dir).resolve()
            root.mkdir(parents=True, exist_ok=True)
            for name in ("sysroot", "sandbox", "fixture"):
                shutil.rmtree(root / name, ignore_errors=True)
        else:
            temp = tempfile.TemporaryDirectory(prefix="debootstrap-real-")
            root = Path(temp.name)

        chroot = CleanChroot(root / "sysroot", series, args.mirror, arch, root / "sandbox")
        gpgv = shutil.which("gpgv")
        print(f"gpgv: {gpgv}", flush=True)
        print(f"bootstrap: {series}/{arch} from {args.mirror}", flush=True)

        local_keyring = Path(ryzen_pkg_agent.UBUNTU_KEYRING_LOCAL_PATH)
        require(local_keyring.is_file(), f"missing pinned local keyring: {local_keyring}")
        digest = hashlib.sha256(local_keyring.read_bytes()).hexdigest()
        require(
            digest == ryzen_pkg_agent.UBUNTU_KEYRING_LOCAL_SHA256,
            f"pinned local keyring SHA-256 mismatch: {digest}",
        )
        print(f"pinned local keyring: {local_keyring} (SHA-256 {digest})", flush=True)

        release_url = f"{args.mirror.rstrip('/')}/dists/{series}/InRelease"
        release_file = root / "InRelease"
        try:
            with ryzen_pkg_agent.https_urlopen(release_url, timeout=120) as resp:
                release_file.write_bytes(resp.read())
        except Exception as exc:
            raise CheckFailure(f"could not fetch {release_url}: {exc}") from exc
        verified = subprocess.run(
            [gpgv, "--keyring", str(local_keyring), str(release_file)],
            capture_output=True, text=True,
        )
        release_file.unlink(missing_ok=True)
        verified_output = (verified.stdout or "") + "\n" + (verified.stderr or "")
        require(
            verified.returncode == 0 and "Good signature" in verified_output,
            f"gpgv did not verify {release_url} with the pinned keyring:\n"
            + tail(verified_output),
        )
        print(f"PASS: gpgv verified {release_url} with the pinned local keyring", flush=True)

        keyring = chroot._debootstrap_gpg()
        require(keyring.is_file(), f"trusted Ubuntu keyring is missing: {keyring}")
        print(f"debootstrap keyring: {keyring}", flush=True)
        script, db_dir = chroot._debootstrap_from_mirror(say=lambda message: print(message, flush=True))
        require(script.is_file(), f"debootstrap package did not provide {script}")
        require(db_dir.is_dir(), f"debootstrap package did not provide {db_dir}")
        cmd = chroot._debootstrap_command(script, db_dir, keyring)
        require("--force-check-gpg" in cmd, "debootstrap command does not force GPG checks")
        require("--no-check-gpg" not in cmd, f"debootstrap command disables GPG checks: {cmd}")
        require(f"--keyring={keyring}" in cmd, f"debootstrap command uses wrong keyring: {cmd}")
        print("PASS: downloaded, checksum-verified, and extracted the debootstrap package", flush=True)

        chroot._bootstrap_debootstrap(say=lambda message: print(message, flush=True))
        require((chroot.root / "usr/bin/dpkg").is_file(), "the new chroot has no dpkg")
        require(not (chroot.root / "debootstrap").exists(), "the chroot left /debootstrap behind")
        print("PASS: debootstrap ran with gpgv verification and the trusted Ubuntu keyring", flush=True)

        chroot._write_config()
        chroot._supply_ca_certificates()
        chroot._prepare_devices()
        if chroot.use_preload:
            chroot._build_preload()
        rc, out, err = chroot.run(chroot.apt("update"), preload=chroot.use_preload)
        require(rc == 0, "apt-get update failed in the new chroot:\n" + tail(err or out))
        rc, out, err = chroot.run(
            chroot.apt(
                "install", "-y", "--no-install-recommends", "--no-install-suggests",
                "build-essential", "fakeroot",
            ),
            preload=chroot.use_preload,
        )
        require(rc == 0, "installing build tools in the new chroot failed:\n" + tail(err or out))
        print("PASS: installed build-essential and fakeroot in the chroot", flush=True)

        fixture = root / "fixture"
        pkg_dir = fixture / f"{PKG}-{VERSION}"
        write_fixture(pkg_dir, series)
        rc, out, err = chroot.run(
            ["dpkg-buildpackage", "-us", "-uc", "-b"],
            cwd=pkg_dir, bind=fixture, env={"DEB_BUILD_OPTIONS": "nocheck"},
        )
        require(
            rc == 0,
            "package build in the new chroot failed:\n" + tail((out or "") + "\n" + (err or "")),
        )
        debs = sorted(fixture.glob(f"{PKG}_*.deb"))
        require(len(debs) == 1, f"expected one built .deb, got: {debs}")
        deb = debs[0]
        meta = subprocess.run(
            ["dpkg-deb", "-f", str(deb), "Package", "Version", "Architecture"],
            capture_output=True, text=True,
        )
        require(
            meta.returncode == 0,
            "dpkg-deb -f failed on the built package: " + tail(meta.stderr or meta.stdout),
        )
        require(
            f"Package: {PKG}" in meta.stdout and f"Version: {VERSION}" in meta.stdout,
            "unexpected built package metadata: " + meta.stdout.strip(),
        )
        binary = pkg_dir / "debian" / PKG / "usr" / "bin" / PKG
        require(binary.is_file(), f"the build did not install {PKG} into the package tree")
        version = subprocess.run([str(binary), "--version"], capture_output=True, text=True)
        require(
            version.returncode == 0 and version.stdout.strip() == f"{PKG} {VERSION}",
            f"the built binary failed: rc={version.returncode}, "
            f"out={version.stdout!r}, err={version.stderr!r}",
        )
        print(f"PASS: dpkg-buildpackage built {deb.name} and the binary reports {PKG} {VERSION}", flush=True)
        print("PASS: real chroot bootstrap and package build check finished", flush=True)
        return 0
    except (CheckFailure, OSError, RuntimeError, ValueError) as exc:
        print(f"FAIL: {exc}", flush=True)
        return 1
    finally:
        if temp is not None:
            temp.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

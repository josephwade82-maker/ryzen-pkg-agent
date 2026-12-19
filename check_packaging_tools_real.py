#!/usr/bin/env python3
"""Run the packaging stages with real sbuild and real reprepro.

This optional check builds a tiny fixture package with the real sbuild command
and publishes the resulting .deb with the real reprepro command. It checks the
sbuild config, the built package metadata, the repository metadata, and the
package list from reprepro. It does not use fake wrappers.

It needs real sbuild, reprepro, gcc, make, and a usable sbuild unshare chroot
for the selected release. The weekly CI workflow installs these tools and
prepares the chroot. It needs network access for the sbuild chroot setup.

Usage: python3 check_packaging_tools_real.py [--work-dir DIR] [--dist DIST]
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from ryzen_pkg_agent import DebianOptimizerAgent, os_release_field, parse_args

PROGRAM = r"""\
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--version") == 0) {
        puts("realcheck 1.0");
        return 0;
    }
    puts("ok");
    return 0;
}
"""

MAKEFILE = """\
CFLAGS ?= -O2
realcheck: realcheck.c
\t$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o realcheck realcheck.c
clean:
\trm -f realcheck
"""

CONTROL = """\
Source: realcheck
Section: devel
Priority: optional
Maintainer: Test <test@example.com>
Build-Depends: gcc, make
Standards-Version: 4.6.0
Rules-Requires-Root: no

Package: realcheck
Architecture: any
Depends: ${shlibs:Depends}, ${misc:Depends}
Description: real packaging tool check
 Test package for check_packaging_tools_real.py.
"""

RULES = """\
#!/usr/bin/make -f
export DEB_CFLAGS_MAINT_APPEND = $(DEB_CFLAGS_APPEND)
export DEB_LDFLAGS_MAINT_APPEND = $(DEB_LDFLAGS_APPEND)
ARCH := $(shell dpkg-architecture -qDEB_HOST_ARCH)

build:
\t$(MAKE) CFLAGS="$(CFLAGS) $(DEB_CFLAGS_MAINT_APPEND)" LDFLAGS="$(LDFLAGS) $(DEB_LDFLAGS_MAINT_APPEND)" realcheck

binary: build
\tinstall -D -m0755 realcheck debian/realcheck/usr/bin/realcheck
\tmkdir -p debian/realcheck/DEBIAN
\tprintf 'Package: realcheck\\nVersion: 1.0\\nArchitecture: %s\\nMaintainer: Test <test@example.com>\\nDescription: real packaging tool check\\n' "$(ARCH)" > debian/realcheck/DEBIAN/control
\tdpkg-deb --root-owner-group --build debian/realcheck ../realcheck_1.0_$(ARCH).deb
\techo "realcheck_1.0_$(ARCH).deb devel optional" > debian/files

clean:
\trm -f realcheck
\trm -rf debian/realcheck debian/files
"""


class CheckFailure(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


def tool_version(tool: str) -> str:
    proc = subprocess.run([tool, "--version"], capture_output=True, text=True)
    lines = (proc.stdout or proc.stderr).strip().splitlines()
    return lines[0].strip() if proc.returncode == 0 and lines else "unknown"


def write_fixture(pkg: Path, series: str) -> None:
    (pkg / "debian" / "source").mkdir(parents=True)
    (pkg / "realcheck.c").write_text(PROGRAM, encoding="utf-8")
    (pkg / "Makefile").write_text(MAKEFILE, encoding="utf-8")
    (pkg / "debian" / "control").write_text(CONTROL, encoding="utf-8")
    (pkg / "debian" / "rules").write_text(RULES, encoding="utf-8")
    (pkg / "debian" / "rules").chmod(0o755)
    (pkg / "debian" / "source" / "format").write_text("3.0 (native)\n", encoding="utf-8")
    (pkg / "debian" / "changelog").write_text(
        "realcheck (1.0) %s; urgency=low\n\n  * Initial.\n\n"
        " -- Test <test@example.com>  Thu, 01 Jan 2026 00:00:00 +0000\n" % series,
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-dir", help="work directory (default: a temporary directory)")
    parser.add_argument("--dist", help="chroot release (default: host release codename)")
    args = parser.parse_args()

    temp = None
    try:
        for tool in ("sbuild", "reprepro", "dpkg-deb", "gcc", "make"):
            require(shutil.which(tool) is not None,
                    f"{tool} is not installed; install real sbuild and reprepro first")
        print(f"sbuild: {tool_version('sbuild')}", flush=True)
        print(f"reprepro: {tool_version('reprepro')}", flush=True)

        if args.work_dir:
            root = Path(args.work_dir).resolve()
            root.mkdir(parents=True, exist_ok=True)
            for name in ("work", "repo"):
                shutil.rmtree(root / name, ignore_errors=True)
        else:
            temp = tempfile.TemporaryDirectory(prefix="packaging-tools-real-")
            root = Path(temp.name)

        work = root / "work"
        repo = root / "repo"
        series = args.dist or os_release_field("VERSION_CODENAME") or "noble"
        agent = DebianOptimizerAgent(parse_args([
            "--package", "realcheck", "--sandbox", "host",
            "--builder", "sbuild", "--work-dir", str(work),
            "--repo-dir", str(repo),
        ]))
        agent.series = series
        agent.pkg_work.mkdir(parents=True, exist_ok=True)
        agent.pkg_dir = agent.pkg_work / "realcheck-1.0"
        write_fixture(agent.pkg_dir, series)

        ok, _output = agent.build(agent.build_env(), 1)
        if not ok:
            log = agent.success_log or (agent.pkg_work / "build-1.log")
            tail = log.read_text(encoding="utf-8", errors="replace")[-2000:] if log.is_file() else ""
            raise CheckFailure(
                f"real sbuild build failed. Check the sbuild unshare chroot for {series}. "
                f"Log: {log}\n{tail}"
            )
        config = agent.pkg_work / "sbuild.conf"
        require(config.is_file(), "sbuild.conf was not written")
        config_text = config.read_text(encoding="utf-8")
        require("DEB_CFLAGS_APPEND" in config_text and "-march=" in config_text,
                "sbuild.conf is missing the tuned flags")
        debs = sorted(agent.pkg_work.glob("realcheck_*.deb"))
        require(len(debs) == 1, f"expected one realcheck .deb, got: {debs}")
        deb = debs[0]
        meta = subprocess.run(
            ["dpkg-deb", "-f", str(deb), "Package", "Version", "Architecture"],
            capture_output=True, text=True,
        )
        require(meta.returncode == 0, f"dpkg-deb -f failed: {meta.stderr or meta.stdout}")
        require("Package: realcheck" in meta.stdout and "Version: 1.0" in meta.stdout,
                f"unexpected package metadata: {meta.stdout}")
        print(f"PASS: real sbuild built {deb.name} for {series}", flush=True)

        agent.publish_repository()
        stage = agent.state.get("stages", {}).get("repo", {})
        require(stage.get("ok") is True, f"real reprepro publish failed: {stage}")
        repo_path = Path(str(stage.get("path", "")))
        require((repo_path / "conf" / "distributions").is_file(),
                "reprepro distributions file is missing")
        log = agent.pkg_work / "reprepro.log"
        require(log.is_file(), "reprepro log was not saved")
        listing = subprocess.run(
            ["reprepro", "--basedir", str(repo_path), "list", series],
            capture_output=True, text=True,
        )
        require(listing.returncode == 0,
                f"reprepro list failed: {(listing.stderr or listing.stdout).strip()}")
        require("realcheck" in listing.stdout and "1.0" in listing.stdout,
                f"reprepro list does not contain the package: {listing.stdout}")
        print(f"PASS: real reprepro published {deb.name} into {repo_path}", flush=True)
        print("PASS: real packaging tool check finished", flush=True)
        return 0
    except (CheckFailure, OSError, RuntimeError, ValueError) as exc:
        print(f"FAIL: {exc}", flush=True)
        return 1
    finally:
        if temp is not None:
            temp.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

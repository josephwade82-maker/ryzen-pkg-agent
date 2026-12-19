#!/usr/bin/env python3
"""Check that a tuned build with a deliberately broken behavior fails the test gate.

It builds a tiny package in the clean chroot two times:
  good:   the program prints "ok" and `make check` passes
  broken: the program prints "broken", so the package's own test fails

The good run must finish with TUNED and tests ok. The broken run must stop at
the test gate with an error, write tests.ok=false to state.json, and not run
the flag check. The broken build is still tuned: check_flags on its .deb
must report TUNED.

Usage: python3 check_test_gate.py [--work-dir DIR] [--sysroot DIR] [--arch native]
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import shutil
import sys
import tempfile
from pathlib import Path

from ryzen_pkg_agent import DebianOptimizerAgent, parse_args

PKG = "gatecheck"

MAKEFILE = """\
CFLAGS ?= -O2
prog: prog.c
\t$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o prog prog.c
check: prog
\t@./prog | grep -qx ok
\t@echo "PASS: gatecheck"
clean:
\trm -f prog
"""

PROG_GOOD = '#include <stdio.h>\nint main(void){ puts("ok"); return 0; }\n'
PROG_BROKEN = '#include <stdio.h>\nint main(void){ puts("broken"); return 0; }\n'

CONTROL = """\
Source: gatecheck
Section: devel
Priority: optional
Maintainer: Test <test@example.com>
Build-Depends: debhelper-compat (= 13), gcc, make
Standards-Version: 4.6.0
Rules-Requires-Root: no

Package: gatecheck
Architecture: any
Depends: ${shlibs:Depends}, ${misc:Depends}
Description: test gate self-check
 Test package for check_test_gate.py.
"""

RULES = "#!/usr/bin/make -f\n%:\n\tdh $@\n"

CHANGELOG = """\
gatecheck (1.0) noble; urgency=low

  * Initial.

 -- Test <test@example.com>  Thu, 01 Jan 2026 00:00:00 +0000
"""


def write_fixture(root: Path, broken: bool) -> Path:
    pkg = root / "fixture" / f"{PKG}-1.0"
    (pkg / "debian" / "source").mkdir(parents=True)
    (pkg / "Makefile").write_text(MAKEFILE, encoding="utf-8")
    (pkg / "prog.c").write_text(PROG_BROKEN if broken else PROG_GOOD, encoding="utf-8")
    (pkg / "debian" / "control").write_text(CONTROL, encoding="utf-8")
    (pkg / "debian" / "rules").write_text(RULES, encoding="utf-8")
    (pkg / "debian" / "rules").chmod(0o755)
    (pkg / "debian" / "install").write_text("prog usr/bin\n", encoding="utf-8")
    (pkg / "debian" / "changelog").write_text(CHANGELOG, encoding="utf-8")
    (pkg / "debian" / "source" / "format").write_text("3.0 (native)\n", encoding="utf-8")
    return pkg


def make_agent(root: Path, argv: list[str], fixture: Path) -> DebianOptimizerAgent:
    agent = DebianOptimizerAgent(parse_args(argv + ["--work-dir", str(root)]))
    agent.pkg_work.mkdir(parents=True, exist_ok=True)
    # Use an empty tracker cache so the real CVE stage runs without network.
    cache = agent.work / "cve-cache"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "debian-security-tracker.json").write_text("{}\n", encoding="utf-8")

    def fetch_source() -> None:
        shutil.copytree(fixture, agent.pkg_work / fixture.name)
        agent.pkg_dir = agent.pkg_work / fixture.name
        agent.state["stages"]["fetch"] = {"dir": str(agent.pkg_dir)}

    agent.fetch_source = fetch_source
    return agent


def run_case(root: Path, argv: list[str], broken: bool):
    agent = make_agent(root, argv, write_fixture(root, broken))
    output = io.StringIO()
    error = None
    with contextlib.redirect_stdout(output):
        try:
            agent.run()
        except RuntimeError as exc:
            error = exc
    return agent, output.getvalue(), error


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-dir", help="work directory (default: a temporary directory)")
    parser.add_argument("--sysroot", help="clean chroot directory (default: under work dir)")
    parser.add_argument("--arch", default="native", help="Ryzen target")
    args = parser.parse_args()

    base = tempfile.mkdtemp(prefix="gatecheck-") if not args.work_dir else args.work_dir
    work = Path(base).resolve()
    if args.work_dir and work.exists():
        for name in ("good", "broken"):
            shutil.rmtree(work / name, ignore_errors=True)
    # --no-check skips tests during the debhelper build, so the test stage gate
    # is what catches the broken program.
    argv = ["--package", PKG, "--arch", args.arch, "--default-flags", "--no-check",
            "--sandbox", "chroot"]
    if args.sysroot:
        argv += ["--sysroot", args.sysroot]

    good_agent, good_out, good_err = run_case(work / "good", argv, broken=False)
    good_ok = (
        good_err is None
        and good_agent.state.get("tuned") is True
        and good_agent.state["stages"].get("tests", {}).get("ok") is True
        and "Done." in good_out
    )
    if not good_ok:
        print(good_out)
        print(f"FAIL: the good build did not finish as TUNED with passing tests ({good_err})")
        return 1

    bad_agent, bad_out, bad_err = run_case(work / "broken", argv, broken=True)
    state = bad_agent.state
    saved = json.loads((bad_agent.pkg_work / "state.json").read_text(encoding="utf-8"))
    test_failed = (
        bad_err is not None
        and "Tests failed" in str(bad_err)
        and state["stages"].get("tests", {}).get("ok") is False
        and saved["stages"].get("tests", {}).get("ok") is False
        and "stages.flags" not in state["stages"]
        and state.get("tuned") is None
        and "Done." not in bad_out
    )
    if not test_failed:
        print(bad_out)
        print(f"FAIL: the broken build did not stop at the test gate ({bad_err})")
        return 1

    # Prove the broken build itself is tuned, even though the run stopped early.
    flag_out = io.StringIO()
    with contextlib.redirect_stdout(flag_out):
        bad_agent.check_flags()
    flags = state["stages"]["flags"]
    if flags["status"] != "tuned" or state.get("tuned") is not True:
        print(flag_out.getvalue())
        print(f"FAIL: the broken build is not TUNED ({flags})")
        return 1

    print(f"good:   tests passed, flag check {good_agent.state['stages']['flags']['status']}")
    print("broken: run stopped with: " + str(bad_err))
    print(f"broken: tests.ok=false, flag check {flags['status']} ({flags['reason']})")
    print(f"PASS: a tuned build with broken behavior fails the test gate. Work dir: {work}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

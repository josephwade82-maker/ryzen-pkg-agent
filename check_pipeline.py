#!/usr/bin/env python3
"""Check the full pipeline offline with a fake LLM server and a local package.

The fake server answers the plan and repair requests like an OpenAI-compatible
LLM. The fixture build fails first, the fake LLM sends a repair diff, the next
build passes, tests pass, the flags check passes, and a fake hyperfine runs the
benchmark. Fake sbuild, reprepro, and pperf (sampler) commands run the new
stages end to end: a chroot pass uses dpkg, and a host pass uses sbuild. No real
LLM key and no network access are needed.

Usage: python3 check_pipeline.py [--work-dir DIR] [--sysroot DIR] [--arch native]
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import io
import json
import os
import shutil
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from ryzen_pkg_agent import DebianOptimizerAgent, host_deb_arch, os_release_field, parse_args

PKG = "pipecheck"
PLAN = {
    "extra_cflags": "-fno-plt",
    "extra_ldflags": "",
    "rustflags": "",
    "use_pgo": False,
    "notes": "offline pipeline self-check plan",
}
BROKEN_SOURCE = '#include <stdio.h>\nint main(void) { puts("ok") return 0; }\n'
FIXED_SOURCE = """\
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--version") == 0) {
        puts("pipecheck 1.0");
        return 0;
    }
    puts("ok");
    return 0;
}
"""
REPAIR_DIFF = "".join(difflib.unified_diff(
    BROKEN_SOURCE.splitlines(keepends=True),
    FIXED_SOURCE.splitlines(keepends=True),
    fromfile="a/pipecheck.c",
    tofile="b/pipecheck.c",
))

MAKEFILE = """\
CFLAGS ?= -O2
pipecheck: pipecheck.c
\t$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o pipecheck pipecheck.c
check: pipecheck
\t@./pipecheck | grep -qx ok
\t@echo "PASS: pipecheck"
clean:
\trm -f pipecheck
"""

CONTROL = """\
Source: pipecheck
Section: devel
Priority: optional
Maintainer: Test <test@example.com>
Build-Depends: gcc, make
Standards-Version: 4.6.0
Rules-Requires-Root: no

Package: pipecheck
Architecture: any
Depends: ${shlibs:Depends}, ${misc:Depends}
Description: offline pipeline self-check
 Test package for check_pipeline.py.
"""

RULES = """\
#!/usr/bin/make -f
export DEB_CFLAGS_MAINT_APPEND = $(DEB_CFLAGS_APPEND)
export DEB_LDFLAGS_MAINT_APPEND = $(DEB_LDFLAGS_APPEND)
ARCH := $(shell dpkg-architecture -qDEB_HOST_ARCH)

build:
\t$(MAKE) CFLAGS="$(CFLAGS) $(DEB_CFLAGS_MAINT_APPEND)" LDFLAGS="$(LDFLAGS) $(DEB_LDFLAGS_MAINT_APPEND)" pipecheck

binary: build
\tinstall -D -m0755 pipecheck debian/pipecheck/usr/bin/pipecheck
\tmkdir -p debian/pipecheck/DEBIAN
\tprintf 'Package: pipecheck\\nVersion: 1.0\\nArchitecture: %s\\nMaintainer: Test <test@example.com>\\nDescription: offline pipeline self-check\\n' "$(ARCH)" > debian/pipecheck/DEBIAN/control
\tdpkg-deb --root-owner-group --build debian/pipecheck ../pipecheck_1.0_$(ARCH).deb
\techo "pipecheck_1.0_$(ARCH).deb devel optional" > debian/files

clean:
\trm -f pipecheck
\trm -rf debian/pipecheck debian/files
"""

CHANGELOG = """\
pipecheck (1.0) noble; urgency=low

  * Initial.

 -- Test <test@example.com>  Thu, 01 Jan 2026 00:00:00 +0000
"""

HYPERFINE = """\
#!/usr/bin/env python3
import json
import subprocess
import sys
from pathlib import Path

args = sys.argv[1:]
if args == ["--version"]:
    print("hyperfine 2.0.0-fake")
    sys.exit(0)
commands = {}
for i, token in enumerate(args):
    if token == "-n" and i + 2 < len(args):
        commands[args[i + 1]] = args[i + 2]
log = Path(__file__).resolve().parent / "hyperfine-args.json"
log.write_text(json.dumps(args) + "\\n", encoding="utf-8")
for name, command in commands.items():
    proc = subprocess.run(command, shell=True, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(f"fake hyperfine: {name} command failed: {command}\\n{proc.stderr}\\n")
        sys.exit(proc.returncode)
out = args[args.index("--export-json") + 1]

def result(name, mean):
    offsets = (-4, -3, -2, -1, 0, 0, 1, 2, 3, 4)
    values = [mean + offset * 0.00001 for offset in offsets]
    return {
        "command": commands[name],
        "name": name,
        "measurements": [
            {"time_wall_clock": {"value": value, "unit": "second"}, "exit_code": 0}
            for value in values
        ],
        "summary": {"time_wall_clock": {"unit": "second", "count": len(values),
                                          "mean": mean, "stddev": 0.00002}},
    }

data = {
    "schema_version": 2,
    "primary_metric": "time_wall_clock",
    "results": [result("stock", 0.0030), result("tuned", 0.0025)],
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(data, fh)
"""

STOCK_PROGRAM = """\
#!/bin/sh
if [ "$1" = "--version" ]; then
    echo "pipecheck 1.0"
else
    echo "ok"
fi
"""

SBUILD_WRAPPER = """\
#!/usr/bin/env python3
import json
import os
import re
import subprocess
import sys
from pathlib import Path

base = Path(__file__).resolve().parent
config = os.environ.get("SBUILD_CONFIG", "")
text = Path(config).read_text(encoding="utf-8") if config and Path(config).is_file() else ""
env = os.environ.copy()
for key, value in re.findall(r"'([^']+)'\\s*=>\\s*'([^']*)'", text):
    env[key] = value
(base / "sbuild-args.json").write_text(
    json.dumps({"argv": sys.argv[1:], "config": config, "config_text": text,
                "cflags": env.get("DEB_CFLAGS_APPEND", "")}),
    encoding="utf-8",
)
proc = subprocess.run(
    ["dpkg-buildpackage", "-us", "-uc", "-b", "-d"],
    env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
)
sys.stdout.write(proc.stdout)
sys.exit(proc.returncode)
"""

REPREPRO_WRAPPER = """\
#!/usr/bin/env python3
import json
import sys
from pathlib import Path

base = Path(__file__).resolve().parent
args = sys.argv[1:]
(base / "reprepro-args.json").write_text(json.dumps(args), encoding="utf-8")
if "--basedir" in args:
    repo = Path(args[args.index("--basedir") + 1])
    (repo / "pool" / "main").mkdir(parents=True, exist_ok=True)
print("fake reprepro included the package")
"""

SAMPLER_WRAPPER = """\
#!/usr/bin/env python3
import json
import sys
from pathlib import Path

base = Path(__file__).resolve().parent
args = sys.argv[1:]
(base / "sampler-args.json").write_text(json.dumps(args), encoding="utf-8")
if "-o" in args:
    out = Path(args[args.index("-o") + 1])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(b"fake pperf profile")
print("fake pperf sampler collected samples")
"""


class CheckFailure(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


def write_fixture(root: Path) -> Path:
    pkg = root / "fixture" / f"{PKG}-1.0"
    (pkg / "debian" / "source").mkdir(parents=True)
    (pkg / "Makefile").write_text(MAKEFILE, encoding="utf-8")
    (pkg / "pipecheck.c").write_text(BROKEN_SOURCE, encoding="utf-8")
    (pkg / "debian" / "control").write_text(CONTROL, encoding="utf-8")
    (pkg / "debian" / "rules").write_text(RULES, encoding="utf-8")
    (pkg / "debian" / "rules").chmod(0o755)
    (pkg / "debian" / "changelog").write_text(CHANGELOG, encoding="utf-8")
    (pkg / "debian" / "source" / "format").write_text("3.0 (native)\n", encoding="utf-8")
    return pkg


def write_tool_bin(root: Path) -> Path:
    bin_dir = root / "bin"
    bin_dir.mkdir(parents=True)
    for name, text in (
        ("hyperfine", HYPERFINE), ("pipecheck", STOCK_PROGRAM),
        ("sbuild", SBUILD_WRAPPER), ("reprepro", REPREPRO_WRAPPER),
        ("sampler", SAMPLER_WRAPPER),
    ):
        path = bin_dir / name
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)
    return bin_dir


class FakeLLMHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length))
        system = payload["messages"][0]["content"]
        if "Debian package maintainer" in system:
            kind, content = "plan", json.dumps(PLAN)
        else:
            kind, content = "repair", REPAIR_DIFF
        self.server.requests.append(kind)
        body = json.dumps({"choices": [{"message": {"content": content}}]}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def run_pipeline(work: Path, argv: list[str], fixture: Path) -> tuple[DebianOptimizerAgent, str, str | None]:
    agent = DebianOptimizerAgent(parse_args(argv))
    agent.pkg_work.mkdir(parents=True, exist_ok=True)
    cache = agent.work / "cve-cache"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "debian-security-tracker.json").write_text("{}\n", encoding="utf-8")

    def fetch_source() -> None:
        if agent.pkg_work.exists():
            shutil.rmtree(agent.pkg_work)
        agent.pkg_work.mkdir(parents=True, exist_ok=True)
        shutil.copytree(fixture, agent.pkg_work / fixture.name)
        agent.pkg_dir = agent.pkg_work / fixture.name
        agent.state["stages"]["fetch"] = {"dir": str(agent.pkg_dir)}

    agent.fetch_source = fetch_source
    output = io.StringIO()
    error = None
    with contextlib.redirect_stdout(output):
        try:
            agent.run()
        except RuntimeError as exc:
            error = str(exc)
    return agent, output.getvalue(), error


def check_tool_stages(agent: DebianOptimizerAgent, manifest: dict, label: str) -> None:
    stages = agent.state["stages"]
    profile = stages.get("pperf", {})
    require(profile.get("ok") is True and profile.get("tool") == "sampler"
            and profile.get("fallback") is False,
            f"{label}: pperf stage failed: {profile}")
    profile_data = agent.pkg_work / "pperf.data"
    require(Path(str(profile.get("data", ""))) == profile_data and profile_data.is_file(),
            f"{label}: pperf profile was not saved: {profile}")
    pperf_log = agent.pkg_work / "pperf.log"
    require(pperf_log.is_file() and "fake pperf sampler collected samples" in pperf_log.read_text(encoding="utf-8"),
            f"{label}: pperf log is missing or empty")
    repo = stages.get("repo", {})
    require(repo.get("ok") is True, f"{label}: reprepro stage failed: {repo}")
    require((agent.pkg_work / "reprepro.log").is_file(),
            f"{label}: reprepro log was not saved")
    distributions = Path(str(repo.get("path", ""))) / "conf" / "distributions"
    require(distributions.is_file(), f"{label}: reprepro distributions file missing")
    require(manifest.get("performance_profile", {}).get("tool") == "sampler",
            f"{label}: provenance is missing the pperf profile")
    require(manifest.get("repository", {}).get("ok") is True,
            f"{label}: provenance is missing the repository")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-dir", help="work directory (default: a temporary directory)")
    parser.add_argument("--sysroot", help="clean chroot directory (default: under work dir)")
    parser.add_argument("--arch", default="native", help="Ryzen target")
    args = parser.parse_args()

    base = tempfile.mkdtemp(prefix="pipelinecheck-") if not args.work_dir else args.work_dir
    work = Path(base).resolve()
    if args.work_dir:
        for name in ("pipeline", "pipeline-sbuild", "fixture", "bin"):
            shutil.rmtree(work / name, ignore_errors=True)
    fixture = write_fixture(work)
    bin_dir = write_tool_bin(work)

    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeLLMHandler)
    server.requests = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    fake_home = work / "home"
    series = os_release_field("VERSION_CODENAME") or "noble"
    tarball = fake_home / ".cache" / "sbuild" / f"{series}-{host_deb_arch()}.tar.gz"
    tarball.parent.mkdir(parents=True, exist_ok=True)
    tarball.write_bytes(b"fake chroot")
    env = {
        "LLM_API_KEY": "offline-test-key",
        "LLM_BASE_URL": f"http://127.0.0.1:{server.server_port}/v1",
        "LLM_MODEL": "fake-model",
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "HOME": str(fake_home),
    }
    argv = ["--package", PKG, "--arch", args.arch, "--unattended", "--no-check",
            "--sandbox", "chroot", "--max-retries", "1", "--benchmark-cmd", "pipecheck",
            "--benchmark-runs", "6", "--work-dir", str(work / "pipeline")]
    if args.sysroot:
        argv += ["--sysroot", args.sysroot]

    try:
        with mock.patch.dict(os.environ, env):
            agent, output, error = run_pipeline(work / "pipeline", argv, fixture)
        require(error is None, f"pipeline failed: {error}")
        require("Done." in output, "pipeline did not print Done")
        require(server.requests == ["plan", "repair"],
                f"unexpected LLM requests: {server.requests}")

        stages = agent.state["stages"]
        plan = stages.get("plan", {})
        require(plan.get("notes") == PLAN["notes"] and plan.get("extra_cflags") == "-fno-plt",
                f"LLM plan was not used: {plan}")
        build = stages.get("build", {})
        require(build.get("ok") is True and build.get("attempts") == 2,
                f"build repair did not finish on attempt 2: {build}")
        require((agent.pkg_work / "ai_fix_1.patch").is_file(), "repair patch was not saved")
        source = (agent.pkg_dir / "pipecheck.c").read_text(encoding="utf-8")
        require(source == FIXED_SOURCE, "repair patch did not fix the source file")
        tests = stages.get("tests", {})
        require(tests.get("ok") is True, f"tests did not pass: {tests}")
        flags = stages.get("flags", {})
        require(flags.get("status") == "tuned" and agent.state.get("tuned") is True,
                f"flag check did not report TUNED: {flags}")
        bench = stages.get("benchmark", {})
        require(bench.get("versions_match") is True and bench.get("reliable") is True
                and bench.get("verdict") == "faster",
                f"benchmark did not complete: {bench}")
        require((agent.pkg_work / "bench.json").is_file(), "benchmark JSON was not written")
        manifest_path = agent.pkg_work / "provenance.json"
        require(manifest_path.is_file(), "provenance manifest was not written")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        require(manifest.get("package") == PKG and manifest.get("source_version") == "1.0",
                f"provenance manifest has wrong package or source version: {manifest}")
        artifacts = manifest.get("artifacts", [])
        require(isinstance(artifacts, list) and len(artifacts) == 1,
                f"provenance manifest has wrong artifacts: {artifacts}")
        artifact = artifacts[0]
        require(len(str(artifact.get("sha256", ""))) == 64
                and artifact.get("size", 0) > 0
                and artifact.get("package") == PKG
                and artifact.get("version") == "1.0"
                and artifact.get("architecture"),
                f"provenance artifact is invalid: {artifact}")
        require(manifest.get("build_flags", {}).get("arch") == args.arch
                and "-fno-plt" in manifest.get("build_flags", {}).get("cflags", ""),
                f"provenance build flags are invalid: {manifest.get('build_flags')}")
        require(manifest.get("cve_patches", {}).get("applied") == [],
                f"provenance CVE patches are invalid: {manifest.get('cve_patches')}")
        require(manifest.get("benchmark", {}).get("verdict") == "faster",
                f"provenance benchmark is invalid: {manifest.get('benchmark')}")
        check_tool_stages(agent, manifest, "chroot pass")
        args_file = bin_dir / "hyperfine-args.json"
        require(args_file.is_file(), "fake hyperfine did not record its arguments")
        recorded = json.loads(args_file.read_text(encoding="utf-8"))
        require("--shell=default" in recorded,
                f"hyperfine did not get --shell=default: {recorded}")
        require("--runs" in recorded and recorded[recorded.index("--runs") + 1] == "6",
                f"hyperfine did not get --runs 6: {recorded}")
        require(bench.get("runs") == 6 and "pinned_cpu" in bench,
                f"benchmark state missing runs or pinned_cpu: {bench}")
        commands = {}
        for i, token in enumerate(recorded):
            if token == "-n" and i + 2 < len(recorded):
                commands[recorded[i + 1]] = recorded[i + 2]
        require(list(commands) == ["stock", "tuned"],
                f"hyperfine did not get stock and tuned commands: {commands}")
        require(commands["stock"] == PKG,
                f"stock benchmark command is {commands['stock']!r}, not {PKG!r}")
        tuned_cmd = commands["tuned"]
        require(tuned_cmd.startswith("PATH=") and tuned_cmd.endswith(" " + PKG)
                and tuned_cmd != commands["stock"],
                f"tuned benchmark command is wrong: {tuned_cmd!r}")
        saved = json.loads((agent.pkg_work / "state.json").read_text(encoding="utf-8"))
        require(saved.get("tuned") is True and saved["stages"].get("benchmark", {}).get("verdict") == "faster",
                "state.json does not hold the final pipeline result")

        # Resume with the same inputs: build, tests, and benchmark must come from cache.
        args_file.unlink()
        server.requests.clear()
        with mock.patch.dict(os.environ, env):
            agent_resume, output_resume, error_resume = run_pipeline(work / "pipeline", argv, fixture)
        require(error_resume is None, f"resume pipeline failed: {error_resume}")
        require("Done." in output_resume, "resume pipeline did not print Done")
        require(server.requests == ["plan"],
                f"resume pipeline called the LLM for more than the plan: {server.requests}")
        resume_stages = agent_resume.state["stages"]
        require(resume_stages.get("build", {}).get("cached") is True
                and resume_stages.get("build", {}).get("ok") is True,
                f"build was not restored from cache: {resume_stages.get('build')}")
        require(resume_stages.get("tests", {}).get("cached") is True
                and resume_stages.get("tests", {}).get("ok") is True,
                f"tests were not restored from cache: {resume_stages.get('tests')}")
        require(resume_stages.get("benchmark", {}).get("cached") is True
                and resume_stages.get("benchmark", {}).get("verdict") == "faster",
                f"benchmark was not restored from cache: {resume_stages.get('benchmark')}")
        require(not args_file.exists(), "cached benchmark still ran real hyperfine")

        server.requests.clear()
        sbuild_argv = [
            "--package", PKG, "--arch", args.arch, "--unattended", "--no-check",
            "--sandbox", "host", "--builder", "sbuild", "--max-retries", "1",
            "--benchmark-cmd", "pipecheck", "--benchmark-runs", "6",
            "--work-dir", str(work / "pipeline-sbuild"),
        ]
        with mock.patch.dict(os.environ, env):
            agent_sbuild, output_sbuild, error_sbuild = run_pipeline(
                work / "pipeline-sbuild", sbuild_argv, fixture)
        require(error_sbuild is None, f"sbuild pipeline failed: {error_sbuild}")
        require("Done." in output_sbuild, "sbuild pipeline did not print Done")
        require(server.requests == ["plan", "repair"],
                f"unexpected sbuild LLM requests: {server.requests}")
        sbuild_stages = agent_sbuild.state["stages"]
        sbuild_build = sbuild_stages.get("build", {})
        require(sbuild_build.get("ok") is True and sbuild_build.get("attempts") == 2
                and sbuild_build.get("builder") == "sbuild",
                f"sbuild build repair did not finish on attempt 2: {sbuild_build}")
        sbuild_data = json.loads((bin_dir / "sbuild-args.json").read_text(encoding="utf-8"))
        require("--chroot-mode=unshare" in sbuild_data["argv"],
                f"fake sbuild got wrong argv: {sbuild_data['argv']}")
        require("DEB_CFLAGS_APPEND" in sbuild_data["config_text"]
                and "-fno-plt" in sbuild_data["cflags"],
                "fake sbuild did not get the tuned flags")
        require("offline-test-key" not in sbuild_data["config_text"],
                "fake sbuild config copied the LLM key")
        sbuild_manifest = json.loads(
            (agent_sbuild.pkg_work / "provenance.json").read_text(encoding="utf-8"))
        require(sbuild_manifest.get("build_flags", {}).get("builder") == "sbuild",
                f"sbuild provenance builder is wrong: {sbuild_manifest.get('build_flags')}")
        check_tool_stages(agent_sbuild, sbuild_manifest, "sbuild pass")
    except Exception as exc:
        message = str(exc) if isinstance(exc, CheckFailure) else f"{type(exc).__name__}: {exc}"
        print(f"FAIL: {message}")
        try:
            print(output)
        except UnboundLocalError:
            pass
        return 1
    finally:
        server.shutdown()
        server.server_close()

    print("plan: fake LLM plan applied with -fno-plt")
    print("repair: build attempt 1 failed; fake LLM patch fixed pipecheck.c; attempt 2 passed")
    print(f"tests: {tests.get('command')} passed")
    print(f"flags: {flags.get('reason')}")
    print(f"benchmark: stock vs tuned, verdict {bench.get('verdict')}")
    print("pperf: fake sampler profiled the tuned command; reprepro: fake repository published")
    print("sbuild: fake sbuild ran the host build with tuned flags and repair")
    print("resume: build, tests, and benchmark came from cache with unchanged inputs")
    print(f"provenance: {len(artifacts)} artifact(s), checksum and metadata recorded")
    print(f"PASS: full pipeline finished offline with a fake LLM. Work dir: {work}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

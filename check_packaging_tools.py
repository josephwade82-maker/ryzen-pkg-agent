#!/usr/bin/env python3
"""Self-check the sbuild, reprepro, and Linux perf ("pperf") integration with real subprocesses.

The check creates small executable wrappers named sbuild, reprepro, and perf
in a temporary directory, puts them first on PATH, and runs the real agent
methods. It verifies the generated sbuild config, the reprepro command and
repository metadata, and the Linux perf profile output. It does not need root,
network access, or an LLM key.

Usage: python3 check_packaging_tools.py [--work-dir DIR]
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import tempfile
from pathlib import Path

from ryzen_pkg_agent import DebianOptimizerAgent, host_deb_arch, parse_args

SBUILD_WRAPPER = """\
#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

base = Path(__file__).resolve().parent
config = os.environ.get("SBUILD_CONFIG")
config_text = None
if config and Path(config).is_file():
    config_text = Path(config).read_text(encoding="utf-8")
(base / "sbuild-args.json").write_text(
    json.dumps({"argv": sys.argv[1:], "config": config, "config_text": config_text}),
    encoding="utf-8",
)
print("fake sbuild built the package")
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

PERF_WRAPPER = """\
#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

base = Path(__file__).resolve().parent
args = sys.argv[1:]
(base / "perf-args.json").write_text(
    json.dumps({"argv": args, "path": os.environ.get("PATH", "")}),
    encoding="utf-8",
)
print("fake perf collected samples")
"""


class CheckFailure(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


def write_wrapper(directory: Path, name: str, text: str) -> None:
    path = directory / name
    path.write_text(text, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-dir", help="work directory (default: a temporary directory)")
    args = parser.parse_args()

    try:
        with tempfile.TemporaryDirectory(prefix="packaging-tools-") as tmp_name:
            root = Path(args.work_dir).resolve() if args.work_dir else Path(tmp_name)
            root.mkdir(parents=True, exist_ok=True)
            bin_dir = root / "bin"
            bin_dir.mkdir(exist_ok=True)
            write_wrapper(bin_dir, "sbuild", SBUILD_WRAPPER)
            write_wrapper(bin_dir, "reprepro", REPREPRO_WRAPPER)
            write_wrapper(bin_dir, "perf", PERF_WRAPPER)

            old_path = os.environ.get("PATH", "")
            os.environ["PATH"] = f"{bin_dir}:{old_path}"
            try:
                work = root / "work"
                repo = root / "repo"
                agent = DebianOptimizerAgent(parse_args([
                    "--package", "demo", "--sandbox", "host",
                    "--builder", "sbuild", "--work-dir", str(work),
                    "--repo-dir", str(repo),
                ]))
                agent.series = "noble"
                agent.pkg_work.mkdir(parents=True, exist_ok=True)
                agent.pkg_dir = agent.pkg_work / "demo-1.0"
                (agent.pkg_dir / "debian").mkdir(parents=True, exist_ok=True)
                (agent.pkg_dir / "debian" / "changelog").write_text(
                    "demo (1.0) noble; urgency=low\n", encoding="utf-8"
                )

                env = {
                    "DEB_CFLAGS_APPEND": "-O3 -march=native",
                    "DEB_BUILD_OPTIONS": "parallel=2",
                    "LLM_API_KEY": "sk-selfcheck-secret",
                }
                ok, _output = agent.build(env, 1)
                require(ok, "sbuild path reported a failed build")
                sbuild_data = json.loads((bin_dir / "sbuild-args.json").read_text(encoding="utf-8"))
                argv = sbuild_data["argv"]
                require(argv and argv[0] == "--batch", f"unexpected sbuild argv: {argv}")
                require("--chroot-mode=unshare" in argv, f"sbuild did not use unshare: {argv}")
                require("--no-clean-source" in argv, f"sbuild did not disable source clean: {argv}")
                require("--dist" in argv and argv[argv.index("--dist") + 1] == "noble",
                        f"sbuild did not get the release: {argv}")
                config_text = sbuild_data.get("config_text") or ""
                require("DEB_CFLAGS_APPEND" in config_text and "-march=native" in config_text,
                        "sbuild config is missing the tuned flags")
                require("sk-selfcheck-secret" not in config_text,
                        "sbuild config copied the LLM API key")
                log = agent.success_log
                require(log is not None and log.is_file(), "sbuild build log was not saved")
                require("fake sbuild built the package" in log.read_text(encoding="utf-8"),
                        "sbuild wrapper output is missing from the build log")
                print("PASS: sbuild ran through the real build path with tuned flags", flush=True)

                deb = agent.pkg_work / "demo_1.0_amd64.deb"
                deb.write_bytes(b"debdata")
                agent.publish_repository()
                repo_stage = agent.state.get("stages", {}).get("repo", {})
                require(repo_stage.get("ok") is True, f"reprepro stage failed: {repo_stage}")
                repo_args = json.loads((bin_dir / "reprepro-args.json").read_text(encoding="utf-8"))
                expected = [
                    "--basedir", str(repo.resolve()), "includedeb", "noble", str(deb.resolve()),
                ]
                require(repo_args == expected, f"unexpected reprepro argv: {repo_args}")
                distributions = repo / "conf" / "distributions"
                require(distributions.is_file(), "reprepro distributions file was not written")
                dist_text = distributions.read_text(encoding="utf-8")
                require("Codename: noble" in dist_text, "reprepro codename is wrong")
                require(f"Architectures: {host_deb_arch()}" in dist_text,
                        "reprepro architecture is wrong")
                require((repo / "pool" / "main").is_dir(), "reprepro wrapper did not publish")
                require(Path(repo_stage.get("log", "")).is_file(), "reprepro log was not saved")
                print("PASS: reprepro published the .deb into a local repository", flush=True)

                extract = agent.pkg_work / "extracted"
                (extract / "usr" / "bin").mkdir(parents=True, exist_ok=True)
                agent.extract_dir = extract
                agent.args.benchmark_cmd = "demo --version"
                agent.state["stages"]["benchmark"] = {"verdict": "faster"}
                agent.run_pperf()
                pperf_stage = agent.state.get("stages", {}).get("pperf", {})
                require(pperf_stage.get("ok") is True, f"perf stage failed: {pperf_stage}")
                require(pperf_stage.get("tool") == "perf",
                        f"expected Linux perf, got {pperf_stage.get('tool')!r}")
                perf_data = json.loads((bin_dir / "perf-args.json").read_text(encoding="utf-8"))
                argv = perf_data["argv"]
                require(argv[:1] == ["stat"] and "--" in argv,
                        f"unexpected perf argv: {argv}")
                require(argv[argv.index("--") + 1:] == ["demo", "--version"],
                        f"perf got the wrong command: {argv}")
                tuned_prefix = str(extract / "usr" / "bin")
                require(perf_data["path"].startswith(tuned_prefix),
                        "perf did not receive the tuned PATH")
                require(Path(pperf_stage.get("log", "")).is_file(), "perf log was not saved")
                require("data" not in pperf_stage, "Linux perf should not write a pperf data file")
                print("PASS: perf stat profiled the tuned benchmark command", flush=True)
            finally:
                os.environ["PATH"] = old_path
    except (CheckFailure, OSError, RuntimeError, ValueError) as exc:
        print(f"FAIL: {exc}", flush=True)
        return 1
    print("PASS: packaging tool self-check finished", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

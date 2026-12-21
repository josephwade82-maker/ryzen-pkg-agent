#!/usr/bin/env python3
"""Self-check the sbuild, reprepro, pperf, and Linux perf fallback integration.

The check creates small executable wrappers named sbuild, reprepro, sampler,
and perf in a temporary directory, puts them first on PATH, and runs the real
agent methods. It verifies the generated sbuild config, the reprepro command
and repository metadata, the EECS-NTNU pperf (sampler) command, and the Linux
perf stat fallback when sampler is missing. It does not need root, network
access, or an LLM key.

Usage: python3 check_packaging_tools.py [--work-dir DIR]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import sys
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

SAMPLER_WRAPPER = """\
#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

base = Path(__file__).resolve().parent
args = sys.argv[1:]
(base / "sampler-args.json").write_text(
    json.dumps({"argv": args, "path": os.environ.get("PATH", "")}),
    encoding="utf-8",
)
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


def write_wrapper(directory: Path, name: str, text: str) -> None:
    path = directory / name
    if text.startswith("#!/usr/bin/env python3\n"):
        text = f"#!{sys.executable}\n" + text.split("\n", 1)[1]
    path.write_text(text, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def check_sampler_case(agent: DebianOptimizerAgent, bin_dir: Path, extract: Path) -> None:
    agent.run_pperf()
    stage = agent.state.get("stages", {}).get("pperf", {})
    require(stage.get("ok") is True, f"sampler stage failed: {stage}")
    require(stage.get("tool") == "sampler",
            f"expected EECS-NTNU pperf sampler, got {stage.get('tool')!r}")
    require(stage.get("requested") == "auto", f"sampler request is wrong: {stage}")
    require(stage.get("reason"), f"sampler reason is missing: {stage}")
    require(stage.get("fallback") is False, f"sampler marked as fallback: {stage}")
    sampler_data = json.loads((bin_dir / "sampler-args.json").read_text(encoding="utf-8"))
    argv = sampler_data["argv"]
    require(len(argv) >= 3 and argv[0] == "-o" and argv[2] == "--",
            f"unexpected sampler argv: {argv}")
    require(argv[3:] == ["demo", "--version"],
            f"sampler got the wrong command: {argv}")
    profile = agent.pkg_work / "pperf.data"
    require(Path(argv[1]) == profile, f"sampler got the wrong output path: {argv[1]}")
    require(stage.get("data") == str(profile), f"sampler data path not recorded: {stage}")
    require(profile.is_file() and profile.read_bytes() == b"fake pperf profile",
            "sampler profile file was not written")
    require(sampler_data["path"].startswith(str(extract / "usr" / "bin")),
            "sampler did not receive the tuned PATH")
    log = agent.pkg_work / "pperf.log"
    require(Path(stage.get("log", "")) == log and log.is_file(), "pperf log was not saved")


def check_perf_fallback_case(agent: DebianOptimizerAgent, bin_dir: Path, extract: Path) -> None:
    agent.run_pperf()
    stage = agent.state.get("stages", {}).get("pperf", {})
    require(stage.get("ok") is True, f"perf fallback failed: {stage}")
    require(stage.get("tool") == "perf",
            f"expected Linux perf fallback, got {stage.get('tool')!r}")
    require(stage.get("requested") == "auto", f"perf fallback request is wrong: {stage}")
    require("sampler is not installed" in stage.get("reason", ""),
            f"perf fallback reason is missing: {stage}")
    require(stage.get("fallback") is True, f"perf fallback is not marked: {stage}")
    perf_data = json.loads((bin_dir / "perf-args.json").read_text(encoding="utf-8"))
    argv = perf_data["argv"]
    require(argv[:1] == ["stat"] and "--" in argv,
            f"unexpected perf argv: {argv}")
    require(argv[argv.index("--") + 1:] == ["demo", "--version"],
            f"perf got the wrong command: {argv}")
    require(perf_data["path"].startswith(str(extract / "usr" / "bin")),
            "perf did not receive the tuned PATH")
    log = agent.pkg_work / "perf.log"
    require(Path(stage.get("log", "")) == log and log.is_file(), "perf log was not saved")
    require("data" not in stage, "Linux perf should not write a pperf data file")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-dir", help="work directory (default: a temporary directory)")
    args = parser.parse_args()

    try:
        with tempfile.TemporaryDirectory(prefix="packaging-tools-") as tmp_name:
            root = Path(args.work_dir).resolve() if args.work_dir else Path(tmp_name)
            root.mkdir(parents=True, exist_ok=True)
            if args.work_dir:
                for name in ("bin", "home", "work", "repo", "perf-only-bin"):
                    path = root / name
                    if path.is_symlink() or path.is_file():
                        path.unlink()
                    elif path.exists():
                        shutil.rmtree(path)
            bin_dir = root / "bin"
            bin_dir.mkdir(exist_ok=True)
            write_wrapper(bin_dir, "sbuild", SBUILD_WRAPPER)
            write_wrapper(bin_dir, "reprepro", REPREPRO_WRAPPER)
            write_wrapper(bin_dir, "sampler", SAMPLER_WRAPPER)
            write_wrapper(bin_dir, "perf", PERF_WRAPPER)

            old_path = os.environ.get("PATH", "")
            old_home = os.environ.get("HOME")
            fake_home = root / "home"
            tarball = fake_home / ".cache" / "sbuild" / f"noble-{host_deb_arch()}.tar.gz"
            tarball.parent.mkdir(parents=True, exist_ok=True)
            tarball.write_bytes(b"fake chroot")
            os.environ["PATH"] = f"{bin_dir}:{old_path}"
            os.environ["HOME"] = str(fake_home)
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
                check_sampler_case(agent, bin_dir, extract)
                print("PASS: EECS-NTNU pperf (sampler) profiled the tuned benchmark command", flush=True)

                perf_only_bin = root / "perf-only-bin"
                perf_only_bin.mkdir(exist_ok=True)
                write_wrapper(perf_only_bin, "perf", PERF_WRAPPER)
                os.environ["PATH"] = str(perf_only_bin)
                try:
                    require(shutil.which("sampler") is None,
                            "sampler unexpectedly found on PATH")
                    check_perf_fallback_case(agent, perf_only_bin, extract)
                finally:
                    os.environ["PATH"] = f"{bin_dir}:{old_path}"
                print("PASS: perf stat fallback ran when pperf sampler was missing", flush=True)
            finally:
                os.environ["PATH"] = old_path
                if old_home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = old_home
    except (CheckFailure, OSError, RuntimeError, ValueError) as exc:
        print(f"FAIL: {exc}", flush=True)
        return 1
    print("PASS: packaging tool self-check finished", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

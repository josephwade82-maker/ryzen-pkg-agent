#!/usr/bin/env python3
"""Run the agent benchmark with a real hyperfine binary and a tiny C program.

The tiny program is compiled twice: stock and tuned. The tuned binary does half
the work, so a valid benchmark must report a reliable "faster" verdict. This
checks real hyperfine command-line flags and JSON output (schema 1 in 1.20.0,
schema 2 in 2.0.0). It does not need root, network access, or an LLM key.

Usage: python3 check_benchmark_real.py --hyperfine /path/to/hyperfine [--runs 6]
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ryzen_pkg_agent import DebianOptimizerAgent, MIN_BENCHMARK_SAMPLES, parse_args

PROGRAM = r"""\
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--version") == 0) {
        puts("benchprobe 1.0");
        return 0;
    }
    volatile unsigned long long x = 88172645463325252ULL;
    for (unsigned long long i = 0; i < LOOPS; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
    }
    if (x == 0) {
        puts("zero");
    }
    return 0;
}
"""


class CheckFailure(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


def build_program(gcc: str, source: Path, output: Path, loops: int) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [gcc, "-O2", f"-DLOOPS={loops}ULL", "-o", str(output), str(source)],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        raise CheckFailure(
            f"gcc failed with exit code {proc.returncode}: {(proc.stderr or proc.stdout).strip()}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--hyperfine", required=True, help="path to the real hyperfine binary")
    parser.add_argument("--runs", type=int, default=6, help="measurement runs per command")
    args = parser.parse_args()
    if args.runs < MIN_BENCHMARK_SAMPLES:
        parser.error(f"--runs must be at least {MIN_BENCHMARK_SAMPLES}")

    hyperfine = Path(args.hyperfine).resolve()
    if not hyperfine.is_file() or not os.access(hyperfine, os.X_OK):
        print(f"FAIL: hyperfine is not an executable file: {hyperfine}")
        return 1
    gcc = shutil.which(os.environ.get("CC", "gcc"))
    if not gcc:
        print("FAIL: gcc is not installed")
        return 1

    proc = subprocess.run([str(hyperfine), "--version"], capture_output=True, text=True)
    if proc.returncode != 0:
        print(f"FAIL: hyperfine --version failed: {(proc.stderr or proc.stdout).strip()}")
        return 1
    version_text = proc.stdout.strip()
    print(f"hyperfine: {version_text}", flush=True)

    try:
        with tempfile.TemporaryDirectory(prefix="benchmark-real-") as tmp_name:
            tmp = Path(tmp_name)
            source = tmp / "benchprobe.c"
            source.write_text(PROGRAM, encoding="utf-8")
            stock_bin = tmp / "stock" / "benchprobe"
            extract_dir = tmp / "extract"
            tuned_bin = extract_dir / "usr" / "bin" / "benchprobe"
            build_program(gcc, source, stock_bin, 40_000_000)
            build_program(gcc, source, tuned_bin, 20_000_000)
            stock_bin.chmod(0o755)
            tuned_bin.chmod(0o755)

            tool_bin = tmp / "tools"
            tool_bin.mkdir()
            (tool_bin / "hyperfine").symlink_to(hyperfine)
            work = tmp / "work"
            work.mkdir()
            old_path = os.environ.get("PATH", "")
            os.environ["PATH"] = f"{tool_bin}:{stock_bin.parent}:{old_path}"
            try:
                agent = DebianOptimizerAgent(parse_args([
                    "--package", "benchprobe", "--sandbox", "host",
                    "--work-dir", str(work), "--benchmark-cmd", "benchprobe",
                    "--benchmark-runs", str(args.runs),
                ]))
                agent.pkg_work.mkdir(parents=True, exist_ok=True)
                agent.extract_dir = extract_dir
                agent.benchmark()
            finally:
                os.environ["PATH"] = old_path

            bench = agent.state.get("stages", {}).get("benchmark", {})
            require(not bench.get("error"), f"benchmark error: {bench.get('error')!r}")
            require(bench.get("versions_match") is True, f"versions did not match: {bench}")
            require(bench.get("runs") == args.runs,
                    f"wanted {args.runs} runs, got {bench.get('runs')!r}")
            require(bench.get("verdict") == "faster" and bench.get("reliable") is True,
                    f"expected a reliable faster verdict: {bench}")
            report = Path(str(bench.get("hyperfine_json", "")))
            require(report.is_file(), f"hyperfine JSON file missing: {report}")
            print(
                f"PASS: hyperfine {version_text}: stock "
                f"{bench['stock_median_seconds'] * 1000:.2f} ms, tuned "
                f"{bench['tuned_median_seconds'] * 1000:.2f} ms, "
                f"change {bench['change_percent']:+.1f} %, verdict {bench['verdict']}",
                flush=True,
            )
    except (CheckFailure, OSError, RuntimeError, ValueError) as exc:
        print(f"FAIL: {exc}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

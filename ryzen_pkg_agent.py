#!/usr/bin/env python3
"""Ryzen package agent: fetch, tune, rebuild and check Ubuntu source packages.

Stages:
  1. Fetch the source with `apt-get source`. If that fails on a host without
     root or deb-src lines, retry with a temporary APT source list. A local
     unpacked source directory can be used with --source-dir.
  2. Make a flag plan with an LLM, or use the default flags (--default-flags).
  3. List open CVEs for the fetched version, fetch official patches (Debian
     archive, Ubuntu Launchpad, upstream commit links), check that each patch
     applies to this version, and apply it. Optional local patches with
     --cve-patch-dir.
  4. Build with Ryzen flags (-march=znver3|znver4|znver5|native) in a clean Ubuntu
     chroot (default, Linux user namespaces, no root needed). The chroot has only
     the toolchain and the package's Build-Depends, so host libraries cannot hide
     missing dependencies or leak into the result. If the build fails, ask the LLM
     for a unified diff, show the diff and ask yes or no before applying it
     (--unattended applies it without asking), then build again. Builds, tests and
     LLM patch application run with a read-only chroot; only the source tree (and
     ccache) is writable. Optional PGO.
     The arch is checked against this CPU first (-march=znver* code that the host
     cannot run would crash in tests).
  5. Run the package's own test suite on the tuned build, inside the same chroot.
     A failed test or a missing test suite fails the run. The build counts as a
     success only when the tests pass.
  6. Check that the Ryzen flags were used: read the compiler command lines in the
     build log and the switch records in the built binaries. Mark the result as
     not tuned when the package ignores DEB_*_APPEND.
  7. Compare a benchmark command between the stock binary and the tuned binary.

Target: Ubuntu 26.10 (GCC 15, LLVM 22, Rust 1.97). Python 3.10+, stdlib only.
Environment: LLM_API_KEY (required unless --default-flags), LLM_BASE_URL, LLM_MODEL.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import gzip
import hashlib
import http.client
import json
import math
import os
import platform
import re
import shlex
import shutil
import stat
import statistics
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import cve_patch

clean_host_env = cve_patch.clean_host_env

ARCHES = {
    "znver3": "Zen 3 (Ryzen 5000)",
    "znver4": "Zen 4 (Ryzen 7000)",
    "znver5": "Zen 5 (Ryzen 9000)",
    "native": "the CPU of this machine",
}

# CPU flags that GCC enables for each -march value. Tests and benchmarks run on this
# host, so a missing flag means built binaries hit illegal instructions.
_ZNVER3_FLAGS = {"avx2", "bmi1", "bmi2", "fma", "movbe", "vaes", "vpclmulqdq"}
ARCH_REQUIRED_FLAGS = {
    "znver3": _ZNVER3_FLAGS,
    "znver4": _ZNVER3_FLAGS | {
        "avx512f", "avx512dq", "avx512cd", "avx512bw", "avx512vl", "avx512ifma",
        "avx512vbmi", "avx512_vbmi2", "avx512_vnni", "gfni", "avx512_bitalg", "avx512_vpopcntdq",
    },
    "znver5": _ZNVER3_FLAGS | {
        "avx512f", "avx512dq", "avx512cd", "avx512bw", "avx512vl", "avx512ifma",
        "avx512vbmi", "avx512_vbmi2", "avx512_vnni", "gfni", "avx512_bitalg",
        "avx512_vpopcntdq", "avx512_vp2intersect",
    },
}


def host_cpu_flags() -> set[str]:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("flags"):
                return set(line.split(":", 1)[1].split())
    except OSError:
        pass
    return set()

# Options that take a separate argument. Drop that argument too.
DENY_FLAG_WITH_ARG = (
    "-Xlinker",
    "-Xpreprocessor",
    "-Xassembler",
    "-Xclang",
    "-include",
    "-imacros",
    "-iprefix",
    "-iwithprefix",
    "-iwithprefixbefore",
    "-imultilib",
    "-iwithsysroot",
    "-specs",
    "-wrapper",
    "-iplugindir",
    "-B",
    "-L",
    "-I",
    "-isystem",
    "-iquote",
    "-idirafter",
    "-isysroot",
    "--sysroot",
    "-z",
)

# Rust -C values that change the linker or pass raw LLVM arguments.
_RUST_DENY_VALUE_PREFIXES = (
    "linker=", "linker-flavor=", "link-arg", "link-self-contained=", "llvm-args=",
)

# Flags that break ABI or hardened defaults. The agent never adds them.
DENY_PREFIXES = (
    "-ffast-math",
    "-Ofast",
    "-fno-stack",
    "-U_FORTIFY_SOURCE",
    "-D_FORTIFY_SOURCE=0",
    "-fno-hardened",
    "-fplugin",
    "-fpass-plugin",
    "-B",
    "-L",
    "-I",
    "--include",
    "-isystem",
    "-iquote",
    "-idirafter",
    "-Clink",
    "-Cllvm-args",
    *_RUST_DENY_VALUE_PREFIXES,
    "-Wa,",
    "-no-pie",
    "-nopie",
    "-fno-pie",
    "-fno-PIE",
    "-fno-pic",
    "-fno-PIC",
    "-fcf-protection=none",
    "-fno-cf-protection",
    "--sysroot",
    "-isysroot",
    "-z",
    "--execstack",
    "--no-relro",
    "-Wp,",
    *DENY_FLAG_WITH_ARG,
)

DEFAULT_PLAN = {
    "extra_cflags": "-O3",
    "extra_ldflags": "-Wl,-O1,--as-needed",
    "rustflags": "-C opt-level=3 -C lto=thin -C codegen-units=1",
    "use_pgo": False,
    "notes": "Default plan. No LLM was used for this package.",
}

SAFE_FLAG_RE = re.compile(r"^[A-Za-z0-9_+=,.-]+$")
_SAFE_LINKERS = frozenset({"bfd", "gold", "lld", "mold"})

# Linker options passed through -Wl, use commas as separators. Check each part,
# because a safe option can hide a dangerous one after a comma.
_WL_DENY_LONG = (
    "--rpath", "--rpath-link", "--library-path", "--dynamic-linker",
    "--version-script", "--plugin", "--plugin-opt", "--script",
    "--just-symbols", "--dependency-file", "--execstack", "--no-relro",
    "--output", "--Map", "--sysroot",
)
_WL_DENY_PREFIXES = (
    "-R", "-rpath", "-L", "-library-path", "-dynamic-linker",
    "-version-script", "-plugin", "-T", "-script", "-just-symbols",
    "-Map", "-dependency-file", "-o", "-execstack", "-no-relro",
    *_WL_DENY_LONG,
)
_WL_DENY_Z_VALUES = frozenset({"execstack", "norelro", "no-relro"})


def _wl_token_banned(token: str) -> bool:
    parts = token[len("-Wl,"):].split(",")
    for i, part in enumerate(parts):
        if part == "-z":
            if i + 1 < len(parts) and parts[i + 1] in _WL_DENY_Z_VALUES:
                return True
        elif part.startswith("-z="):
            if part[3:] in _WL_DENY_Z_VALUES:
                return True
        elif part.startswith(("-zexecstack", "-znorelro", "-zno-relro")):
            return True
        elif part.startswith(_WL_DENY_PREFIXES):
            return True
        else:
            name = part.split("=", 1)[0]
            if (len(name) >= 3 and name.startswith("--")
                    and any(full.startswith(name) for full in _WL_DENY_LONG)):
                return True
    return False


def _flag_is_banned(token: str) -> bool:
    if token.startswith("-fuse-ld="):
        return token[len("-fuse-ld="):] not in _SAFE_LINKERS
    if token.startswith("-Wl,"):
        return _wl_token_banned(token)
    return token.startswith(DENY_PREFIXES)


DEB_PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")

# A C/C++/Fortran compile command in a build log. Link lines do not match.
COMPILE_RE = re.compile(
    r"\b(?:gcc|g\+\+|cc|c\+\+|clang|clang\+\+|gfortran)(?:-\d+(?:\.\d+)?)?\s.*-c\s+\S+"
)

# Output of dh_auto_test when it finds and runs a test runner. With no test suite it
# prints nothing and still exits with code 0, so the agent needs this evidence.
TEST_RUNNER_RE = re.compile(
    r"^\s*(?:dh_auto_test:\s*)?(?:make\b.*\b(?:check|test)\b|ctest\b|ninja\b.*\btest\b|meson\s+test\b)",
    re.M,
)

# Result lines that show a test runner ran tests. A plain line of text, such
# as the output of `echo hi`, is not proof. Zero-test summaries do not match.
TEST_EVIDENCE_RE = re.compile(
    r"(?:"
    r"^\s*ok\s+[1-9]\d*\b|"
    r"^\s*PASS(?:\s*:\s*(?!0\b)\S.*|\s*$)|"
    r"^\s*#\s*(?:TOTAL|PASS):\s*[1-9]\d*\b|"
    r"^\s*\d+/\d+\s+Test\s+#\d+:.*\bPassed\b|"
    r"\b100%\s+tests?\s+passed\b|"
    r"\b[1-9]\d*\s+tests?\s+passed\b|"
    r"\b[1-9]\d*\s+passed\b|"
    r"\bRan\s+[1-9]\d*\s+tests?\b|"
    r"^\s*Ok:\s*[1-9]\d*\s*$|"
    r"^\s*[1-9]\d*/\d+\s+\S.*\bOK\b"
    r")",
)

# Toolchain installed in every clean chroot. Package Build-Depends are added per run.
BASE_TOOLS = [
    "build-essential", "dpkg-dev", "debhelper", "fakeroot", "quilt", "ccache",
    "mold", "lld", "cmake", "ninja-build", "meson", "pkg-config", "autoconf",
    "automake", "libtool", "gcc", "g++", "gfortran", "clang", "rustc", "cargo",
    "patch", "xz-utils", "ca-certificates", "dpkg-repack",
]

# In an unprivileged user namespace only one uid and gid map to root. When the
# chroot is filled with packages, postinst scripts that chown files to daemon users
# fail with EINVAL. This small preload turns those chown failures into no-ops.
# It is used only for rootfs setup, never for builds.
NOCHOWN_C = r"""
#define _GNU_SOURCE
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>
int chown(const char *p, uid_t o, gid_t g){ long r=syscall(SYS_chown,p,o,g); if(r<0&&(errno==EINVAL||errno==EPERM)){errno=0;return 0;} return r; }
int lchown(const char *p, uid_t o, gid_t g){ long r=syscall(SYS_lchown,p,o,g); if(r<0&&(errno==EINVAL||errno==EPERM)){errno=0;return 0;} return r; }
int fchown(int fd, uid_t o, gid_t g){ long r=syscall(SYS_fchown,fd,o,g); if(r<0&&(errno==EINVAL||errno==EPERM)){errno=0;return 0;} return r; }
int fchownat(int d,const char*p,uid_t o,gid_t g,int f){ long r=syscall(SYS_fchownat,d,p,o,g,f); if(r<0&&(errno==EINVAL||errno==EPERM)){errno=0;return 0;} return r; }
"""


def host_deb_arch() -> str:
    """dpkg architecture name of this machine (amd64, arm64, ...)."""
    return {
        "x86_64": "amd64", "aarch64": "arm64", "armv7l": "armhf", "ppc64le": "ppc64el",
        "riscv64": "riscv64", "s390x": "s390x",
    }.get(platform.machine(), platform.machine())


def validate_package_name(name: str) -> str:
    """Return name when it is a safe Debian source package name."""
    if not isinstance(name, str) or not DEB_PACKAGE_RE.fullmatch(name):
        raise ValueError(
            f"Invalid package name {name!r}. Use a Debian source package name: "
            "lowercase letters, digits, '+', '-', or '.', starting with a letter or digit."
        )
    return name


def parse_apt_changes(output: str) -> list[str]:
    """Installed packages that apt will upgrade, downgrade, or remove."""
    changed = []
    for line in output.splitlines():
        match = re.match(r"^(?:Inst|Remv)\s+([^\s:]+)(?::\S+)?\s+\[", line)
        if match:
            changed.append(match.group(1))
    return changed


def parse_dep_specs(text: str) -> list[str]:
    """Split a dpkg-checkbuilddeps list into packages, keeping (versions) and | groups."""
    tokens: list[str] = []
    buf = ""
    depth = 0
    for ch in text.strip():
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch.isspace() and depth == 0:
            if buf:
                tokens.append(buf)
                buf = ""
        else:
            buf += ch
    if buf:
        tokens.append(buf)
    specs: list[str] = []
    cur: list[str] = []
    for tok in tokens:
        if tok == "|" or (cur and cur[-1] == "|") or tok.startswith("("):
            cur.append(tok)
        else:
            if cur:
                specs.append(" ".join(cur))
            cur = [tok]
    if cur:
        specs.append(" ".join(cur))
    return specs


def tail(text: str, size: int = 4000) -> str:
    return text if len(text) <= size else "...\n" + text[-size:]


def file_digest(path: Path, algorithm: str) -> str:
    """Return a hex file checksum for the named hashlib algorithm."""
    digest = hashlib.new(algorithm)
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_file(path: Path) -> str:
    """Return the SHA-256 checksum of a file."""
    return file_digest(path, "sha256")


def sha512_file(path: Path) -> str:
    """Return the SHA-512 checksum of a file."""
    return file_digest(path, "sha512")


REDACTED = "[REDACTED]"
CACHE_SCHEMA = 1
DEFAULT_CACHE_KEEP = 3
BUILD_LOG_NAME_RE = re.compile(r"^build-[1-9]\d*\.log$")
TEST_LOG_NAME_RE = re.compile(r"^tests(?:-rerun)?\.log$")
CACHE_FILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
CACHE_KEY_RE = re.compile(r"^[0-9a-f]{64}$")
TEMP_CACHE_DIR_RE = re.compile(r"^\.(?:build-tmp-|[0-9a-f]{64}\.tmp-)(\d+)$")


def safe_cache_rel_path(rel: str) -> bool:
    """Return True when a cached file path has only simple relative names."""
    return isinstance(rel, str) and all(
        CACHE_FILE_NAME_RE.fullmatch(part) for part in rel.split("/")
    )


def remove_cache_path(path: Path) -> None:
    """Remove a file, symlink, or directory tree at path."""
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def pid_is_running(pid: int) -> bool:
    """Return True unless the PID is clearly not running."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, OverflowError):
        return False
    except OSError:
        return True
    return True


def source_tree_hash(root: Path) -> str:
    """Hash file contents, paths, and symlinks in a source tree."""
    root = Path(root)
    digest = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root):
        base = Path(dirpath)
        for name in sorted(dirnames):
            path = base / name
            if path.is_symlink():
                rel = path.relative_to(root).as_posix().encode("utf-8", "surrogateescape")
                digest.update(b"L\0" + rel + b"\0")
                digest.update(os.readlink(path).encode("utf-8", "surrogateescape") + b"\0")
        dirnames[:] = sorted(
            name for name in dirnames
            if name != ".git" and not (base / name).is_symlink()
        )
        for name in sorted(filenames):
            path = base / name
            rel = path.relative_to(root).as_posix().encode("utf-8", "surrogateescape")
            if path.is_symlink():
                digest.update(b"L\0" + rel + b"\0")
                digest.update(os.readlink(path).encode("utf-8", "surrogateescape") + b"\0")
            elif path.is_file():
                digest.update(b"F\0" + rel + b"\0")
                with path.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                        digest.update(chunk)
                digest.update(b"\0")
    return digest.hexdigest()


def require_https_url(url: str) -> str:
    """Return url as HTTPS, or raise RuntimeError for an unsafe scheme."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "http" and parts.netloc:
        return urllib.parse.urlunsplit(parts._replace(scheme="https"))
    if parts.scheme != "https" or not parts.netloc:
        raise RuntimeError(f"Refusing to download from a non-HTTPS URL: {url}")
    return url


class _HTTPSOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme.lower() != "https":
            raise urllib.error.URLError("blocked redirect to a non-HTTPS URL")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _resolved_within(path: Path, root: Path) -> bool:
    """Return True when path is not a symlink and resolves inside root."""
    try:
        return not path.is_symlink() and path.resolve().is_relative_to(root.resolve())
    except OSError:
        return False


def https_urlopen(url: str, timeout: float = 60):
    """Open an HTTPS URL and block redirects that leave HTTPS."""
    opener = urllib.request.build_opener(_HTTPSOnlyRedirectHandler)
    return opener.open(require_https_url(url), timeout=timeout)


def checksum_from_sums(text: str, filename: str) -> str | None:
    """Return the SHA-256 checksum for filename from a SHA256SUMS file."""
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        digest = parts[0].lower()
        name = parts[-1].lstrip("*")
        if name.startswith("./"):
            name = name[2:]
        if name == filename and re.fullmatch(r"[0-9a-f]{64}", digest):
            return digest
    return None


def secret_values() -> list[str]:
    value = os.environ.get("LLM_API_KEY", "")
    return [value] if value else []


def _secret_list(extra_values=None) -> list[str]:
    values = set(secret_values())
    if callable(extra_values):
        try:
            extra_values = extra_values()
        except Exception:
            extra_values = []
    if isinstance(extra_values, str):
        extra_values = [extra_values]
    for value in extra_values or ():
        if isinstance(value, str) and value:
            values.add(value)
    return sorted(values, key=len, reverse=True)


def redact_secrets(text: str, extra_values=None) -> str:
    """Replace the LLM API key and any extra secrets with [REDACTED]."""
    if not isinstance(text, str):
        text = str(text)
    for secret in _secret_list(extra_values):
        text = text.replace(secret, REDACTED)
    return text


def redact_data(value, extra_values=None):
    """Recursively redact secrets in strings, lists, and dictionaries."""
    secrets = _secret_list(extra_values)

    def walk(item):
        if isinstance(item, str):
            for secret in secrets:
                item = item.replace(secret, REDACTED)
            return item
        if isinstance(item, dict):
            return {
                (walk(key) if isinstance(key, str) else key): walk(val)
                for key, val in item.items()
            }
        if isinstance(item, (list, tuple)):
            return [walk(val) for val in item]
        return item

    return walk(value)


class _RedactingStream:
    def __init__(self, stream, extra_values=None):
        self._stream = stream
        self._extra_values = extra_values

    def write(self, text):
        return self._stream.write(redact_secrets(text, self._extra_values))

    def writelines(self, lines):
        for line in lines:
            self.write(line)

    def flush(self):
        return self._stream.flush()

    def __getattr__(self, name):
        return getattr(self._stream, name)


@contextlib.contextmanager
def redacting_output(extra_values=None):
    """Redact secrets written to stdout and stderr in this block."""
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout = _RedactingStream(old_out, extra_values)
    sys.stderr = _RedactingStream(old_err, extra_values)
    try:
        yield
    finally:
        sys.stdout, sys.stderr = old_out, old_err


def run(cmd, cwd=None, env=None, stdin_file=None, stdin_text=None):
    """Run a host command without a shell. Return (returncode, stdout, stderr)."""
    args = [str(c) for c in cmd]
    data = stdin_text
    if stdin_file:
        data = Path(stdin_file).read_text(encoding="utf-8", errors="replace")
    if env is None:
        env = clean_host_env()
    try:
        proc = subprocess.run(
            args, cwd=str(cwd) if cwd else None, env=env, input=data, text=True, capture_output=True
        )
    except FileNotFoundError:
        return 127, "", redact_secrets(f"{args[0]}: command not found")
    return proc.returncode, redact_secrets(proc.stdout or ""), redact_secrets(proc.stderr or "")


MIN_BENCHMARK_SAMPLES = 6
BENCHMARK_CONFIDENCE = 0.95
DEFAULT_BENCHMARK_RUNS = 10


def benchmark_pin_command() -> tuple[list[str], int | None]:
    """Return a taskset prefix and CPU id when CPU pinning is possible."""
    get_affinity = getattr(os, "sched_getaffinity", None)
    if get_affinity is None or not shutil.which("taskset"):
        return [], None
    try:
        cpus = sorted(get_affinity(0))
    except OSError:
        return [], None
    if not cpus:
        return [], None
    cpu = cpus[0]
    return ["taskset", "-c", str(cpu)], cpu


def parse_hyperfine_samples(data: dict) -> dict[str, list[float]]:
    """Read per-run times in seconds from hyperfine JSON (schema 1 or 2)."""
    samples = {}
    for result in data["results"]:
        name = result.get("name") or result["command"]
        if "times" in result:
            values = result["times"]
        else:
            values = [item["time_wall_clock"]["value"] for item in result["measurements"]]
        samples[name] = [float(value) for value in values]
    return samples


def median_confidence_range(samples: list[float]) -> tuple[float, float, float]:
    """Return median and distribution-free 95% range from order statistics."""
    values = sorted(float(value) for value in samples)
    if not values:
        raise ValueError("no benchmark measurements")
    n = len(values)
    k = 1
    for candidate in range(1, n // 2 + 1):
        tail = sum(math.comb(n, i) for i in range(candidate)) / (2 ** n)
        if 1.0 - 2.0 * tail >= BENCHMARK_CONFIDENCE:
            k = candidate
        else:
            break
    return statistics.median(values), values[k - 1], values[n - k]


def compare_samples(stock: list[float], tuned: list[float]) -> dict:
    """Compare medians using 95% ranges from the recorded measurements."""
    stock_median, stock_low, stock_high = median_confidence_range(stock)
    tuned_median, tuned_low, tuned_high = median_confidence_range(tuned)
    change = (tuned_median - stock_median) / stock_median * 100.0
    stock_half = max(stock_median - stock_low, stock_high - stock_median)
    tuned_half = max(tuned_median - tuned_low, tuned_high - tuned_median)
    noise = stock_half + tuned_half
    gap = abs(tuned_median - stock_median)
    enough = len(stock) >= MIN_BENCHMARK_SAMPLES and len(tuned) >= MIN_BENCHMARK_SAMPLES
    reliable = enough and stock_median > 0 and gap > noise
    if reliable:
        verdict = "faster" if tuned_median < stock_median else "slower"
    else:
        verdict = "no reliable difference"
    return {
        "stock_median": stock_median,
        "stock_low": stock_low,
        "stock_high": stock_high,
        "tuned_median": tuned_median,
        "tuned_low": tuned_low,
        "tuned_high": tuned_high,
        "change_percent": change,
        "noise_seconds": noise,
        "reliable": reliable,
        "noisy": not reliable,
        "enough_samples": enough,
        "verdict": verdict,
    }


def strip_fences(text: str) -> str:
    text = text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1] if "\n" in text else ""
    if text.endswith("```"):
        text = text.rsplit("```", 1)[0]
    return text.strip()


def sanitize_flags(raw, field: str) -> str:
    """Keep only simple flag tokens. Drop dangerous flags and log each drop."""
    if not isinstance(raw, str):
        return ""
    kept = []
    tokens = raw.split()
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if not SAFE_FLAG_RE.match(token):
            print(f"      [safety] drop unsafe token in {field}: {token!r}")
            i += 1
            continue
        if field == "rustflags" and token == "-C":
            value = tokens[i + 1] if i + 1 < len(tokens) else ""
            if (not value or not SAFE_FLAG_RE.match(value)
                    or value.startswith("-") or _flag_is_banned(value)):
                shown = f"{token} {value}" if value else token
                print(f"      [safety] drop banned flag in {field}: {shown}")
                i += 2 if value else 1
                continue
            kept.extend((token, value))
            i += 2
            continue
        if token in DENY_FLAG_WITH_ARG:
            print(f"      [safety] drop banned flag in {field}: {token}")
            if i + 1 < len(tokens):
                i += 1
        elif _flag_is_banned(token):
            print(f"      [safety] drop banned flag in {field}: {token}")
        else:
            kept.append(token)
        i += 1
    return " ".join(kept)


def os_release_field(name: str) -> str:
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if line.startswith(name + "="):
                return line.split("=", 1)[1].strip('"')
    except OSError:
        pass
    return ""


def host_release() -> str:
    return os_release_field("PRETTY_NAME") or "unknown"


def apt_mirrors(mirror: str) -> tuple[str, str]:
    """Return HTTPS (mirror, security mirror) URLs for APT sources."""
    mirror = require_https_url(mirror.rstrip("/"))
    host = (urllib.parse.urlsplit(mirror).hostname or "").lower()
    security = "https://security.ubuntu.com/ubuntu" if host == "archive.ubuntu.com" else mirror
    return mirror, security


def temporary_apt_source_list(series: str, mirror: str) -> str:
    """Return deb-src lines for a temporary APT source list."""
    mirror, security = apt_mirrors(mirror)
    lines = []
    for base, dist in ((mirror, series), (mirror, series + "-updates"),
                       (security, series + "-security")):
        lines.append(f"deb-src {base} {dist} main universe restricted multiverse")
    return "\n".join(lines) + "\n"


LOOPBACK_LLM_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _llm_url_allowed(url: str) -> bool:
    try:
        parts = urllib.parse.urlsplit(url)
        parts.port
    except ValueError:
        return False
    host = (parts.hostname or "").lower().rstrip(".")
    if not host or parts.username or parts.password:
        return False
    return parts.scheme == "https" or (
        parts.scheme == "http" and host in LOOPBACK_LLM_HOSTS
    )


def validate_llm_base_url(url: str) -> str:
    try:
        parts = urllib.parse.urlsplit(url)
        parts.port
    except ValueError as exc:
        raise RuntimeError(f"Invalid LLM_BASE_URL: {url!r}") from exc
    if not _llm_url_allowed(url) or parts.query or parts.fragment:
        raise RuntimeError(
            "LLM_BASE_URL must be an HTTPS URL without credentials, query, or fragment "
            "(plain HTTP is allowed only for localhost)."
        )
    return url


def _url_origin(url: str) -> tuple[str, str, int | None]:
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    default_port = 443 if scheme == "https" else 80 if scheme == "http" else None
    port = parts.port
    return scheme, (parts.hostname or "").lower().rstrip("."), (
        port if port is not None else default_port
    )


class _LLMRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _llm_url_allowed(newurl):
            raise urllib.error.URLError("blocked redirect to an insecure LLM URL")
        old_origin = _url_origin(req.full_url)
        new_origin = _url_origin(newurl)
        if old_origin[0] == "https" and new_origin[0] != "https":
            raise urllib.error.URLError("blocked HTTPS downgrade redirect")
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        if old_origin != new_origin:
            for mapping in (new_req.headers, new_req.unredirected_hdrs):
                for key in [key for key in mapping if key.lower() == "authorization"]:
                    del mapping[key]
        return new_req


class LLM:
    """Small OpenAI-compatible chat client. Works with any provider with that API."""

    def __init__(self):
        self.key = os.environ.get("LLM_API_KEY", "")
        self.base = os.environ.get("LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
        self.model = os.environ.get("LLM_MODEL", "gpt-4o")

    def available(self) -> bool:
        return bool(self.key)

    def chat(self, system: str, user: str, max_tokens: int = 4096) -> str:
        payload = {
            "model": self.model,
            "temperature": 0.1,
            "max_tokens": max_tokens,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        data = self._post(payload)
        if not isinstance(data, dict):
            raise RuntimeError("LLM response is not a JSON object")
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise RuntimeError("LLM response has no choices")
        choice = choices[0]
        if not isinstance(choice, dict):
            raise RuntimeError("LLM response choice is not an object")
        message = choice.get("message")
        if not isinstance(message, dict):
            raise RuntimeError("LLM response choice has no message")
        content = message.get("content")
        if not isinstance(content, str):
            raise RuntimeError("LLM response message has no text content")
        return content

    def _open(self, req):
        opener = urllib.request.build_opener(_LLMRedirectHandler)
        return opener.open(req, timeout=180)

    def _post(self, payload: dict) -> dict:
        base = validate_llm_base_url(self.base)
        req = urllib.request.Request(
            base + "/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.key}"},
        )
        try:
            with self._open(req) as resp:
                data = json.load(resp)
        except urllib.error.HTTPError as exc:
            try:
                detail = exc.read(501)[:500].decode("utf-8", "replace")
            except (OSError, ValueError, http.client.HTTPException):
                detail = str(exc.reason or "")
            detail = redact_secrets(detail, [self.key])
            if "temperature" in detail.lower() and "temperature" in payload:
                return self._post({k: v for k, v in payload.items() if k != "temperature"})
            raise RuntimeError(f"LLM HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as exc:
            message = redact_secrets(str(exc), [self.key])
            raise RuntimeError(f"LLM request failed: {message}") from exc
        if not isinstance(data, dict):
            raise RuntimeError("LLM response is not a JSON object")
        return data


LAUNCHPAD_DEB_HOSTS = frozenset({"launchpad.net", "launchpadlibrarian.net"})
LAUNCHPAD_API = "https://api.launchpad.net/devel/ubuntu/+archive/primary"
LAUNCHPAD_API_HOSTS = frozenset({"api.launchpad.net"})
LAUNCHPAD_BINARY_POCKETS = frozenset({"Release", "Updates", "Security"})


def _launchpad_url_allowed(url: str, hosts: frozenset[str]) -> bool:
    """Allow only HTTPS URLs on the given hosts that resolve to public addresses."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return False
    if parts.scheme != "https" or not host or parts.username or parts.password:
        return False
    if port not in (None, 443):
        return False
    if host.lower().rstrip(".") not in hosts:
        return False
    return cve_patch.url_is_public(url)


def launchpad_deb_url_allowed(url: str) -> bool:
    """Allow only HTTPS Launchpad file URLs that resolve to public addresses."""
    return _launchpad_url_allowed(url, LAUNCHPAD_DEB_HOSTS)


def launchpad_api_url_allowed(url: str) -> bool:
    """Allow only HTTPS Launchpad API URLs that resolve to public addresses."""
    return _launchpad_url_allowed(url, LAUNCHPAD_API_HOSTS)


def _launchpad_json(url: str):
    """Fetch JSON from a Launchpad API URL with the safe URL rules."""
    raw = cve_patch.http_get(url, timeout=30, check=launchpad_api_url_allowed)
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


def launchpad_binary_digests(name: str, version: str, arch: str, series: str) -> dict[str, str]:
    """Return filename -> SHA-256 for a superseded Launchpad binary version."""
    if not series or not arch:
        return {}
    query = urllib.parse.urlencode({
        "ws.op": "getPublishedBinaries", "binary_name": name,
        "exact_match": "true", "status": "Superseded",
        "distro_arch_series": f"https://api.launchpad.net/1.0/ubuntu/{series}/{arch}",
    })
    data = _launchpad_json(f"{LAUNCHPAD_API}?{query}")
    entries = data.get("entries") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        return {}
    digests = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("binary_package_version")) != version:
            continue
        if entry.get("pocket") not in LAUNCHPAD_BINARY_POCKETS:
            continue
        self_link = entry.get("self_link")
        if not isinstance(self_link, str) or not launchpad_api_url_allowed(self_link):
            continue
        files = _launchpad_json(self_link + "?ws.op=binaryFileUrls&include_meta=true")
        if not isinstance(files, list):
            continue
        for item in files:
            if not isinstance(item, dict):
                continue
            url = item.get("url")
            sha256 = item.get("sha256")
            if not isinstance(url, str) or not isinstance(sha256, str):
                continue
            sha256 = sha256.lower()
            if not re.fullmatch(r"[0-9a-f]{64}", sha256):
                continue
            filename = urllib.parse.urlsplit(url).path.rsplit("/", 1)[-1]
            if filename:
                digests[filename] = sha256
    return digests


class ChrootLock:
    """Exclusive flock for one chroot sysroot, shared by all processes."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.path = self.root.parent / f".{self.root.name}.lock"
        self.fd: int | None = None
        self.depth = 0

    @contextlib.contextmanager
    def hold(self):
        if self.depth == 0:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(
                self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644
            )
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                raise RuntimeError(f"The chroot lock path is not a regular file: {self.path}")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                try:
                    holder = os.pread(fd, 64, 0).decode("utf-8", "replace").strip()
                except OSError:
                    holder = ""
                os.close(fd)
                who = f" (PID {holder})" if holder else ""
                raise RuntimeError(
                    f"The chroot {self.root} is in use by another run{who}. "
                    f"Wait for it to finish. Lock file: {self.path}"
                ) from None
            except OSError:
                os.close(fd)
                raise
            try:
                os.ftruncate(fd, 0)
                os.write(fd, f"{os.getpid()}\n".encode())
            except OSError:
                pass
            self.fd = fd
        self.depth += 1
        try:
            yield
        finally:
            self.depth -= 1
            if self.depth == 0:
                fd, self.fd = self.fd, None
                if fd is not None:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    finally:
                        os.close(fd)


def _packages_fields(packages_text: str):
    for stanza in packages_text.split("\n\n"):
        fields = {}
        for line in stanza.splitlines():
            if ":" in line and not line.startswith(" "):
                key, value = line.split(":", 1)
                fields[key.strip()] = value.strip()
        if fields:
            yield fields


def package_info(packages_text: str, package: str) -> tuple[str, str] | None:
    """Return (pool path, checksum) of package in a Packages file."""
    for fields in _packages_fields(packages_text):
        if fields.get("Package") != package:
            continue
        filename = fields.get("Filename")
        if not filename:
            continue
        for field, length in (("SHA256", 64), ("SHA512", 128)):
            digest = (fields.get(field) or "").lower()
            if re.fullmatch(r"[0-9a-f]{%d}" % length, digest):
                return filename, digest
    return None


def debootstrap_package_info(packages_text: str) -> tuple[str, str] | None:
    """Return (pool path, checksum) of the debootstrap .deb in a Packages file."""
    return package_info(packages_text, "debootstrap")


UBUNTU_KEYRING_PATH = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
UBUNTU_KEYRING_LOCAL_PATH = Path(__file__).resolve().with_name("ubuntu-archive-keyring.gpg")
UBUNTU_KEYRING_LOCAL_SHA256 = "80a36b0a6de2f69f49d2df75ef473ccde121e9e190b9ea01d20a4f63778d5c31"
HOST_CA_BUNDLE_PATH = Path("/etc/ssl/certs/ca-certificates.crt")


class CleanChroot:
    """Clean Ubuntu chroot, entered with Linux user namespaces (works without root)."""

    DEVICES = ("null", "zero", "random", "urandom", "tty", "full")

    def __init__(self, root: Path, series: str, mirror: str, arch: str, state_dir: Path):
        self.root = root
        self.series = series
        self.mirror = mirror.rstrip("/")
        self.arch = arch
        self.state_dir = state_dir
        self.cache_dir = state_dir / "ccache"
        self.use_preload = os.geteuid() != 0
        self._tool_cache: dict[str, bool] = {}

    def exists(self) -> bool:
        return (self.root / "usr" / "bin" / "dpkg").exists() and (self.root / ".ryzen-chroot").exists()

    @staticmethod
    def supported() -> tuple[bool, str]:
        """Check that user namespaces, mount and chroot work on this machine."""
        prefix = [] if os.geteuid() == 0 else ["--user", "--map-root-user"]
        rc, _, err = run(["unshare", *prefix, "--mount", "--pid", "--fork", "true"])
        return rc == 0, err.strip()

    def _unshare(self) -> list[str]:
        prefix = [] if os.geteuid() == 0 else ["--user", "--map-root-user"]
        return ["unshare", *prefix, "--mount", "--pid", "--fork"]

    def _ensure_mount_points(self) -> None:
        """Create mount target dirs in a chroot made before they existed."""
        for d in ("dev/shm", "dev/pts", "proc", "tmp", "build", "root/.cache/ccache"):
            (self.root / d).mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        for d in (*self.DEVICES, "ptmx"):
            p = self.root / "dev" / d
            if not p.exists() and not p.is_symlink():
                p.touch()

    def run(self, cmd, env: dict | None = None, cwd: Path | None = None,
            bind: Path | None = None, preload: bool = False, readonly: bool = False,
            stdin_text: str | None = None) -> tuple[int, str, str]:
        """Run cmd in the chroot. cwd and bind are host paths; bind dir is /build inside.

        With readonly=True the root filesystem is remounted read-only. Only /build
        (the bind mount), the ccache bind, a fresh tmpfs on /tmp and /dev/shm are writable.
        """
        if readonly:
            self._ensure_mount_points()
        base_env = {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": "/root", "LANG": "C.UTF-8", "DEBIAN_FRONTEND": "noninteractive",
        }
        base_env.update(env or {})
        if preload:
            base_env["LD_PRELOAD"] = "/tmp/nochown.so"
        inner = "exec " + shlex.join([str(c) for c in cmd])
        if cwd is not None:
            if bind is None:
                raise ValueError("cwd inside the chroot needs bind")
            rel = Path(cwd).resolve().relative_to(Path(bind).resolve())
            inside = "/build" + ("/" + str(rel) if str(rel) != "." else "")
            inner = f"cd {shlex.quote(inside)} && {inner}"
        env_args = " ".join(shlex.quote(f"{k}={v}") for k, v in base_env.items())
        script = ["set -e", "mount --make-rprivate /"]
        if readonly:
            script += ["mount --bind \"$ROOT\" \"$ROOT\"", "mount -o remount,bind,ro \"$ROOT\""]
        script += [
            *[f"mount --bind /dev/{d} \"$ROOT/dev/{d}\"" for d in self.DEVICES],
            "mount -t tmpfs -o mode=1777 tmpfs \"$ROOT/dev/shm\"",
            "mount -t devpts -o newinstance,ptmxmode=0666 devpts \"$ROOT/dev/pts\"",
            "mount --bind \"$ROOT/dev/pts/ptmx\" \"$ROOT/dev/ptmx\"",
            "mount -t proc proc \"$ROOT/proc\"",
        ]
        if readonly:
            script += [
                "mount -t tmpfs -o mode=1777 tmpfs \"$ROOT/tmp\"",
                f"mount --bind {shlex.quote(str(self.cache_dir))} \"$ROOT/root/.cache/ccache\"",
            ]
        if bind is not None:
            script.append(f"mount --bind {shlex.quote(str(Path(bind).resolve()))} \"$ROOT/build\"")
        script.append(f"exec chroot \"$ROOT\" /usr/bin/env -i {env_args} /bin/sh -c {shlex.quote(inner)}")
        body = "ROOT=" + shlex.quote(str(self.root)) + "\n" + "\n".join(script)
        return run(self._unshare() + ["sh", "-c", body], stdin_text=stdin_text)

    def apt(self, *args: str) -> list[str]:
        return ["apt-get", "-o", "APT::Sandbox::User=root", *args]

    def has_tool(self, name: str) -> bool:
        if name not in self._tool_cache:
            rc, out, _ = self.run(["sh", "-c", f"command -v {shlex.quote(name)}"])
            self._tool_cache[name] = rc == 0 and out.strip() != ""
        return self._tool_cache[name]

    def _base_image_url(self) -> str:
        if not self.series:
            raise RuntimeError(
                "Cannot find the Ubuntu release name in /etc/os-release. Use --sysroot with a ready chroot, or --sandbox host."
            )
        base = f"https://cdimage.ubuntu.com/ubuntu-base/releases/{self.series}/release/"
        try:
            with https_urlopen(base, timeout=60) as resp:
                html = resp.read().decode("utf-8", "replace")
        except (urllib.error.URLError, OSError) as exc:
            raise RuntimeError(
                f"Could not list {base}: {exc}. Use --sysroot with a ready chroot, or --sandbox host."
            ) from exc
        names = set(re.findall(
            r"ubuntu-base-[0-9][^\"'<> ]*-base-" + re.escape(self.arch) + r"\.tar\.gz", html
        ))
        if not names:
            raise RuntimeError(
                f"No Ubuntu base image for {self.series}/{self.arch} at {base}. "
                "Use --sysroot with a ready chroot, or --sandbox host."
            )
        def version_key(name: str) -> tuple[int, ...]:
            # Compare only the release version, not digits from the arch name.
            match = re.search(r"ubuntu-base-([0-9.]+)-base-", name)
            return tuple(int(part) for part in match.group(1).split(".")) if match else ()

        latest = max(names, key=version_key)
        return base + latest

    def _base_image_checksum(self, url: str) -> str:
        """Fetch SHA256SUMS over HTTPS and return the checksum for this image."""
        sums_url = require_https_url(url.rsplit("/", 1)[0] + "/SHA256SUMS")
        try:
            with https_urlopen(sums_url, timeout=60) as resp:
                text = resp.read().decode("utf-8", "replace")
        except (urllib.error.URLError, OSError) as exc:
            raise RuntimeError(
                f"Could not download Ubuntu base image checksums from {sums_url}: {exc}"
            ) from exc
        filename = url.rsplit("/", 1)[-1]
        digest = checksum_from_sums(text, filename)
        if not digest:
            raise RuntimeError(f"No SHA-256 checksum for {filename} in {sums_url}")
        return digest

    def _supply_ca_certificates(self) -> None:
        """Copy the host CA bundle and OpenSSL paths so HTTPS APT sources work."""
        bundle = self.root / "etc" / "ssl" / "certs" / "ca-certificates.crt"
        if not bundle.is_file():
            if not HOST_CA_BUNDLE_PATH.is_file():
                raise RuntimeError(
                    "HTTPS APT sources need a CA certificate bundle, but "
                    f"{HOST_CA_BUNDLE_PATH} is missing on the host. Install ca-certificates."
                )
            bundle.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(HOST_CA_BUNDLE_PATH, bundle)
        ssl_dir = self.root / "usr" / "lib" / "ssl"
        ssl_dir.mkdir(parents=True, exist_ok=True)
        for name, target in (("certs", "/etc/ssl/certs"),
                             ("cert.pem", "/etc/ssl/certs/ca-certificates.crt")):
            link = ssl_dir / name
            if link.is_symlink():
                if os.readlink(link) != target:
                    link.unlink()
                    link.symlink_to(target)
            elif not link.exists():
                link.symlink_to(target)

    def _write_config(self) -> None:
        apt_dir = self.root / "etc" / "apt"
        (apt_dir / "sources.list.d" / "ubuntu.sources").unlink(missing_ok=True)
        mirror, security = apt_mirrors(self.mirror)
        lines = []
        for kind in ("deb", "deb-src"):
            for base, dist in ((mirror, self.series), (mirror, self.series + "-updates"),
                               (security, self.series + "-security")):
                lines.append(f"{kind} {base} {dist} main universe restricted multiverse")
        (apt_dir / "sources.list").write_text("\n".join(lines) + "\n", encoding="utf-8")
        dst = self.root / "etc" / "resolv.conf"
        try:
            if dst.is_symlink():
                dst.unlink()
            shutil.copyfile("/etc/resolv.conf", dst)
        except OSError:
            pass
        hosts = self.root / "etc" / "hosts"
        try:
            text = hosts.read_text(encoding="utf-8", errors="replace") if hosts.is_file() else ""
            if "localhost" not in text:
                hosts.write_text(
                    "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n" + text, encoding="utf-8"
                )
        except OSError:
            pass

    def _build_preload(self) -> None:
        cc = shutil.which("gcc") or shutil.which("cc")
        if not cc:
            raise RuntimeError(
                "Clean chroot setup needs a C compiler on the host in this mode "
                "(no newuidmap). Run as root, install gcc, or use --sandbox host."
            )
        src = self.state_dir / "nochown.c"
        so = self.root / "tmp" / "nochown.so"
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_text(NOCHOWN_C, encoding="utf-8")
        rc, out, err = run([cc, "-shared", "-fPIC", "-O2", "-o", str(so), str(src)])
        if rc != 0:
            raise RuntimeError("Could not build the chroot setup helper: " + tail(err or out, 600))

    def _prepare_devices(self) -> None:
        for d in self.DEVICES:
            p = self.root / "dev" / d
            if p.exists() or p.is_symlink():
                p.unlink()
            p.touch()
        for d in ("dev/shm", "dev/pts", "build", "proc", "tmp"):
            (self.root / d).mkdir(parents=True, exist_ok=True)
        ptmx = self.root / "dev" / "ptmx"
        if ptmx.exists() or ptmx.is_symlink():
            ptmx.unlink()
        ptmx.touch()
        os.chmod(self.root / "tmp", 0o1777)

    def _mirror_package_info(self, package: str) -> tuple[str, str]:
        """Return (pool path, checksum) for a package from the mirror.

        Trust model: Packages.gz is fetched only over HTTPS with normal
        certificate checks. The mirror provides the package checksum, and the
        downloaded .deb must match it. Packages.gz is not checked with gpgv
        here because this helper runs before the chroot exists. The main
        chroot bootstrap is checked by debootstrap with gpgv, --force-check-gpg,
        and the pinned Ubuntu keyring against the signed Release file.
        """
        mirror = require_https_url(self.mirror)
        for dist in (self.series, self.series + "-updates"):
            url = f"{mirror}/dists/{dist}/main/binary-{self.arch}/Packages.gz"
            try:
                with https_urlopen(url, timeout=60) as resp:
                    data = gzip.decompress(resp.read())
            except (urllib.error.URLError, OSError, gzip.BadGzipFile):
                continue
            info = package_info(data.decode("utf-8", "replace"), package)
            if info:
                return info
        raise RuntimeError(
            f"Could not find {package} with a SHA-256 or SHA-512 checksum on {mirror} for {self.series}"
        )

    def _download_mirror_package(self, package: str) -> Path:
        """Download and verify a package from the mirror. Return its .deb path."""
        filename, expected = self._mirror_package_info(package)
        mirror = require_https_url(self.mirror)
        deb_url = f"{mirror}/{filename.lstrip('/')}"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{package}.", suffix=".deb", dir=self.state_dir
        )
        os.close(fd)
        deb = Path(tmp_name)
        try:
            try:
                with https_urlopen(deb_url, timeout=120) as resp, open(deb, "wb") as fh:
                    shutil.copyfileobj(resp, fh)
            except (urllib.error.URLError, OSError) as exc:
                raise RuntimeError(f"Could not download {package} from {deb_url}: {exc}") from exc
            if len(expected) == 64:
                actual = sha256_file(deb)
                label = "SHA-256"
            else:
                actual = sha512_file(deb)
                label = "SHA-512"
            if actual != expected:
                raise RuntimeError(
                    f"{package} {label} checksum mismatch for {deb_url}: "
                    f"expected {expected}, got {actual}"
                )
            return deb
        except BaseException:
            deb.unlink(missing_ok=True)
            raise

    def _extract_mirror_package(self, package: str, extract: Path) -> None:
        """Download, verify and atomically extract a mirror package into extract."""
        deb = self._download_mirror_package(package)
        tmp: Path | None = None
        try:
            tmp = Path(tempfile.mkdtemp(prefix=f".{extract.name}.", dir=extract.parent))
            rc, out, err = run(["dpkg-deb", "-x", str(deb), str(tmp)])
            if rc != 0:
                raise RuntimeError(f"Could not extract {package}: " + tail(err or out, 600))
            if extract.is_symlink() or extract.is_file():
                extract.unlink()
            elif extract.exists():
                shutil.rmtree(extract)
            tmp.replace(extract)
            tmp = None
        finally:
            deb.unlink(missing_ok=True)
            if tmp is not None:
                shutil.rmtree(tmp, ignore_errors=True)

    def _debootstrap_from_mirror(self, say=print) -> tuple[Path, Path]:
        """Download and extract debootstrap for this Ubuntu release."""
        extract = self.state_dir / "debootstrap-root"
        script = extract / "usr" / "sbin" / "debootstrap"
        db_dir = extract / "usr" / "share" / "debootstrap"
        complete = extract / ".ryzen-complete"
        cached = (
            not extract.is_symlink()
            and _resolved_within(script, self.state_dir)
            and _resolved_within(db_dir, self.state_dir)
            and _resolved_within(complete, self.state_dir)
            and script.is_file() and db_dir.is_dir() and complete.is_file()
        )
        if cached:
            return script, db_dir
        say("      Downloading debootstrap from the mirror ...")
        self._extract_mirror_package("debootstrap", extract)
        if not script.is_file() or not db_dir.is_dir():
            shutil.rmtree(extract, ignore_errors=True)
            raise RuntimeError("The debootstrap package has an unexpected layout")
        complete.write_text("ok\n", encoding="utf-8")
        return script, db_dir

    def _debootstrap_gpg(self) -> Path:
        """Check gpgv and return a trusted Ubuntu keyring for Release verification."""
        if not shutil.which("gpgv"):
            raise RuntimeError(
                "debootstrap needs gpgv to verify Ubuntu Release signatures, but gpgv was not found. "
                "Install the gpgv package or use --sysroot/--sandbox host."
            )
        if UBUNTU_KEYRING_PATH.is_file():
            return UBUNTU_KEYRING_PATH
        local = UBUNTU_KEYRING_LOCAL_PATH
        try:
            local_ok = local.is_file() and sha256_file(local) == UBUNTU_KEYRING_LOCAL_SHA256
        except OSError:
            local_ok = False
        if local_ok:
            return local
        raise RuntimeError(
            "debootstrap needs the Ubuntu archive keyring for GPG verification, but "
            f"{UBUNTU_KEYRING_PATH} is missing and the pinned local copy {local} is missing, "
            "unreadable, or does not match its expected SHA-256. Install the ubuntu-keyring "
            "package or restore the pinned copy. The agent will not download the keyring from the mirror."
        )

    def _debootstrap_command(self, script: Path, db_dir: Path, keyring: Path) -> list[str]:
        """Return the debootstrap command that always checks the Release GPG signature."""
        mirror = require_https_url(self.mirror)
        return self._unshare() + [
            "env", "TAR_OPTIONS=--no-same-owner", f"DEBOOTSTRAP_DIR={db_dir}",
            str(script), "--foreign", "--variant=minbase",
            f"--arch={self.arch}", f"--keyring={keyring}", "--force-check-gpg",
            self.series, str(self.root), mirror,
        ]

    def _bootstrap_debootstrap(self, say=print) -> None:
        """Create the chroot root filesystem with debootstrap."""
        keyring = self._debootstrap_gpg()
        script, db_dir = self._debootstrap_from_mirror(say)
        say(f"      Bootstrapping {self.series} with debootstrap ...")
        if self.root.exists():
            shutil.rmtree(self.root)
        self.root.mkdir(parents=True)
        cmd = self._debootstrap_command(script, db_dir, keyring)
        rc, out, err = run(cmd)
        if rc != 0:
            raise RuntimeError("debootstrap first stage failed:\n" + tail(err or out, 2000))
        self._prepare_devices()
        if self.use_preload:
            self._build_preload()
        if not (self.root / "debootstrap" / "debootstrap").is_file():
            shutil.copytree(db_dir, self.root / "debootstrap", dirs_exist_ok=True)
            shutil.copy2(script, self.root / "debootstrap" / "debootstrap")
        rc, out, err = self.run(
            ["/debootstrap/debootstrap", "--second-stage"],
            env={"DEBOOTSTRAP_DIR": "/debootstrap"}, preload=self.use_preload,
        )
        if rc != 0:
            raise RuntimeError("debootstrap second stage failed:\n" + tail(err or out, 2000))
        shutil.rmtree(self.root / "debootstrap", ignore_errors=True)

    def _finish_bootstrap(self, say=print) -> None:
        self._write_config()
        self._supply_ca_certificates()
        self._prepare_devices()
        if self.use_preload:
            self._build_preload()
        rc, out, err = self.run(self.apt("update"), preload=self.use_preload)
        if rc != 0:
            raise RuntimeError("apt-get update failed in the chroot:\n" + tail(err or out, 1500))
        say("      Installing the build toolchain in the chroot (takes a few minutes) ...")
        rc, out, err = self.run(
            self.apt("install", "-y", "--no-install-recommends", "--no-install-suggests", *BASE_TOOLS),
            preload=self.use_preload,
        )
        if rc != 0:
            raise RuntimeError("Installing the build toolchain in the chroot failed:\n" + tail(err or out, 2000))
        (self.root / ".ryzen-chroot").write_text(
            json.dumps({"series": self.series, "arch": self.arch, "mirror": self.mirror}) + "\n", encoding="utf-8"
        )
        say("      Clean chroot ready.")

    def bootstrap(self, say=print) -> bool:
        """Create and fill the chroot if it does not exist. Return True when created."""
        if self.exists():
            return False
        say(f"      Creating clean chroot at {self.root} ...")
        try:
            url = require_https_url(self._base_image_url())
            expected_sha256 = self._base_image_checksum(url)
        except RuntimeError as exc:
            if not self.series:
                raise
            say(f"      {exc}")
            say("      Ubuntu base image not found; using debootstrap instead.")
            self._bootstrap_debootstrap(say)
            self._finish_bootstrap(say)
            return True
        say(f"      Downloading {url.rsplit('/', 1)[-1]} ...")
        self.root.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".ubuntu-base-{self.series}-{self.arch}.",
            suffix=".tar.gz", dir=self.root.parent,
        )
        os.close(fd)
        tarball = Path(tmp_name)
        try:
            try:
                with https_urlopen(url, timeout=180) as resp, open(tarball, "wb") as fh:
                    shutil.copyfileobj(resp, fh)
            except (urllib.error.URLError, OSError) as exc:
                raise RuntimeError(f"Could not download the Ubuntu base image: {exc}") from exc
            actual_sha256 = sha256_file(tarball)
            if actual_sha256 != expected_sha256:
                raise RuntimeError(
                    f"Ubuntu base image checksum mismatch for {url.rsplit('/', 1)[-1]}: "
                    f"expected {expected_sha256}, got {actual_sha256}"
                )
            if self.root.is_symlink() or self.root.is_file():
                self.root.unlink()
            elif self.root.exists():
                shutil.rmtree(self.root)
            self.root.mkdir(parents=True)
            rc, out, err = run(["tar", "-xzf", str(tarball), "-C", str(self.root)])
            if rc != 0:
                raise RuntimeError("Could not extract the Ubuntu base image: " + tail(err or out, 800))
        finally:
            tarball.unlink(missing_ok=True)
        self._finish_bootstrap(say)
        return True

    def apt_update(self) -> None:
        rc, out, err = self.run(self.apt("update"), preload=self.use_preload)
        if rc != 0:
            raise RuntimeError("apt-get update failed in the chroot:\n" + tail(err or out, 1500))

    def satisfy_changes(self, specs: list[str]) -> list[str]:
        """Return installed packages that apt-get satisfy will upgrade or remove."""
        rc, out, err = self.run(
            self.apt("satisfy", "-s", "--no-install-recommends", "--no-install-suggests", *specs),
            preload=self.use_preload,
        )
        if rc != 0:
            raise RuntimeError("Could not plan Build-Depends install in the chroot:\n" + tail(err or out, 2000))
        return parse_apt_changes(out)

    def apt_satisfy(self, specs: list[str], update: bool = True) -> None:
        if update:
            self.apt_update()
        rc, out, err = self.run(
            self.apt("satisfy", "-y", "--no-install-recommends", "--no-install-suggests", *specs),
            preload=self.use_preload,
        )
        if rc != 0:
            raise RuntimeError("Could not install Build-Depends in the chroot:\n" + tail(err or out, 2000))

    def available_versions(self, names: list[str]) -> dict[str, set[str]]:
        """Return versions offered by APT repositories for each package name."""
        if not names:
            return {}
        rc, out, err = self.run(["apt-cache", "madison", *names], preload=self.use_preload)
        if rc != 0:
            raise RuntimeError("Could not list APT package versions:\n" + tail(err or out, 1500))
        versions: dict[str, set[str]] = {}
        for line in out.splitlines():
            parts = [part.strip() for part in line.split("|")]
            if len(parts) >= 3 and parts[2].endswith("Packages"):
                versions.setdefault(parts[0], set()).add(parts[1])
        return versions

    def package_versions(self) -> dict[str, str]:
        """Return installed package versions in the chroot."""
        rc, out, err = self.run(["dpkg-query", "-W", "-f", r"${Package} ${Version}\n"])
        if rc != 0:
            raise RuntimeError("dpkg-query failed in the chroot:\n" + tail(err or out, 1500))
        versions = {}
        for line in out.splitlines():
            parts = line.split(" ", 1)
            if len(parts) == 2 and parts[1].strip():
                versions[parts[0]] = parts[1]
        return versions

    def repair_dpkg(self) -> None:
        """Recover dpkg after a killed install before cleanup changes packages."""
        rc, out, err = self.run(["dpkg", "--configure", "-a"], preload=self.use_preload)
        if rc != 0:
            raise RuntimeError("Could not recover interrupted dpkg state in the chroot:\n" + tail(err or out, 1500))

    def remove_packages(self, names: list[str]) -> None:
        rc, out, err = self.run(
            self.apt("purge", "-y", "--no-install-recommends", *names), preload=self.use_preload
        )
        if rc != 0:
            raise RuntimeError("Could not remove Build-Depends from the chroot:\n" + tail(err or out, 2000))

    def download_old_deb(self, name: str, version: str, dest_dir: Path) -> Path | None:
        """Download an old .deb from Launchpad when APT no longer has the version."""
        clean = version.split(":", 1)[-1]
        digests = launchpad_binary_digests(name, version, self.arch, self.series)
        for arch in dict.fromkeys((self.arch, "all")):
            fname = f"{name}_{clean}_{arch}.deb"
            expected_sha256 = digests.get(fname)
            if not expected_sha256:
                print(f"      Ignoring {fname}: Launchpad checksum not found")
                continue
            url = "https://launchpad.net/ubuntu/+archive/primary/+files/" + urllib.parse.quote(
                fname, safe="+~.-_"
            )
            data = cve_patch.http_get(
                url, timeout=60, limit=200_000_000, check=launchpad_deb_url_allowed
            )
            if data is None:
                continue
            if hashlib.sha256(data).hexdigest() != expected_sha256:
                print(f"      Ignoring downloaded file with wrong checksum: {fname}")
                continue
            dest_dir.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{fname}.", suffix=".part", dir=dest_dir
            )
            os.close(fd)
            tmp = Path(tmp_name)
            try:
                tmp.write_bytes(data)
                rc, out, _ = run(["dpkg-deb", "-f", str(tmp), "Package", "Version", "Architecture"])
                fields = {}
                if rc == 0:
                    for line in out.splitlines():
                        if ":" in line:
                            key, value = line.split(":", 1)
                            fields[key.strip()] = value.strip()
                valid = (
                    fields.get("Package") == name
                    and fields.get("Version") == version
                    and fields.get("Architecture") in (arch, "all")
                )
                if valid:
                    dest = dest_dir / fname
                    tmp.replace(dest)
                    return dest
                print(f"      Ignoring downloaded file with wrong package data: {fname}")
            finally:
                tmp.unlink(missing_ok=True)
        return None

    def restore_packages(self, versions: dict[str, str], backups: dict[str, Path] | None = None) -> None:
        backups = backups or {}
        specs = []
        for name, version in sorted(versions.items()):
            deb = backups.get(name)
            if deb is not None:
                try:
                    inside = "/" + deb.resolve().relative_to(self.root.resolve()).as_posix()
                except ValueError as exc:
                    raise RuntimeError(
                        f"Saved backup for {name} is outside the chroot: {deb}"
                    ) from exc
                specs.append(inside)
            else:
                specs.append(f"{name}={version}")
        rc, out, err = self.run(
            self.apt("install", "-y", "--no-install-recommends", "--allow-downgrades", *specs),
            preload=self.use_preload,
        )
        if rc != 0:
            raise RuntimeError("Could not restore chroot packages:\n" + tail(err or out, 2000))


class DebianOptimizerAgent:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.arch = args.arch
        self.host = host_release()
        self.series = os_release_field("VERSION_CODENAME")
        self.work = Path(args.work_dir).resolve()
        try:
            self.pkg = validate_package_name(args.package)
        except ValueError as exc:
            raise RuntimeError(str(exc)) from exc
        self.pkg_work = (self.work / self.pkg).resolve()
        if self.pkg_work == self.work or self.work not in self.pkg_work.parents:
            raise RuntimeError(
                f"Package work directory {self.pkg_work} is outside the work directory {self.work}"
            )
        self.pkg_dir: Path | None = None
        self.plan = dict(DEFAULT_PLAN)
        self.llm = LLM()
        self.linker_flag = ""
        self.success_log: Path | None = None
        self.extract_dir: Path | None = None
        self._build_cache_key: str | None = None
        self.state: dict = {
            "package": self.pkg,
            "arch": self.arch,
            "host": self.host,
            "tuned": None,
            "stages": {},
        }
        self.chroot: CleanChroot | None = None
        if args.sandbox == "chroot":
            root = Path(args.sysroot).resolve() if args.sysroot else self.work / "sysroot" / f"{self.series or 'ubuntu'}-{host_deb_arch()}"
            self.chroot = CleanChroot(root, self.series, args.mirror, host_deb_arch(), self.work / "sandbox")
            self._chroot_lock: ChrootLock | None = ChrootLock(root)
            self.state["sandbox"] = {"type": "chroot", "root": str(root), "series": self.series, "mirror": args.mirror}
        else:
            self.state["sandbox"] = {"type": "host"}

    # --- helpers -----------------------------------------------------------
    def secret_values(self) -> list[str]:
        values = []
        key = getattr(getattr(self, "llm", None), "key", "")
        if isinstance(key, str) and key:
            values.append(key)
        return values

    def redact(self, text: str) -> str:
        return redact_secrets(text, self.secret_values())

    def write_redacted_text(self, path: Path, text: str) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.redact(text), encoding="utf-8")
        return path

    def redacted_json(self, value) -> str:
        secrets = self.secret_values()
        text = json.dumps(redact_data(value, secrets), indent=2)
        return redact_secrets(text, secrets) + "\n"

    def save_state(self) -> None:
        self.pkg_work.mkdir(parents=True, exist_ok=True)
        (self.pkg_work / "state.json").write_text(
            self.redacted_json(self.state), encoding="utf-8"
        )

    def cache_root(self) -> Path:
        return self.work / "cache" / self.pkg

    def sandbox_identity(self) -> dict[str, str]:
        """Return the sandbox mode, release, and chroot root identity."""
        chroot = getattr(self, "chroot", None)
        release = getattr(chroot, "series", None) or getattr(self, "series", None) or ""
        if chroot:
            return {
                "mode": "chroot",
                "root": str(getattr(chroot, "root", "")),
                "release": release,
            }
        return {"mode": "host", "release": release}

    def toolchain_versions(self) -> dict[str, str]:
        """Return versions of the tools that can change build output."""
        tools = ["gcc", "g++", "ld", "make", "ccache", "dpkg-buildpackage", "sbuild"]
        script = "\n".join(
            f'if command -v {tool} >/dev/null 2>&1; then '
            f'printf "{tool}=%s\\n" "$({tool} --version 2>&1 | head -n 1)"; '
            f'else printf "{tool}=missing\\n"; fi'
            for tool in tools
        )
        chroot = getattr(self, "chroot", None)
        if chroot:
            rc, out, _ = chroot.run(["sh", "-c", script], env=self.clean_env())
        else:
            rc, out, _ = run(["sh", "-c", script], env=clean_host_env())
        versions = {tool: "unknown" for tool in tools}
        if rc == 0:
            for line in out.splitlines():
                if "=" not in line:
                    continue
                name, version = line.split("=", 1)
                if name in versions:
                    versions[name] = version.strip() or "unknown"
        return versions

    def build_cache_key(self) -> str:
        versions = self.toolchain_versions()
        release = getattr(getattr(self, "chroot", None), "series", None) or getattr(self, "series", None) or ""
        payload = {
            "schema": CACHE_SCHEMA,
            "package": self.pkg,
            "arch": self.arch,
            "source_version": self.source_version(),
            "source_hash": source_tree_hash(self.pkg_dir),
            "plan": {key: value for key, value in self.plan.items() if key != "notes"},
            "linker_flag": self.linker_flag,
            "builder": self.builder_tool(),
            "sandbox": self.sandbox_identity(),
            "release": release,
            "compiler_version": versions.get("gcc", "unknown"),
            "sbuild_version": versions.get("sbuild", "unknown"),
            "toolchain": versions,
            "build_vars": self.build_vars(),
            "pgo_workload": getattr(self.args, "pgo_workload", None),
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

    def drop_corrupt_cache_entry(self, label: str, entry: Path, key: str, reason: str) -> None:
        """Remove one corrupt build, test, or benchmark cache entry."""
        print(f"      {label} cache entry {key[:12]} is corrupt ({reason}); removing it.")
        try:
            remove_cache_path(entry)
        except OSError as exc:
            print(f"      warning: could not remove corrupt {label.lower()} cache: {exc}")

    def read_result_cache_meta(self, entry: Path, build_key: str, key: str) -> tuple[dict | None, str]:
        meta_path = entry / "meta.json"
        if not _resolved_within(meta_path, entry) or not meta_path.is_file():
            return None, "missing cached files"
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None, "unreadable metadata"
        if (not isinstance(meta, dict) or meta.get("schema") != CACHE_SCHEMA
                or meta.get("key") != key or meta.get("build_key") != build_key):
            return None, "wrong cache metadata"
        return meta, ""

    def result_cache_is_valid(self, entry: Path, meta: dict) -> tuple[bool, str]:
        """Check cached test or benchmark files against the saved checksums."""
        checksums = meta.get("checksums")
        if not isinstance(checksums, dict) or not checksums:
            return False, "missing checksums"
        for rel, expected in checksums.items():
            if not isinstance(rel, str) or not isinstance(expected, str):
                return False, "invalid checksum metadata"
            if not safe_cache_rel_path(rel):
                return False, "invalid cached file path"
            path = entry / rel
            if not _resolved_within(path, entry) or not path.is_file() or sha256_file(path) != expected:
                return False, f"checksum mismatch for {rel}"
        for path in entry.rglob("*"):
            rel = path.relative_to(entry).as_posix()
            if path.is_symlink():
                return False, f"unexpected cached symlink {rel}"
            if not path.is_file():
                continue
            if rel != "meta.json" and rel not in checksums:
                return False, f"unexpected cached file {rel}"
        return True, ""

    def build_cache_is_valid(self, entry: Path, meta: dict) -> tuple[bool, str]:
        """Check cached build files against the saved checksums."""
        checksums = meta.get("checksums")
        source_hash = meta.get("source_hash")
        if (not isinstance(checksums, dict) or not checksums
                or not isinstance(source_hash, str) or not source_hash):
            return False, "missing checksums"
        for rel, expected in checksums.items():
            if not isinstance(rel, str) or not isinstance(expected, str):
                return False, "invalid checksum metadata"
            if not safe_cache_rel_path(rel):
                return False, "invalid cached file path"
            path = entry / rel
            if not _resolved_within(path, entry) or not path.is_file() or sha256_file(path) != expected:
                return False, f"checksum mismatch for {rel}"
        for path in entry.rglob("*"):
            rel = path.relative_to(entry).as_posix()
            if rel == "meta.json" or rel.startswith("source/"):
                continue
            if path.is_symlink():
                return False, f"unexpected cached symlink {rel}"
            if path.is_file() and rel not in checksums:
                return False, f"unexpected cached file {rel}"
        source_dir = entry / "source"
        if (source_dir.is_symlink() or not source_dir.is_dir()
                or source_tree_hash(source_dir) != source_hash):
            return False, "source tree checksum mismatch"
        return True, ""

    def refresh_cache_requested(self) -> bool:
        return bool(getattr(self.args, "refresh_cache", False))

    def restore_build_cache(self, key: str) -> bool:
        if self.refresh_cache_requested():
            print("      Cache refresh: ignoring cached build.")
            return False
        if not (isinstance(key, str) and CACHE_KEY_RE.fullmatch(key)):
            print("      Build cache entry has an unsafe cache key; ignoring it.")
            return False
        cache_root = self.cache_root()
        key_dir = cache_root / key
        entry = key_dir / "build"
        if not key_dir.exists() and not key_dir.is_symlink():
            return False
        if not _resolved_within(key_dir, cache_root):
            if key_dir.is_symlink():
                self.drop_corrupt_cache_entry("Build", key_dir, key, "invalid cache path")
            else:
                print("      Build cache entry path has a symlink; ignoring it.")
            return False
        if entry.is_symlink():
            self.drop_corrupt_cache_entry("Build", key_dir, key, "invalid cache path")
            return False
        meta_path = entry / "meta.json"
        source_dir = entry / "source"
        debs_dir = entry / "debs"
        if (not entry.is_dir()
                or not _resolved_within(meta_path, entry) or not meta_path.is_file()
                or source_dir.is_symlink() or not source_dir.is_dir()
                or debs_dir.is_symlink() or not debs_dir.is_dir()):
            self.drop_corrupt_cache_entry("Build", key_dir, key, "missing cached files")
            return False
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.drop_corrupt_cache_entry("Build", key_dir, key, "unreadable metadata")
            return False
        if (not isinstance(meta, dict) or meta.get("schema") != CACHE_SCHEMA
                or meta.get("key") != key):
            self.drop_corrupt_cache_entry("Build", key_dir, key, "wrong cache metadata")
            return False
        debs = sorted(debs_dir.glob("*.deb"))
        if not debs:
            self.drop_corrupt_cache_entry("Build", key_dir, key, "no cached packages")
            return False
        valid, reason = self.build_cache_is_valid(entry, meta)
        if not valid:
            self.drop_corrupt_cache_entry("Build", key_dir, key, reason)
            return False
        raw_log_name = meta.get("build_log")
        if raw_log_name is None:
            log_name = "build-1.log"
        elif (not isinstance(raw_log_name, str)
                or not BUILD_LOG_NAME_RE.fullmatch(raw_log_name)):
            self.drop_corrupt_cache_entry("Build", key_dir, key, "invalid build log name")
            return False
        else:
            log_name = raw_log_name
        try:
            if self.pkg_dir.exists():
                shutil.rmtree(self.pkg_dir)
            shutil.copytree(source_dir, self.pkg_dir, symlinks=True)
            for deb in debs:
                shutil.copy2(deb, self.pkg_work / deb.name)
            patches_dir = entry / "patches"
            if patches_dir.is_dir():
                for patch in sorted(patches_dir.iterdir()):
                    if patch.is_file():
                        shutil.copy2(patch, self.pkg_work / patch.name)
            cached_log = entry / "build.log"
            if cached_log.is_file():
                self.success_log = self.pkg_work / log_name
                shutil.copy2(cached_log, self.success_log)
            build_state = {
                "ok": True, "attempts": meta.get("attempts", 1),
                "cached": True, "cache_key": key,
            }
            if meta.get("pgo"):
                build_state["pgo"] = True
            self.state.setdefault("stages", {})["build"] = build_state
            print(f"      Build cache hit: {len(debs)} .deb file(s), key {key[:12]}")
            return True
        except OSError as exc:
            print(f"      Build cache could not be restored: {exc}")
            return False

    def save_build_cache(self, key: str) -> None:
        debs = sorted(self.pkg_work.glob("*.deb"))
        if not debs or not self.pkg_dir or not self.pkg_dir.is_dir():
            return
        cache_dir = self.cache_root() / key
        entry = cache_dir / "build"
        tmp = cache_dir / f".build-tmp-{os.getpid()}"
        try:
            if tmp.exists():
                shutil.rmtree(tmp)
            (tmp / "debs").mkdir(parents=True)
            checksums = {}
            for deb in debs:
                shutil.copy2(deb, tmp / "debs" / deb.name)
                checksums[f"debs/{deb.name}"] = sha256_file(deb)
            shutil.copytree(self.pkg_dir, tmp / "source", symlinks=True)
            patches = sorted(self.pkg_work.glob("ai_fix_*.patch"))
            if patches:
                (tmp / "patches").mkdir()
                for patch in patches:
                    shutil.copy2(patch, tmp / "patches" / patch.name)
                    checksums[f"patches/{patch.name}"] = sha256_file(patch)
            build_state = self.state.get("stages", {}).get("build", {})
            meta = {
                "schema": CACHE_SCHEMA,
                "key": key,
                "package": self.pkg,
                "arch": self.arch,
                "source_version": self.source_version(),
                "attempts": build_state.get("attempts", 1),
                "pgo": bool(build_state.get("pgo")),
                "source_hash": source_tree_hash(self.pkg_dir),
                "checksums": checksums,
            }
            if self.success_log and self.success_log.is_file():
                shutil.copy2(self.success_log, tmp / "build.log")
                meta["build_log"] = self.success_log.name
                checksums["build.log"] = sha256_file(tmp / "build.log")
            (tmp / "meta.json").write_text(self.redacted_json(meta), encoding="utf-8")
            remove_cache_path(entry)
            tmp.replace(entry)
            print(f"      Build cache saved: key {key[:12]}")
        except OSError as exc:
            shutil.rmtree(tmp, ignore_errors=True)
            print(f"      warning: could not save build cache: {exc}")
            return
        if self.refresh_cache_requested():
            for name in ("tests", "benchmark"):
                old = cache_dir / name
                try:
                    if old.exists():
                        shutil.rmtree(old)
                        print(
                            f"      Cache refresh: cleared old {name} cache "
                            f"for key {key[:12]}"
                        )
                except OSError as exc:
                    print(f"      warning: could not clear old {name} cache: {exc}")
        for old in self.prune_cache(current_key=key):
            if old.name.startswith("."):
                print(f"      Build cache removed temp folder: {old.name}")
            else:
                print(f"      Build cache removed old key: {old.name[:12]}")

    def prune_temp_cache_dirs(self) -> list[Path]:
        """Remove leftover known temporary folders, not source tree files."""
        root = self.cache_root()
        if not root.is_dir():
            return []
        removed = []
        try:
            key_dirs = sorted(root.iterdir())
        except OSError:
            return []
        for key_dir in key_dirs:
            if (not key_dir.is_dir() or key_dir.is_symlink()
                    or key_dir.name.startswith(".")):
                continue
            locations = [key_dir]
            for sub in ("tests", "benchmark"):
                sub_dir = key_dir / sub
                if sub_dir.is_dir() and not sub_dir.is_symlink():
                    locations.append(sub_dir)
            for location in locations:
                try:
                    entries = sorted(location.iterdir())
                except OSError:
                    continue
                for path in entries:
                    match = TEMP_CACHE_DIR_RE.fullmatch(path.name)
                    if not match or pid_is_running(int(match.group(1))):
                        continue
                    try:
                        if path.is_dir() and not path.is_symlink():
                            shutil.rmtree(path)
                        else:
                            path.unlink()
                        removed.append(path)
                    except OSError as exc:
                        print(f"      warning: could not remove temp cache {path.name}: {exc}")
        return removed

    def prune_cache(self, keep: int | None = None, current_key: str | None = None) -> list[Path]:
        """Remove old build-key cache folders and leftover hidden temp folders."""
        if keep is None:
            keep = getattr(self.args, "cache_keep", DEFAULT_CACHE_KEEP)
        keep = max(1, int(keep))
        root = self.cache_root()
        if not root.is_dir():
            return []
        removed_temp = self.prune_temp_cache_dirs()
        entries = []
        for path in root.iterdir():
            if not path.is_dir() or path.name.startswith("."):
                continue
            try:
                mtime = path.stat().st_mtime_ns
            except OSError:
                continue
            entries.append((path, mtime))
        entries.sort(key=lambda item: (item[0].name == current_key, item[1]), reverse=True)
        removed = []
        for path, _mtime in entries[keep:]:
            if path.name == current_key:
                continue
            try:
                shutil.rmtree(path)
                removed.append(path)
            except OSError as exc:
                print(f"      warning: could not remove old cache {path.name[:12]}: {exc}")
        return removed_temp + removed

    def tests_cache_key(self, build_key: str) -> str:
        payload = {
            "schema": CACHE_SCHEMA,
            "build_key": build_key,
            "test_cmd": getattr(self.args, "test_cmd", None),
            "deb_build_options": self.build_vars().get("DEB_BUILD_OPTIONS", "")
            .replace(" nocheck", "").strip(),
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

    def restore_test_cache(self, build_key: str, test_key: str) -> bool:
        if self.refresh_cache_requested():
            print("      Cache refresh: ignoring cached tests.")
            return False
        if not (isinstance(build_key, str) and CACHE_KEY_RE.fullmatch(build_key)
                and isinstance(test_key, str) and CACHE_KEY_RE.fullmatch(test_key)):
            print("      Tests cache entry has an unsafe cache key; ignoring it.")
            return False
        cache_root = self.cache_root()
        entry = cache_root / build_key / "tests" / test_key
        if not entry.exists() and not entry.is_symlink():
            return False
        if not _resolved_within(entry, cache_root):
            if entry.is_symlink():
                self.drop_corrupt_cache_entry("Tests", entry, test_key, "invalid cache path")
            else:
                print("      Tests cache entry path has a symlink; ignoring it.")
            return False
        result_path = entry / "result.json"
        logs_dir = entry / "logs"
        if (not entry.is_dir() or not result_path.is_file()
                or logs_dir.is_symlink() or not logs_dir.is_dir()):
            self.drop_corrupt_cache_entry("Tests", entry, test_key, "missing cached files")
            return False
        meta, reason = self.read_result_cache_meta(entry, build_key, test_key)
        if meta is None:
            self.drop_corrupt_cache_entry("Tests", entry, test_key, reason)
            return False
        valid, reason = self.result_cache_is_valid(entry, meta)
        if not valid:
            self.drop_corrupt_cache_entry("Tests", entry, test_key, reason)
            return False
        try:
            result = json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.drop_corrupt_cache_entry("Tests", entry, test_key, "unreadable result")
            return False
        if not isinstance(result, dict) or result.get("ok") is not True:
            self.drop_corrupt_cache_entry("Tests", entry, test_key, "invalid result")
            return False
        runs = result.get("runs", [])
        if not isinstance(runs, list) or any(not isinstance(run, dict) for run in runs):
            self.drop_corrupt_cache_entry("Tests", entry, test_key, "invalid result")
            return False
        checksums = meta["checksums"]
        for rel in checksums:
            if rel != "result.json" and not (
                rel.startswith("logs/") and TEST_LOG_NAME_RE.fullmatch(rel[5:])
            ):
                self.drop_corrupt_cache_entry("Tests", entry, test_key, "invalid cached file name")
                return False
        log_names = []
        for run in runs:
            raw = run.get("log")
            name = Path(str(raw)).name if raw else ""
            if name and not TEST_LOG_NAME_RE.fullmatch(name):
                self.drop_corrupt_cache_entry("Tests", entry, test_key, "invalid cached log name")
                return False
            if name:
                log_names.append(name)
        final_log = result.get("log")
        final_name = Path(str(final_log)).name if final_log else ""
        if final_name and not TEST_LOG_NAME_RE.fullmatch(final_name):
            self.drop_corrupt_cache_entry("Tests", entry, test_key, "invalid cached log name")
            return False
        if final_name:
            log_names.append(final_name)
        for name in sorted(set(log_names)):
            if f"logs/{name}" not in checksums or not (logs_dir / name).is_file():
                self.drop_corrupt_cache_entry("Tests", entry, test_key, f"missing cached log {name}")
                return False
        try:
            for run in runs:
                old = Path(str(run.get("log", "")))
                if old.name:
                    dest = self.pkg_work / old.name
                    shutil.copy2(logs_dir / old.name, dest)
                    run["log"] = str(dest)
            old = Path(str(final_log)) if final_log else Path("")
            if old.name:
                dest = self.pkg_work / old.name
                shutil.copy2(logs_dir / old.name, dest)
                result["log"] = str(dest)
            result["cached"] = True
            result["cache_key"] = test_key
            self.state.setdefault("stages", {})["tests"] = result
            print(f"      Tests cache hit: key {test_key[:12]}")
            return True
        except OSError as exc:
            print(f"      Tests cache could not be restored: {exc}")
            return False

    def save_test_cache(self, build_key: str, test_key: str, result: dict) -> None:
        cache_dir = self.cache_root() / build_key / "tests"
        entry = cache_dir / test_key
        tmp = cache_dir / f".{test_key}.tmp-{os.getpid()}"
        try:
            if tmp.exists():
                shutil.rmtree(tmp)
            logs_dir = tmp / "logs"
            logs_dir.mkdir(parents=True)
            checksums = {}
            copied = set()
            for run in result.get("runs", []):
                if not isinstance(run, dict):
                    continue
                path = Path(str(run.get("log", "")))
                if path.is_file() and path.name not in copied:
                    dest = logs_dir / path.name
                    shutil.copy2(path, dest)
                    checksums[f"logs/{path.name}"] = sha256_file(dest)
                    copied.add(path.name)
            final = Path(str(result.get("log", "")))
            if final.is_file() and final.name not in copied:
                dest = logs_dir / final.name
                shutil.copy2(final, dest)
                checksums[f"logs/{final.name}"] = sha256_file(dest)
            saved = {k: v for k, v in result.items() if k not in ("cached", "cache_key")}
            result_path = tmp / "result.json"
            result_path.write_text(self.redacted_json(saved), encoding="utf-8")
            checksums["result.json"] = sha256_file(result_path)
            meta = {
                "schema": CACHE_SCHEMA,
                "key": test_key,
                "build_key": build_key,
                "checksums": checksums,
            }
            (tmp / "meta.json").write_text(self.redacted_json(meta), encoding="utf-8")
            remove_cache_path(entry)
            tmp.replace(entry)
            print(f"      Tests cache saved: key {test_key[:12]}")
        except OSError as exc:
            shutil.rmtree(tmp, ignore_errors=True)
            print(f"      warning: could not save tests cache: {exc}")

    def benchmark_cache_key(self, build_key: str, cmd: str, runs: int,
                            pinned_cpu: int | None, stock_version: str,
                            hyperfine_version: str | None, stock_sha256: str | None) -> str:
        payload = {
            "schema": CACHE_SCHEMA,
            "build_key": build_key,
            "command": cmd,
            "runs": runs,
            "pinned_cpu": pinned_cpu,
            "stock_version": stock_version,
            "hyperfine_version": hyperfine_version,
            "stock_sha256": stock_sha256,
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

    def restore_benchmark_cache(self, build_key: str, bench_key: str) -> bool:
        if self.refresh_cache_requested():
            print("      Cache refresh: ignoring cached benchmark.")
            return False
        if not (isinstance(build_key, str) and CACHE_KEY_RE.fullmatch(build_key)
                and isinstance(bench_key, str) and CACHE_KEY_RE.fullmatch(bench_key)):
            print("      Benchmark cache entry has an unsafe cache key; ignoring it.")
            return False
        cache_root = self.cache_root()
        entry = cache_root / build_key / "benchmark" / bench_key
        if not entry.exists() and not entry.is_symlink():
            return False
        if not _resolved_within(entry, cache_root):
            if entry.is_symlink():
                self.drop_corrupt_cache_entry("Benchmark", entry, bench_key, "invalid cache path")
            else:
                print("      Benchmark cache entry path has a symlink; ignoring it.")
            return False
        result_path = entry / "result.json"
        bench_json = entry / "bench.json"
        if not entry.is_dir() or not result_path.is_file() or not bench_json.is_file():
            self.drop_corrupt_cache_entry("Benchmark", entry, bench_key, "missing cached files")
            return False
        meta, reason = self.read_result_cache_meta(entry, build_key, bench_key)
        if meta is None:
            self.drop_corrupt_cache_entry("Benchmark", entry, bench_key, reason)
            return False
        valid, reason = self.result_cache_is_valid(entry, meta)
        if not valid:
            self.drop_corrupt_cache_entry("Benchmark", entry, bench_key, reason)
            return False
        try:
            stage = json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.drop_corrupt_cache_entry("Benchmark", entry, bench_key, "unreadable result")
            return False
        if (not isinstance(stage, dict) or stage.get("error")
                or not stage.get("verdict")):
            self.drop_corrupt_cache_entry("Benchmark", entry, bench_key, "invalid result")
            return False
        if set(meta["checksums"]) != {"bench.json", "result.json"}:
            self.drop_corrupt_cache_entry("Benchmark", entry, bench_key, "invalid cached file set")
            return False
        try:
            out_json = self.pkg_work / "bench.json"
            shutil.copy2(bench_json, out_json)
        except OSError as exc:
            print(f"      Benchmark cache could not be restored: {exc}")
            return False
        stage["hyperfine_json"] = str(out_json)
        stage["cached"] = True
        stage["cache_key"] = bench_key
        self.state.setdefault("stages", {})["benchmark"] = stage
        print(f"      Benchmark cache hit: key {bench_key[:12]}")
        return True

    def save_benchmark_cache(self, build_key: str, bench_key: str,
                             stage: dict, out_json: Path) -> None:
        if not out_json.is_file():
            return
        cache_dir = self.cache_root() / build_key / "benchmark"
        entry = cache_dir / bench_key
        tmp = cache_dir / f".{bench_key}.tmp-{os.getpid()}"
        try:
            if tmp.exists():
                shutil.rmtree(tmp)
            tmp.mkdir(parents=True)
            bench_dest = tmp / "bench.json"
            shutil.copy2(out_json, bench_dest)
            saved = {k: v for k, v in stage.items() if k not in ("cached", "cache_key")}
            result_path = tmp / "result.json"
            result_path.write_text(self.redacted_json(saved), encoding="utf-8")
            meta = {
                "schema": CACHE_SCHEMA,
                "key": bench_key,
                "build_key": build_key,
                "checksums": {
                    "bench.json": sha256_file(bench_dest),
                    "result.json": sha256_file(result_path),
                },
            }
            (tmp / "meta.json").write_text(self.redacted_json(meta), encoding="utf-8")
            remove_cache_path(entry)
            tmp.replace(entry)
            print(f"      Benchmark cache saved: key {bench_key[:12]}")
        except OSError as exc:
            shutil.rmtree(tmp, ignore_errors=True)
            print(f"      warning: could not save benchmark cache: {exc}")

    def system_path(self) -> str:
        return os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")

    def clean_env(self) -> dict[str, str]:
        """Minimal environment for commands inside the clean chroot."""
        return {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": "/root", "LANG": "C.UTF-8", "DEBIAN_FRONTEND": "noninteractive",
        }

    def build_vars(self, extra_cflags: str = "", extra_ldflags: str = "") -> dict[str, str]:
        arch = self.arch
        # -frecord-gcc-switches makes the compiler store its flags in .GCC.command.line,
        # so check_flags() can read them back from the binary.
        flags = f"-march={arch} -mtune={arch} -frecord-gcc-switches {self.plan['extra_cflags']} {extra_cflags}"
        ldflags = f"{self.linker_flag} {self.plan['extra_ldflags']} {extra_ldflags}"
        jobs = str(self.args.jobs or os.cpu_count() or 1)
        return {
            "DEB_CFLAGS_APPEND": " ".join(flags.split()),
            "DEB_CXXFLAGS_APPEND": " ".join(flags.split()),
            "DEB_FFLAGS_APPEND": f"-march={arch} -O3",
            "DEB_LDFLAGS_APPEND": " ".join(ldflags.split()),
            "RUSTFLAGS": f"-C target-cpu={arch} {self.plan['rustflags']}".strip(),
            "DEB_BUILD_OPTIONS": f"parallel={jobs}" + (" nocheck" if self.args.no_check else ""),
        }

    def build_env(self, extra_cflags: str = "", extra_ldflags: str = "") -> dict[str, str]:
        if self.chroot:
            env = self.clean_env()
            if self.chroot.has_tool("ccache"):
                env["CC"] = "ccache gcc"
                env["CXX"] = "ccache g++"
        else:
            env = clean_host_env()
            if shutil.which("ccache"):
                env.setdefault("CC", "ccache gcc")
                env.setdefault("CXX", "ccache g++")
        env.update(self.build_vars(extra_cflags, extra_ldflags))
        return env

    def detect_linker(self) -> None:
        for linker in ("mold", "lld"):
            have = self.chroot.has_tool(linker) if self.chroot else bool(shutil.which(linker))
            if have:
                self.linker_flag = f"-fuse-ld={linker}"
                print(f"      Linker: {linker}")
                return
        print("      Linker: default (mold and lld are not installed)")

    def chroot_path(self, path: Path) -> str:
        """Map a host path under pkg_work to its path inside the chroot."""
        rel = Path(path).resolve().relative_to(self.pkg_work.resolve())
        return "/build" + ("/" + str(rel) if str(rel) != "." else "")

    def hold_chroot_lock(self):
        """Hold the per-sysroot lock for the whole package-changing lifecycle."""
        if not self.chroot:
            return contextlib.nullcontext()
        root = Path(self.chroot.root)
        lock = getattr(self, "_chroot_lock", None)
        expected = root.parent / f".{root.name}.lock"
        if lock is None or lock.path != expected:
            lock = ChrootLock(root)
            self._chroot_lock = lock
        return lock.hold()

    def chroot_journal_path(self) -> Path | None:
        return (self.chroot.root / ".ryzen-build-deps.json") if self.chroot else None

    def chroot_backup_dir(self) -> Path | None:
        return (self.chroot.root / ".ryzen-build-deps-debs") if self.chroot else None

    def backup_chroot_packages(self, names: list[str]) -> None:
        """Save .deb files for installed packages before apt changes them."""
        if not self.chroot or not names:
            return
        dir_path = self.chroot_backup_dir()
        dir_path.mkdir(parents=True, exist_ok=True)
        path = self.chroot_journal_path()
        data = json.loads(path.read_text(encoding="utf-8")) if path and path.exists() else {"added": [], "changed": {}}
        backups = data.setdefault("backups", {})
        missing = [name for name in sorted(set(names)) if name not in backups]
        if not missing:
            return
        if not self.chroot.has_tool("dpkg-repack"):
            raise RuntimeError(
                "The clean chroot needs dpkg-repack to save packages before an upgrade. "
                "Recreate the chroot or install dpkg-repack in it."
            )
        inside = "/" + dir_path.relative_to(self.chroot.root).as_posix()
        for name in missing:
            before = set(dir_path.iterdir())
            rc, out, err = self.chroot.run(
                ["sh", "-c", f"cd {shlex.quote(inside)} && dpkg-repack {shlex.quote(name)}"],
                preload=self.chroot.use_preload,
            )
            created = [p for p in set(dir_path.iterdir()) - before if p.suffix == ".deb"]
            if rc != 0 or len(created) != 1:
                raise RuntimeError(
                    f"Could not back up chroot package {name} before install:\n" + tail(err or out, 1500)
                )
            backups[name] = created[0].name
            self.write_chroot_journal(data)

    def write_chroot_journal(self, data: dict) -> None:
        path = self.chroot_journal_path()
        if path is None:
            return
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
        )
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(self.redacted_json(data))
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)

    def save_chroot_baseline(self) -> dict[str, str] | None:
        """Save installed package versions before apt-get satisfy.

        A failed or interrupted install can then be undone on the next run.
        """
        path = self.chroot_journal_path()
        if path is None:
            return None
        data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"added": [], "changed": {}}
        if "baseline" not in data:
            data["baseline"] = self.chroot.package_versions()
            data.setdefault("added", [])
            data.setdefault("changed", {})
            self.write_chroot_journal(data)
        return data["baseline"]

    def update_chroot_journal(self, added: list[str], changed: dict[str, str]) -> None:
        """Record packages installed for this run so they can be removed later."""
        path = self.chroot_journal_path()
        if path is None or (not added and not changed):
            return
        data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"added": [], "changed": {}}
        data["added"] = sorted(set(data.get("added", [])) | set(added))
        for name, version in changed.items():
            data.setdefault("changed", {}).setdefault(name, version)
        self.write_chroot_journal(data)

    def download_missing_chroot_packages(self, changed: dict[str, str], backups: dict[str, Path],
                                         dir_path: Path, data: dict) -> bool:
        """Fetch old .deb files for changed packages that have no saved backup."""
        missing = [name for name in sorted(changed) if name not in backups]
        if not missing:
            return False
        print(f"      APT could not restore the old version; fetching from Launchpad: {' '.join(missing)}")
        failed = []
        fetched = False
        for name in missing:
            try:
                deb = self.chroot.download_old_deb(name, changed[name], dir_path)
            except OSError as exc:
                failed.append(f"{name}={changed[name]} ({exc})")
                continue
            if deb is None:
                failed.append(f"{name}={changed[name]}")
                continue
            backups[name] = deb
            data.setdefault("backups", {})[name] = deb.name
            fetched = True
        if fetched:
            self.write_chroot_journal(data)
        if failed:
            raise RuntimeError(
                "Could not download old package versions from Launchpad: " + ", ".join(failed)
            )
        return True

    def cleanup_chroot_packages(self) -> bool:
        """Remove Build-Depends installed by this or an interrupted run.

        Return False when cleanup failed and the journal was kept.
        """
        with self.hold_chroot_lock():
            return self._cleanup_chroot_packages()

    def _cleanup_chroot_packages(self) -> bool:
        if not self.chroot or not self.chroot.exists():
            return True
        path = self.chroot_journal_path()
        dir_path = self.chroot_backup_dir()
        if path is None:
            return True
        if not path.exists():
            if dir_path is not None and dir_path.exists():
                shutil.rmtree(dir_path, ignore_errors=True)
            return True
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            # A killed apt/dpkg run can leave packages unpacked but not configured.
            self.chroot.repair_dpkg()
            added = set(data.get("added", []))
            changed = dict(data.get("changed", {}))
            baseline = data.get("baseline")
            if baseline:
                # A failed install may not have recorded its packages yet.
                # Compare with the saved baseline to find them all.
                current = self.chroot.package_versions()
                added |= set(current) - set(baseline)
                for name, version in baseline.items():
                    if version and current.get(name) != version:
                        changed.setdefault(name, version)
            backups = {}
            backup_map = data.get("backups") or {}
            if not isinstance(backup_map, dict):
                raise ValueError("journal backups is not an object")
            if dir_path is not None:
                backup_root = dir_path.resolve()
                for name, fname in backup_map.items():
                    if not isinstance(fname, str) or Path(fname).name != fname:
                        print(f"      Ignoring bad backup file name in journal: {fname!r}")
                        continue
                    deb = dir_path / fname
                    try:
                        if deb.is_file() and deb.resolve().parent == backup_root:
                            backups[name] = deb
                    except OSError:
                        continue
            added_list = sorted(added)
            if added_list:
                print(f"      Removing Build-Depends from the chroot: {' '.join(added_list)}")
                self.chroot.remove_packages(added_list)
            if changed:
                print(f"      Restoring chroot packages: {' '.join(changed)}")
                try:
                    self.chroot.restore_packages(changed, backups)
                except RuntimeError:
                    if not self.download_missing_chroot_packages(changed, backups, dir_path, data):
                        raise
                    self.chroot.restore_packages(changed, backups)
        except (RuntimeError, OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            print(f"      Could not clean the chroot: {exc}")
            return False
        path.unlink(missing_ok=True)
        if dir_path is not None:
            shutil.rmtree(dir_path, ignore_errors=True)
        return True

    def install_build_deps(self) -> None:
        """Check Build-Depends in the clean chroot and install what is missing."""
        with self.hold_chroot_lock():
            self._install_build_deps()

    def _install_build_deps(self) -> None:
        if not self.chroot:
            return
        rc, out, err = self.chroot.run(
            ["dpkg-checkbuilddeps"], env=self.clean_env(), cwd=self.pkg_dir, bind=self.pkg_work
        )
        if rc == 0:
            print("      Build-Depends: all met in the clean chroot.")
            self.state["stages"]["build_deps"] = {"ok": True, "installed": []}
            return
        # dpkg 1.22 on noble prints "Unmet", newer dpkg prints "unmet".
        match = re.search(r"Unmet build dependencies:\s*(.+)", out + "\n" + err, re.IGNORECASE)
        if not match:
            raise RuntimeError("dpkg-checkbuilddeps failed in the chroot:\n" + tail(err or out, 1500))
        specs = parse_dep_specs(match.group(1))
        print(f"      Installing Build-Depends in the chroot: {' '.join(specs)}")
        before = self.save_chroot_baseline() or {}
        self.chroot.apt_update()
        changes = self.chroot.satisfy_changes(specs)
        old_versions = {name: before[name] for name in changes if name in before}
        if old_versions:
            available = self.chroot.available_versions(sorted(old_versions))
            missing = [
                f"{name}={version}" for name, version in sorted(old_versions.items())
                if version not in available.get(name, set())
            ]
            if missing:
                self.cleanup_chroot_packages()
                raise RuntimeError(
                    "Refusing to install Build-Depends: these installed package versions are not "
                    "in the APT repositories: " + ", ".join(missing)
                    + ". Cleanup could not restore them after an upgrade. Recreate the chroot or "
                    "make those versions available in its repositories."
                )
        self.backup_chroot_packages(changes)
        self.chroot.apt_satisfy(specs, update=False)
        after = self.chroot.package_versions()
        added = sorted(set(after) - set(before))
        changed = {
            name: before[name]
            for name in sorted(set(before) & set(after))
            if before[name] != after[name]
        }
        self.update_chroot_journal(added, changed)
        rc, out, err = self.chroot.run(
            ["dpkg-checkbuilddeps"], env=self.clean_env(), cwd=self.pkg_dir, bind=self.pkg_work
        )
        if rc != 0:
            raise RuntimeError("Build-Depends are still not met in the chroot:\n" + tail(err or out, 1500))
        self.state["stages"]["build_deps"] = {"ok": True, "installed": specs, "packages": added}

    # --- stage 1: fetch ----------------------------------------------------
    def _reset_pkg_work(self) -> None:
        if self.pkg_work.exists():
            shutil.rmtree(self.pkg_work)
        self.pkg_work.mkdir(parents=True)

    def _find_source_dir(self) -> Path:
        found = [
            d for d in self.pkg_work.iterdir()
            if d.is_dir() and (d / "debian" / "control").is_file()
        ]
        if not found:
            raise RuntimeError(f"No source directory with debian/control in {self.pkg_work}")
        return found[0]

    def _local_source_dir(self, path: Path) -> Path:
        source = path.resolve()
        if not source.is_dir():
            raise RuntimeError(f"--source-dir is not a directory: {source}")
        if not (source / "debian" / "control").is_file():
            candidates = [
                d for d in sorted(source.iterdir())
                if d.is_dir() and (d / "debian" / "control").is_file()
            ]
            if len(candidates) == 1:
                source = candidates[0].resolve()
            else:
                raise RuntimeError(f"--source-dir has no debian/control: {source}")
        control = (source / "debian" / "control").read_text(encoding="utf-8", errors="replace")
        match = re.search(r"^Source:\s*(\S+)", control, re.M)
        name = match.group(1) if match else ""
        if not name:
            changelog = source / "debian" / "changelog"
            if changelog.is_file():
                first = changelog.read_text(encoding="utf-8", errors="replace").splitlines()[0]
                match = re.match(r"^(\S+) \(", first)
                name = match.group(1) if match else ""
        if not name:
            raise RuntimeError(f"Cannot find the source package name in {source / 'debian' / 'control'}")
        if name != self.pkg:
            raise RuntimeError(
                f"--source-dir {source} is source package {name}, not {self.pkg}. "
                "Pass the same name to --package."
            )
        if (source == self.work or self.work in source.parents
                or source == self.pkg_work or self.pkg_work in source.parents):
            raise RuntimeError("--source-dir must be outside the work directory")
        return source

    def _fetch_local_source(self, path: Path) -> None:
        source = self._local_source_dir(path)
        self._reset_pkg_work()
        dest = self.pkg_work / source.name
        shutil.copytree(source, dest, symlinks=True)
        self.pkg_dir = dest
        self.state["stages"]["fetch"] = {
            "dir": str(self.pkg_dir), "method": "local", "source": str(source),
        }
        print(f"      Source: {self.pkg_dir} (local: {source})")
        print(f"      Host: {self.host}")

    def _fetch_with_temp_apt_list(self) -> None:
        series = self.series
        if not series:
            raise RuntimeError(
                "Cannot detect the host release codename for a temporary APT source list. "
                "Use --source-dir DIR with a local source tree."
            )
        with tempfile.TemporaryDirectory(prefix="ryzen-apt-source-") as tmp_name:
            tmp = Path(tmp_name)
            lists = tmp / "lists"
            cache = tmp / "cache"
            (lists / "partial").mkdir(parents=True)
            (cache / "archives" / "partial").mkdir(parents=True)
            sources = tmp / "sources.list"
            sources.write_text(temporary_apt_source_list(series, self.args.mirror), encoding="utf-8")
            opts = [
                "-o", f"Dir::Etc::sourcelist={sources}",
                "-o", "Dir::Etc::sourceparts=-",
                "-o", f"Dir::State::lists={lists}",
                "-o", f"Dir::Cache={cache}",
                "-o", "APT::Get::List-Cleanup=0",
                "-o", "Acquire::Languages=none",
            ]
            rc, out, err = run(["apt-get", *opts, "update"], cwd=tmp)
            self.write_redacted_text(self.pkg_work / "apt-source-update.log", out + "\n" + err)
            if rc != 0:
                raise RuntimeError("temporary apt-get update failed:\n" + tail(err or out, 1200))
            rc, out, err = run(["apt-get", *opts, "source", self.pkg], cwd=self.pkg_work)
            self.write_redacted_text(self.pkg_work / "apt-source.log", out + "\n" + err)
            if rc != 0:
                raise RuntimeError("temporary apt-get source failed:\n" + tail(err or out, 1200))
        self.pkg_dir = self._find_source_dir()
        self.state["stages"]["fetch"] = {
            "dir": str(self.pkg_dir), "method": "apt-temp-sources",
            "series": series, "mirror": self.args.mirror,
        }
        print(f"      Source: {self.pkg_dir} (temporary APT source list)")
        print(f"      Host: {self.host}")

    def fetch_source(self) -> None:
        print(f"[1/7] Fetching source for {self.pkg}...")
        if self.args.source_dir:
            self._fetch_local_source(Path(self.args.source_dir))
            return
        self._reset_pkg_work()
        rc, out, err = run(["apt-get", "source", self.pkg], cwd=self.pkg_work)
        if rc == 0:
            self.pkg_dir = self._find_source_dir()
            self.state["stages"]["fetch"] = {"dir": str(self.pkg_dir), "method": "apt"}
            print(f"      Source: {self.pkg_dir}")
            print(f"      Host: {self.host}")
            return
        first_error = tail(err or out, 800)
        print("      apt-get source failed. Retrying with a temporary APT source list...")
        self._reset_pkg_work()
        try:
            self._fetch_with_temp_apt_list()
        except RuntimeError as exc:
            raise RuntimeError(
                f"Could not fetch source for {self.pkg}.\n"
                f"Normal apt-get source failed:\n{first_error}\n"
                f"Temporary APT source list failed:\n{tail(str(exc), 1200)}\n"
                "Use --source-dir DIR with a local unpacked source tree, or pass --mirror URL."
            ) from exc

    # --- stage 2: plan -----------------------------------------------------
    def read_deb_file(self, name: str, size: int) -> str:
        path = self.pkg_dir / "debian" / name
        return tail(path.read_text(errors="replace"), size) if path.is_file() else ""

    def make_plan(self) -> None:
        print("[2/7] Making the optimization plan...")
        if self.args.default_flags:
            print("      Using the default flags (--default-flags).")
        elif not self.llm.available():
            raise RuntimeError("LLM_API_KEY is not set. Set it, or run with --default-flags.")
        else:
            prompt = f"""Package: {self.pkg}
Target CPU: AMD Ryzen, -march={self.arch} ({ARCHES[self.arch]})
Build host: {self.host}

debian/changelog (top):
{self.read_deb_file("changelog", 1500)}

debian/control:
{self.read_deb_file("control", 3000)}

debian/rules:
{self.read_deb_file("rules", 4000)}

Return one JSON object with exactly these keys:
  "extra_cflags": extra C/C++ flags that are safe for this package (string)
  "extra_ldflags": extra linker flags (string)
  "rustflags": extra Rust flags without -C target-cpu (string)
  "use_pgo": true only for runtimes or interpreters where profile-guided optimization pays off (boolean)
  "notes": short reason (string)
Rules: do not add -ffast-math, -Ofast, or flags that remove hardening. Use no quotes or shell characters. Reply with JSON only."""
            try:
                raw = self.llm.chat(
                    "You are a senior Debian package maintainer and compiler engineer.", prompt
                )
                data = json.loads(strip_fences(raw))
                if not isinstance(data, dict):
                    raise RuntimeError("LLM plan is not a JSON object")
                self.plan = {
                    "extra_cflags": sanitize_flags(data.get("extra_cflags", ""), "extra_cflags"),
                    "extra_ldflags": sanitize_flags(data.get("extra_ldflags", ""), "extra_ldflags"),
                    "rustflags": sanitize_flags(data.get("rustflags", ""), "rustflags"),
                    "use_pgo": bool(data.get("use_pgo", False)),
                    "notes": self.redact(str(data.get("notes", ""))[:500]),
                }
            except (RuntimeError, ValueError) as exc:
                print(f"      LLM plan failed ({self.redact(str(exc))}). Using the default flags.")
        print(f"      CFLAGS += {self.plan['extra_cflags']}")
        print(f"      LDFLAGS += {self.plan['extra_ldflags']}")
        print(f"      Note: {self.plan['notes']}")
        if self.plan["use_pgo"] and not self.args.pgo_workload:
            print("      The plan suggests PGO. Add --pgo-workload CMD to use it.")
        self.state["stages"]["plan"] = self.plan
        (self.pkg_work / "plan.json").write_text(self.redacted_json(self.plan), encoding="utf-8")
        self.detect_linker()

    # --- stage 3: CVEs -----------------------------------------------------
    def source_version(self) -> str | None:
        try:
            first = (self.pkg_dir / "debian" / "changelog").read_text(errors="replace").splitlines()[0]
            match = re.match(r"^\S+ \(([^)]+)\)", first)
            if match:
                return match.group(1)
        except (OSError, IndexError):
            pass
        return None

    def check_cves(self) -> None:
        print("[3/7] Fetching official security patches for open CVEs...")
        version = self.source_version()
        self.state["stages"]["cves_version"] = version
        if version is None:
            print("      CVE stage skipped: could not read the source version from debian/changelog.")
            self.state["stages"]["cves"] = []
            self.state["stages"]["cve_gate"] = {"applied": []}
            self.state["cve_patched"] = False
            self.save_state()
            return
        runner = None
        if self.chroot:
            def runner(cmd, text):
                # Dry-run and apply with a read-only root and only the source
                # tree (bound at /build) writable.
                return self.chroot.run(
                    cmd, env=self.clean_env(), cwd=self.pkg_dir,
                    bind=self.pkg_dir, readonly=True, stdin_text=text,
                )
        local = []
        if self.args.cve_patch_dir:
            print(f"      Applying local patches from {self.args.cve_patch_dir}...")
            local = cve_patch.apply_patch_dir(self.pkg_dir, Path(self.args.cve_patch_dir), runner=runner)
            for name, ok, msg in local:
                print(f"      {'applied' if ok else 'SKIPPED'} {name}: {msg}")
            self.state["stages"]["local_cve_patches"] = [
                {"name": n, "applied": ok, "message": m} for n, ok, m in local
            ]
        try:
            results = cve_patch.auto_patch(
                self.pkg_dir, self.pkg, version, self.series, self.work / "cve-cache",
                say=lambda line: print(f"      {line}"), runner=runner,
            )
        except OSError as exc:
            print(f"      CVE stage skipped: {exc}")
            results = []
        for item in results:
            if item["status"] == "applied":
                print(f"      {item['cve']}: applied patch from {item['source']}")
            elif item["status"] == "already-applied":
                print(f"      {item['cve']}: already fixed in the source tree ({item['source']})")
            elif item["status"] == "partial":
                print(
                    f"      {item['cve']}: only some official patches from {item['source']} "
                    "applied; review by hand"
                )
            elif item["status"] == "conflict":
                print(f"      {item['cve']}: official patch does not apply cleanly to {version}; skipped")
            else:
                fixed = item["fixed_version"]
                hint = f"fixed in {fixed}" if fixed else "no fixed version yet"
                print(f"      {item['cve']}: no official patch found ({hint})")
        self.state["stages"]["cves"] = [
            {k: item[k] for k in ("cve", "status", "source", "patches", "fixed_version")}
            for item in results
        ]
        official_applied = [
            item["cve"] for item in results if item["status"] in ("applied", "partial")
        ]
        local_applied = [name for name, ok, _ in local if ok]
        applied = official_applied + local_applied
        self.state["cve_patched"] = bool(applied)
        self.state["stages"]["cve_gate"] = {"applied": applied}
        if applied:
            print(f"      CVE PATCHES APPLIED: {', '.join(applied)}")
            print(
                "      This build is patched, not clean. It counts as a success only when "
                "the test suite passes on this tree."
            )
        else:
            print("      No CVE patch applied to the source tree.")
        self.save_state()

    # --- stage 4: build ----------------------------------------------------
    def builder_tool(self) -> str:
        """Choose the build command. Auto uses sbuild on the host when installed."""
        choice = getattr(self.args, "builder", "auto")
        if choice == "dpkg":
            return "dpkg-buildpackage"
        if choice == "sbuild":
            if getattr(self, "chroot", None) is not None:
                raise RuntimeError(
                    "--builder sbuild requires --sandbox host. The managed chroot "
                    "uses dpkg-buildpackage."
                )
            return "sbuild"
        if getattr(self, "chroot", None) is None and shutil.which("sbuild"):
            return "sbuild"
        return "dpkg-buildpackage"

    @staticmethod
    def sbuild_config_text(env: dict[str, str]) -> str:
        """Write an sbuild config that passes the tuned build variables."""
        keys = (
            "DEB_CFLAGS_APPEND", "DEB_CXXFLAGS_APPEND", "DEB_FFLAGS_APPEND",
            "DEB_LDFLAGS_APPEND", "RUSTFLAGS", "DEB_BUILD_OPTIONS", "DEB_BUILD_PROFILES",
            "CC", "CXX", "SOURCE_DATE_EPOCH",
        )
        lines = [
            "$run_lintian = 0;",
            "$run_autopkgtest = 0;",
            "$build_environment = {",
        ]
        for key in keys:
            if key not in env:
                continue
            value = str(env[key]).replace("\\", "\\\\").replace("'", "\\'")
            lines.append(f"    '{key}' => '{value}',")
        lines.append("};")
        return "\n".join(lines) + "\n"

    def sbuild_chroot_tarball(self) -> Path | None:
        """Find the sbuild unshare chroot tarball for the current release and arch."""
        dist = getattr(self, "series", None)
        if not dist:
            return None
        arch = host_deb_arch()
        cache = Path(os.environ.get("HOME") or Path.home()) / ".cache" / "sbuild"
        bases = (f"{dist}-{arch}-sbuild", f"{dist}-sbuild", f"{dist}-{arch}", dist)
        suffixes = (
            ".tar", ".tar.gz", ".tgz", ".tar.xz", ".txz",
            ".tar.bz2", ".tbz", ".tar.zst", ".tar.lz", ".tlz",
        )
        for base in bases:
            for suffix in suffixes:
                candidate = cache / f"{base}{suffix}"
                if candidate.is_file():
                    return candidate
        return None

    def require_sbuild_chroot_tarball(self) -> Path | None:
        """Stop early when the sbuild unshare chroot tarball is missing."""
        tarball = self.sbuild_chroot_tarball()
        if tarball is not None or not getattr(self, "series", None):
            return tarball
        dist = self.series
        arch = host_deb_arch()
        cache = Path(os.environ.get("HOME") or Path.home()) / ".cache" / "sbuild"
        target = cache / f"{dist}-{arch}.tar.gz"
        raise RuntimeError(
            f"Missing sbuild unshare chroot tarball for {dist}-{arch} in {cache}. "
            f"Expected {dist}-{arch}, {dist}-{arch}-sbuild, {dist}, or {dist}-sbuild "
            "with a .tar, .tar.gz, .tar.xz, or .tar.zst suffix. "
            "Create it with: sudo mmdebstrap --variant=buildd "
            "--components=main,universe --include=gcc,make,ccache,dpkg-dev "
            f"--skip=output/dev {dist} {shlex.quote(str(target))} "
            "https://archive.ubuntu.com/ubuntu. Or use --builder dpkg."
        )

    def build_command(self, env: dict[str, str]) -> tuple[list[str], dict[str, str]]:
        tool = self.builder_tool()
        if tool == "sbuild":
            exe = shutil.which("sbuild")
            if not exe:
                raise RuntimeError(
                    "sbuild was requested with --builder sbuild, but it is not installed. "
                    "Install sbuild, or use --builder dpkg."
                )
            self.require_sbuild_chroot_tarball()
            config = self.pkg_work / "sbuild.conf"
            self.write_redacted_text(config, self.sbuild_config_text(env))
            cmd = [exe, "--batch", "--chroot-mode=unshare"]
            if self.series:
                cmd += ["--dist", self.series]
            cmd += ["--arch", host_deb_arch(), "--no-clean-source"]
            run_env = {
                "PATH": os.environ.get("PATH", self.system_path()),
                "HOME": os.environ.get("HOME", "/root"),
                "LANG": "C.UTF-8",
                "SBUILD_CONFIG": str(config),
            }
            return cmd, run_env
        return ["dpkg-buildpackage", "-us", "-uc", "-b"], env

    def build(self, env: dict[str, str], attempt: int) -> tuple[bool, str]:
        log = self.pkg_work / f"build-{attempt}.log"
        cmd, cmd_env = self.build_command(env)
        if cmd[0] == "dpkg-buildpackage" and getattr(self, "chroot", None):
            rc, out, err = self.chroot.run(
                cmd, env=cmd_env, cwd=self.pkg_dir, bind=self.pkg_work, readonly=True,
            )
        else:
            rc, out, err = run(cmd, cwd=self.pkg_dir, env=cmd_env)
        self.write_redacted_text(log, out + "\n" + err)
        if rc != 0:
            print(f"      Build log: {log}")
        else:
            self.success_log = log
        return rc == 0, out + "\n" + err

    def valid_diff(self, diff: str, pkg_dir: Path | None = None) -> str | None:
        return cve_patch.valid_diff(diff, pkg_dir)

    def repair(self, attempt: int, build_output: str) -> bool:
        if not self.llm.available():
            print("      LLM_API_KEY is not set. Cannot repair the build.")
            return False
        prompt = f"""The package `{self.pkg}` failed to build with GCC 15 / LLVM 22 / Rust 1.97 on {self.host}.
Extra compiler flags: {self.plan['extra_cflags']}
Linker flags: {self.linker_flag} {self.plan['extra_ldflags']}
Build options: DEB_BUILD_OPTIONS={self.build_env()['DEB_BUILD_OPTIONS']}

Last part of the build output:
{tail(build_output, 6000)}

Return one unified diff (usable with `patch -p1` from the source root) that fixes the error.
Prefer a small change to the source or to debian/rules. Do not touch debian/changelog.
Reply with the diff only."""
        try:
            diff = strip_fences(
                self.llm.chat(
                    "You are an expert C/C++/Rust/Fortran systems programmer who fixes Debian build failures.",
                    prompt,
                )
            )
        except RuntimeError as exc:
            print(f"      LLM repair call failed: {self.redact(str(exc))}")
            return False
        problem = self.valid_diff(diff, self.pkg_dir)
        if problem:
            print(f"      Rejected the LLM diff: {problem}")
            return False
        if not self.args.unattended:
            print(f"      LLM repair patch for build attempt {attempt}:")
            print("      " + "-" * 62)
            for line in diff.splitlines():
                print("      " + line)
            print("      " + "-" * 62)
            try:
                answer = input("      Apply this patch? [y/N] ")
            except EOFError:
                answer = ""
                print()
            if answer.strip().lower() not in ("y", "yes"):
                print(
                    "      Repair patch not applied. Rerun with --unattended to apply LLM "
                    "patches without asking."
                )
                return False
        else:
            print(f"      --unattended: applying LLM repair patch for attempt {attempt}.")
        patch_file = self.pkg_work / f"ai_fix_{attempt}.patch"
        self.write_redacted_text(patch_file, diff + "\n")
        patch_cmd = ["patch", "-p1", "--forward", "--batch"]

        def apply_patch(extra: list[str]):
            if self.chroot:
                # Apply inside the sandbox. The root filesystem is read-only and
                # only the source tree (bound at /build) is writable.
                return self.chroot.run(
                    patch_cmd + extra, env=self.clean_env(), cwd=self.pkg_dir,
                    bind=self.pkg_dir, readonly=True, stdin_text=diff + "\n",
                )
            return run(patch_cmd + extra, cwd=self.pkg_dir, stdin_text=diff + "\n")

        # Dry-run first so a failed patch leaves the source tree untouched.
        rc, out, err = apply_patch(["--dry-run"])
        if rc == 0:
            rc, out, err = apply_patch([])
        if rc != 0:
            print(f"      Patch did not apply: {tail(err or out, 500)}")
            print(f"      Check the patch by hand: {patch_file}")
            return False
        print(f"      Applied repair patch {patch_file.name}. Review it before you keep it.")
        return True

    def build_with_repair(self) -> None:
        print(f"[4/7] Building with -march={self.arch}...")
        self.install_build_deps()
        env = self.build_env()
        attempts = 1 + max(0, self.args.max_retries)
        for attempt in range(1, attempts + 1):
            print(f"      Build attempt {attempt}/{attempts}...")
            ok, output = self.build(env, attempt)
            if ok:
                print(f"      Build passed ({self.builder_tool()}).")
                self.state["stages"]["build"] = {
                    "ok": True, "attempts": attempt, "builder": self.builder_tool(),
                }
                return
            print("      Build failed.")
            if attempt == attempts or not self.repair(attempt, output):
                self.state["stages"]["build"] = {"ok": False, "attempts": attempt}
                self.save_state()
                raise RuntimeError("Build failed. See the log files in " + str(self.pkg_work))

    def clean_tree(self) -> None:
        if self.chroot:
            self.chroot.run(["fakeroot", "debian/rules", "clean"], env=self.clean_env(), cwd=self.pkg_dir, bind=self.pkg_work, readonly=True)
            return
        cmd = ["fakeroot", "debian/rules", "clean"] if shutil.which("fakeroot") else ["debian/rules", "clean"]
        run(cmd, cwd=self.pkg_dir, env=clean_host_env())

    def extract_debs(self, out_dir: Path) -> Path:
        """Extract all built .deb files into out_dir and return out_dir."""
        debs = sorted(self.pkg_work.glob("*.deb"))
        if not debs:
            raise RuntimeError(f"No .deb files found in {self.pkg_work}")
        if out_dir.exists():
            shutil.rmtree(out_dir)
        out_dir.mkdir(parents=True)
        for deb in debs:
            rc, out, err = run(["dpkg-deb", "-x", deb, out_dir], cwd=self.pkg_work)
            if rc != 0:
                raise RuntimeError(f"dpkg-deb -x failed for {deb.name}: {tail(err or out, 500)}")
        return out_dir

    def build_pgo(self) -> None:
        """Two-pass PGO. Fall back to a normal build on any problem."""
        self.install_build_deps()
        profile_dir = self.pkg_work / "pgo-data"
        profile_dir.mkdir(exist_ok=True)
        pdir = self.chroot_path(profile_dir) if self.chroot else str(profile_dir)
        gen = f"-fprofile-generate={pdir}"
        print(f"[4/7] PGO pass 1 (generate profiles), -march={self.arch}...")
        ok, _ = self.build(self.build_env(gen, gen), 1)
        if ok:
            try:
                bins = self.extract_debs(self.pkg_work / "pgo-extracted")
                print(f"      Running workload: {self.args.pgo_workload}")
                if self.chroot:
                    env = self.clean_env()
                    env["PATH"] = "/build/pgo-extracted/usr/bin:/build/pgo-extracted/bin:" + env["PATH"]
                    rc, out, err = self.chroot.run(
                        ["/bin/sh", "-c", self.args.pgo_workload], env=env, cwd=self.pkg_dir,
                        bind=self.pkg_work, readonly=True,
                    )
                else:
                    env = clean_host_env()
                    env["PATH"] = f"{bins / 'usr' / 'bin'}:{bins / 'bin'}:{self.system_path()}"
                    rc, out, err = run(["/bin/sh", "-c", self.args.pgo_workload], cwd=self.pkg_dir, env=env)
                self.write_redacted_text(self.pkg_work / "pgo-workload.log", out + "\n" + err)
                ok = rc == 0
                if not ok:
                    print(f"      Workload failed. See {self.pkg_work / 'pgo-workload.log'}")
            except RuntimeError as exc:
                print(f"      {exc}")
                ok = False
        if ok:
            self.clean_tree()
            # Configure tests (conftest) run again in pass 2 and reuse pass-1
            # profile files that do not match their source. GCC makes that a
            # hard error by default, so make a mismatch a warning.
            use = f"-fprofile-use={pdir} -fprofile-correction -Wno-error=coverage-mismatch"
            print("[4/7] PGO pass 2 (use profiles)...")
            ok, _ = self.build(self.build_env(use, use), 2)
        if ok:
            print("      PGO build passed.")
            self.state["stages"]["build"] = {
                "ok": True, "pgo": True, "builder": self.builder_tool(),
            }
            return
        print("      PGO failed. Falling back to a normal build.")
        self.clean_tree()
        self.build_with_repair()

    # --- stage 5: tests ------------------------------------------------------
    @staticmethod
    def makefile_targets(path: Path) -> set[str]:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return set()
        return set(re.findall(r"^([A-Za-z0-9_.-]+)[ \t]*:(?!=)", text, re.M))

    def detect_test_suite(self) -> tuple[list[str], Path] | None:
        """Find an in-tree test hook in the source tree or a dh build dir (obj-*)."""
        dirs = [self.pkg_dir] + [
            d for d in sorted(self.pkg_dir.iterdir()) if d.is_dir() and d.name.startswith("obj-")
        ]
        for directory in dirs:
            targets = self.makefile_targets(directory / "Makefile")
            if "check" in targets:
                return ["make", "check"], directory
            if "test" in targets:
                return ["make", "test"], directory
            if (directory / "CTestTestfile.cmake").is_file():
                return ["ctest", "--output-on-failure"], directory
            if (directory / "meson-info" / "intro-tests.json").is_file():
                return ["meson", "test", "--print-errorlogs"], directory
        return None

    @staticmethod
    def tests_ran(output: str) -> bool:
        """True when the test output has a result line from a test runner."""
        return any(TEST_EVIDENCE_RE.search(line) for line in output.splitlines())

    @staticmethod
    def test_run_result(rc: int, output: str, check_runner: bool) -> tuple[bool, str]:
        """Judge one test run. Return (passed, reason)."""
        if rc != 0:
            return False, f"exit code {rc}"
        if check_runner and not TEST_RUNNER_RE.search(output):
            return False, "no test suite found"
        if not DebianOptimizerAgent.tests_ran(output):
            return False, "no test output"
        return True, "tests ran"

    def run_tests(self) -> None:
        print("[5/7] Running the package's test suite on the tuned build...")
        test_key = None
        if self._build_cache_key:
            test_key = self.tests_cache_key(self._build_cache_key)
            if self.restore_test_cache(self._build_cache_key, test_key):
                return
            if not self.state.get("stages", {}).get("build_deps", {}).get("ok"):
                self.install_build_deps()
        if self.args.test_cmd:
            cmd, cwd = shlex.split(self.args.test_cmd), self.pkg_dir
            check_output = False
        else:
            detected = self.detect_test_suite()
            if detected is not None:
                (cmd, cwd), check_output = detected, False
            else:
                # No in-tree hook (for example an override_dh_auto_test). Run
                # dh_auto_test in the built tree. It prints the test command it runs
                # (for example "make -j2 check"), so check that a runner was found.
                cmd, cwd, check_output = ["dh_auto_test"], self.pkg_dir, True
        print(f"      Command: {' '.join(shlex.quote(c) for c in cmd)}  in {cwd}")
        env = self.clean_env() if self.chroot else clean_host_env()
        env["DEB_BUILD_OPTIONS"] = self.build_env()["DEB_BUILD_OPTIONS"].replace(" nocheck", "").strip()
        runs: list[dict] = []
        passed = False
        for attempt in (1, 2):
            if attempt == 2:
                print("      Tests failed on the first run. Rerunning once to check for a flaky test...")
            log = self.pkg_work / ("tests.log" if attempt == 1 else "tests-rerun.log")
            if self.chroot:
                rc, out, err = self.chroot.run(cmd, env=env, cwd=cwd, bind=self.pkg_work, readonly=True)
            else:
                rc, out, err = run(cmd, cwd=cwd, env=env)
            output = out + "\n" + err
            self.write_redacted_text(log, output)
            passed, reason = self.test_run_result(rc, output, check_output)
            runs.append({
                "attempt": attempt,
                "ok": passed,
                "reason": reason,
                "exit_code": rc,
                "log": str(log),
            })
            if passed:
                print("      Tests passed." if attempt == 1 else "      Tests passed on the rerun (flaky).")
                break
            what = f"FAILED ({reason})" if rc != 0 else f"did not prove that tests ran ({reason})"
            print(f"      Tests {what}. Log: {log}")
        result = {
            "ok": passed,
            "command": cmd,
            "directory": str(cwd),
            "log": runs[-1]["log"],
            "runs": runs,
        }
        if len(runs) > 1:
            result["flaky"] = passed
        self.state["stages"]["tests"] = result
        if passed:
            if test_key and self._build_cache_key:
                self.save_test_cache(self._build_cache_key, test_key, result)
        else:
            self.save_state()

    # --- stage 6: flag check, artifacts ---------------------------
    # --- stage 7: benchmark ----------------------------------------
    def scan_binaries(self, root: Path, arch_re: re.Pattern, max_files: int = 400) -> tuple[int, int]:
        """Count ELF files with switch records, and how many record -march=<arch>."""
        total = hits = checked = 0
        for path in sorted(root.rglob("*")):
            if checked >= max_files:
                break
            if not path.is_file() or path.is_symlink():
                continue
            try:
                with open(path, "rb") as fh:
                    if fh.read(4) != b"\x7fELF":
                        continue
            except OSError:
                continue
            checked += 1
            rc, out, _ = run(["readelf", "-p", ".GCC.command.line", str(path)])
            if rc != 0 or "String dump of section" not in out:
                continue
            total += 1
            if arch_re.search(out):
                hits += 1
        return total, hits

    def arch_pattern(self) -> tuple[re.Pattern, str]:
        """Regex and display text for -march=<arch>.

        For native, GCC records the resolved arch (e.g. znver2), so accept both.
        """
        names = {self.arch}
        if self.arch == "native":
            probe = ["gcc", "-march=native", "-Q", "--help=target"]
            rc, out, _ = self.chroot.run(probe) if self.chroot else run(probe)
            match = re.search(r"^\s*-march=\s+(\S+)", out, re.M)
            if rc == 0 and match:
                names.add(match.group(1))
        pattern = re.compile(r"-march=(?:" + "|".join(sorted(map(re.escape, names))) + r")(?![A-Za-z0-9])")
        label = " or ".join(f"-march={n}" for n in sorted(names))
        return pattern, label

    def check_flags(self) -> None:
        print("[6/7] Checking built .deb files and Ryzen flags...")
        debs = sorted(self.pkg_work.glob("*.deb"))
        self.extract_dir = self.extract_debs(self.pkg_work / "extracted")
        for deb in debs:
            print(f"      {deb.name}")
        self.state["stages"]["artifacts"] = [d.name for d in debs]

        arch_re, flag_label = self.arch_pattern()
        log_text = ""
        if self.success_log and self.success_log.exists():
            log_text = self.success_log.read_text(encoding="utf-8", errors="replace")
        lines = log_text.splitlines()
        log_hits = sum(1 for line in lines if arch_re.search(line))
        compile_lines = [line for line in lines if COMPILE_RE.search(line)]
        compile_with = sum(1 for line in compile_lines if arch_re.search(line))
        bin_total, bin_hits = self.scan_binaries(self.extract_dir, arch_re)

        if bin_hits:
            status = "tuned"
            reason = f"{bin_hits} of {bin_total} binaries with switch records contain {flag_label}"
        elif bin_total:
            status = "not-tuned"
            reason = f"binaries record compiler switches, but none contains {flag_label}"
        elif compile_lines:
            if compile_with:
                status = "tuned"
                reason = f"{compile_with} of {len(compile_lines)} compile commands in the build log contain {flag_label}"
            else:
                status = "not-tuned"
                reason = f"none of the {len(compile_lines)} compile commands in the build log contains {flag_label}"
        elif log_hits:
            status = "tuned"
            reason = f"{log_hits} build log lines contain {flag_label}"
        else:
            status = "unknown"
            reason = "no compiler command lines in the build log and no switch records in the binaries"

        self.state["tuned"] = status == "tuned"
        self.state["stages"]["flags"] = {
            "status": status,
            "arch": self.arch,
            "reason": reason,
            "log_flag_lines": log_hits,
            "log_compile_lines": len(compile_lines),
            "log_compile_with_flag": compile_with,
            "binary_switch_records": bin_total,
            "binary_with_flag": bin_hits,
        }
        label = {"tuned": "TUNED", "not-tuned": "NOT TUNED", "unknown": "NOT VERIFIED"}[status]
        print(f"      Ryzen flags: {label} ({reason})")
        if status == "not-tuned":
            print("      The package ignores DEB_*_APPEND. Check its debian/rules.")
        elif status == "unknown":
            print("      No evidence found. Check the build log and the package's build system.")

    def deb_metadata(self, deb: Path) -> dict[str, str]:
        """Read package name, version, and architecture from a .deb file."""
        rc, out, err = run(["dpkg-deb", "-f", str(deb), "Package", "Version", "Architecture"])
        if rc != 0:
            raise RuntimeError(f"dpkg-deb -f failed for {deb.name}: {tail(err or out, 500)}")
        fields = {}
        for line in out.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                fields[key.strip()] = value.strip()
        return fields

    def provenance_manifest(self) -> dict:
        """Build the provenance manifest for the finished package."""
        stages = self.state.get("stages", {})
        artifacts = []
        for deb in sorted(self.pkg_work.glob("*.deb")):
            meta = self.deb_metadata(deb)
            artifacts.append({
                "filename": deb.name,
                "sha256": sha256_file(deb),
                "size": deb.stat().st_size,
                "package": meta.get("Package"),
                "version": meta.get("Version"),
                "architecture": meta.get("Architecture"),
            })
        if not artifacts:
            raise RuntimeError(f"No .deb files found in {self.pkg_work} for the provenance manifest")

        official_cves = [
            {k: item.get(k) for k in ("cve", "status", "source", "patches", "fixed_version")}
            for item in stages.get("cves", [])
            if isinstance(item, dict) and item.get("status") in ("applied", "partial")
        ]
        local_cves = [
            {"name": item.get("name"), "message": item.get("message")}
            for item in stages.get("local_cve_patches", [])
            if isinstance(item, dict) and item.get("applied")
        ]
        gate = stages.get("cve_gate") or {}
        applied = gate.get("applied")
        if not isinstance(applied, list):
            applied = [item["cve"] for item in official_cves if item.get("cve")]
            applied += [item["name"] for item in local_cves if item.get("name")]

        build_vars = self.build_vars()
        build_stage = stages.get("build") or {}
        build_flags = {
            "arch": self.arch,
            "cflags": build_vars.get("DEB_CFLAGS_APPEND", ""),
            "cxxflags": build_vars.get("DEB_CXXFLAGS_APPEND", ""),
            "fflags": build_vars.get("DEB_FFLAGS_APPEND", ""),
            "ldflags": build_vars.get("DEB_LDFLAGS_APPEND", ""),
            "rustflags": build_vars.get("RUSTFLAGS", ""),
            "deb_build_options": build_vars.get("DEB_BUILD_OPTIONS", ""),
            "linker": self.linker_flag or None,
            "builder": build_stage.get("builder") or self.builder_tool(),
            "plan": dict(self.plan),
            "pgo_build": bool(build_stage.get("pgo")),
            "pgo_workload": getattr(self.args, "pgo_workload", None),
        }
        return {
            "schema": 1,
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "package": self.pkg,
            "source_version": self.source_version(),
            "arch": self.arch,
            "host": self.host,
            "artifacts": artifacts,
            "cve_patches": {
                "applied": applied,
                "official": official_cves,
                "local": local_cves,
            },
            "build_flags": build_flags,
            "benchmark": stages.get("benchmark"),
            "performance_profile": stages.get("pperf"),
            "repository": stages.get("repo"),
        }

    def write_provenance_manifest(self) -> Path:
        path = self.pkg_work / "provenance.json"
        path.write_text(self.redacted_json(self.provenance_manifest()), encoding="utf-8")
        return path

    def find_program(self, program: str, extract_dir: Path | None) -> tuple[str | None, dict[str, str]]:
        """Resolve the program with the stock PATH or with the tuned binaries first."""
        env = clean_host_env()
        if extract_dir is not None:
            prefix = f"{extract_dir / 'usr' / 'bin'}:{extract_dir / 'bin'}"
            env["PATH"] = prefix + ":" + env.get("PATH", self.system_path())
        return shutil.which(program, path=env["PATH"]), env

    @staticmethod
    def program_version(exe: str, env: dict[str, str], cwd: Path) -> tuple[str | None, str]:
        rc, out, err = run([exe, "--version"], cwd=cwd, env=env)
        text = (out or err).strip()
        if rc != 0 or not text:
            return None, f"{Path(exe).name} --version failed (exit code {rc})"
        return text, ""

    def run_pperf(self) -> None:
        """Profile with EECS-NTNU pperf (sampler), or the named perf fallback."""
        cmd = getattr(self.args, "benchmark_cmd", None)
        bench = self.state.get("stages", {}).get("benchmark", {})
        if (not cmd or self.extract_dir is None or not isinstance(bench, dict)
                or bench.get("error") or not bench.get("verdict")):
            return
        choice = getattr(self.args, "profile_tool", "auto")
        if choice == "off":
            print("[profile] Profile skipped: --profile-tool off.")
            self.state["stages"]["pperf"] = {
                "available": False, "requested": "off", "tool": None,
                "fallback": False, "skipped": "profile tool is off",
                "reason": "disabled by --profile-tool off",
            }
            return
        print("[profile] Profiling the tuned benchmark command...")
        sampler = shutil.which("sampler") if choice in ("auto", "sampler") else None
        perf = None
        if choice == "perf" or (choice == "auto" and not sampler):
            perf = shutil.which("perf")
        if sampler:
            tool, exe, fallback = "sampler", sampler, False
            reason = "requested sampler is installed" if choice == "sampler" else "sampler is installed"
        elif perf:
            tool, exe = "perf", perf
            if choice == "perf":
                fallback, reason = False, "requested perf is installed"
            else:
                fallback = True
                reason = "sampler is not installed; using Linux perf fallback"
        else:
            if choice == "sampler":
                skipped, reason = "sampler not installed", "sampler is not installed"
            elif choice == "perf":
                skipped, reason = "perf not installed", "perf is not installed"
            else:
                skipped, reason = "sampler and perf not installed", "sampler and perf are not installed"
            print(f"      {reason}. Skipping the profile.")
            self.state["stages"]["pperf"] = {
                "available": False, "requested": choice, "tool": None,
                "fallback": False, "skipped": skipped, "reason": reason,
            }
            return
        try:
            tokens = shlex.split(cmd)
        except ValueError:
            tokens = cmd.split()
        extract_dir = self.extract_dir
        env = clean_host_env()
        while tokens and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[0]):
            key, value = tokens.pop(0).split("=", 1)
            env[key] = value
        env["PATH"] = f"{extract_dir / 'usr' / 'bin'}:{extract_dir / 'bin'}:" + env.get(
            "PATH", self.system_path()
        )
        profile = None
        if tool == "sampler":
            log = self.pkg_work / "pperf.log"
            profile = self.pkg_work / "pperf.data"
            cmd_args = [exe, "-o", str(profile), "--", *tokens]
        else:
            log = self.pkg_work / "perf.log"
            cmd_args = [
                exe, "stat", "-e", "cycles,instructions,branches,branch-misses",
                "--", *tokens,
            ]
        rc, out, err = run(cmd_args, cwd=self.pkg_work, env=env)
        self.write_redacted_text(log, out + "\n" + err)
        stage = {
            "available": True, "requested": choice, "tool": tool,
            "fallback": fallback, "reason": reason,
            "executable": exe, "command": cmd,
            "ok": rc == 0, "exit_code": rc, "log": str(log),
        }
        if profile is not None:
            stage["data"] = str(profile)
        self.state["stages"]["pperf"] = stage
        if rc == 0:
            print(f"      Profile saved: {log}")
        else:
            print(f"      Profile failed (exit code {rc}). Log: {log}")

    def repository_dir(self) -> Path:
        raw = getattr(self.args, "repo_dir", None)
        return Path(raw).resolve() if raw else self.work / "repo"

    def publish_repository(self) -> None:
        """Publish built .deb files into a local APT repository with reprepro."""
        repo = self.repository_dir()
        debs = sorted(self.pkg_work.glob("*.deb"))
        stage = {"path": str(repo), "debs": [deb.name for deb in debs]}
        print(f"[repo] Publishing packages to {repo} with reprepro...")
        if not debs:
            print("      No .deb files to publish.")
            stage.update(ok=False, error="no .deb files")
            self.state["stages"]["repo"] = stage
            return
        exe = shutil.which("reprepro")
        if not exe:
            print("      reprepro is not installed. Skipping the local repository.")
            stage.update(ok=False, skipped="reprepro not installed")
            self.state["stages"]["repo"] = stage
            return
        codename = self.series or "local"
        conf = repo / "conf"
        conf.mkdir(parents=True, exist_ok=True)
        distributions = conf / "distributions"
        if not distributions.exists():
            architectures = host_deb_arch()
            distributions.write_text(
                "Origin: ryzen-pkg-agent\n"
                "Label: ryzen-pkg-agent\n"
                f"Suite: {codename}\n"
                f"Codename: {codename}\n"
                f"Architectures: {architectures}\n"
                "Components: main\n"
                "Description: Local packages built by ryzen-pkg-agent\n",
                encoding="utf-8",
            )
        logs = []
        ok = True
        for deb in debs:
            rc, out, err = run(
                [exe, "--basedir", str(repo), "includedeb", codename, str(deb)],
                cwd=self.pkg_work,
            )
            logs.append(f"$ reprepro includedeb {codename} {deb.name}\n{out}\n{err}")
            if rc != 0:
                ok = False
        log = self.pkg_work / "reprepro.log"
        self.write_redacted_text(log, "\n".join(logs))
        stage.update(ok=ok, codename=codename, log=str(log))
        self.state["stages"]["repo"] = stage
        if ok:
            print(f"      Repository ready: {repo} (codename {codename})")
        else:
            print(f"      reprepro failed. See {log}")
            print(log.read_text(encoding="utf-8", errors="replace"))

    def benchmark_skip(self, cmd: str, error: str, stock_version: str | None = None,
                       tuned_version: str | None = None) -> None:
        print(f"      Benchmark skipped: {error}.")
        if stock_version and tuned_version and stock_version != tuned_version:
            print("      stock: " + stock_version.splitlines()[0])
            print("      tuned: " + tuned_version.splitlines()[0])
        match = None
        if stock_version and tuned_version:
            match = stock_version == tuned_version
        self.state["stages"]["benchmark"] = {
            "command": cmd,
            "error": error,
            "stock_version": stock_version,
            "tuned_version": tuned_version,
            "versions_match": match,
        }

    def benchmark(self) -> None:
        if self.extract_dir is None:
            self.check_flags()
        extract_dir = self.extract_dir
        cmd = self.args.benchmark_cmd
        if not cmd:
            print("[7/7] No --benchmark-cmd given. Skipping the benchmark.")
            return
        if not shutil.which("hyperfine"):
            print("[7/7] hyperfine is not installed. Skipping the benchmark.")
            return
        print(f"[7/7] Benchmarking: {cmd}")
        try:
            tokens = shlex.split(cmd)
        except ValueError:
            tokens = cmd.split()
        program = next((t for t in tokens if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t)), None)
        if not program:
            self.benchmark_skip(cmd, "no program name in the command")
            return
        stock_exe, stock_env = self.find_program(program, None)
        tuned_exe, tuned_env = self.find_program(program, extract_dir)
        stock_version = tuned_version = None
        if not stock_exe:
            self.benchmark_skip(cmd, f"{program} not found on PATH")
            return
        if not tuned_exe:
            self.benchmark_skip(cmd, f"{program} not found in the extracted package")
            return
        if Path(stock_exe).resolve() == Path(tuned_exe).resolve():
            self.benchmark_skip(cmd, f"both paths resolve to the same binary ({stock_exe})")
            return
        stock_version, err = self.program_version(stock_exe, stock_env, self.pkg_work)
        if err:
            self.benchmark_skip(cmd, "stock " + err)
            return
        tuned_version, err = self.program_version(tuned_exe, tuned_env, self.pkg_work)
        if err:
            self.benchmark_skip(cmd, "tuned " + err, stock_version, None)
            return
        if stock_version != tuned_version:
            self.benchmark_skip(cmd, "stock and tuned versions do not match", stock_version, tuned_version)
            return
        print("      Versions match: " + stock_version.splitlines()[0])

        prefix = f"{extract_dir / 'usr' / 'bin'}:{extract_dir / 'bin'}"
        tuned_cmd = f"PATH={shlex.quote(prefix)}:\"$PATH\" {cmd}"
        out_json = self.pkg_work / "bench.json"
        pin_prefix, pinned_cpu = benchmark_pin_command()
        bench_key = None
        if self._build_cache_key:
            rc, out, err = run(["hyperfine", "--version"])
            hf_version = (out or err).strip() if rc == 0 else None
            try:
                stock_sha = sha256_file(Path(stock_exe))
            except OSError:
                stock_sha = None
            bench_key = self.benchmark_cache_key(
                self._build_cache_key, cmd, self.args.benchmark_runs, pinned_cpu,
                stock_version, hf_version, stock_sha,
            )
            if self.restore_benchmark_cache(self._build_cache_key, bench_key):
                return
        if pinned_cpu is not None:
            print(f"      CPU pinning: taskset -c {pinned_cpu} (one CPU).")
        else:
            print("      CPU pinning: not available (keeping normal CPU scheduling).")
        args = [
            *pin_prefix, "hyperfine", "--shell=default", "--warmup", "3",
            "--runs", str(self.args.benchmark_runs), "--export-json", str(out_json),
            "-n", "stock", cmd, "-n", "tuned", tuned_cmd,
        ]
        rc, out, err = run(args, cwd=self.pkg_work, env=clean_host_env())
        if rc != 0:
            print(f"      hyperfine failed: {tail(err or out, 500)}")
            self.state["stages"]["benchmark"] = {
                "command": cmd, "error": "hyperfine failed",
                "stock_version": stock_version, "tuned_version": tuned_version,
                "versions_match": True, "runs": self.args.benchmark_runs,
                "pinned_cpu": pinned_cpu,
            }
            return
        try:
            samples = parse_hyperfine_samples(json.loads(out_json.read_text(encoding="utf-8")))
            stock_samples, tuned_samples = samples["stock"], samples["tuned"]
            if statistics.median(stock_samples) <= 0:
                self.benchmark_skip(cmd, "stock median time is zero", stock_version, tuned_version)
                return
            result = compare_samples(stock_samples, tuned_samples)
        except (OSError, KeyError, TypeError, ValueError, statistics.StatisticsError) as exc:
            print(f"      Could not read hyperfine output: {exc}")
            self.state["stages"]["benchmark"] = {"command": cmd, "error": "could not read hyperfine output"}
            return
        stock_mean = statistics.fmean(stock_samples)
        stock_sd = statistics.stdev(stock_samples) if len(stock_samples) > 1 else 0.0
        tuned_mean = statistics.fmean(tuned_samples)
        tuned_sd = statistics.stdev(tuned_samples) if len(tuned_samples) > 1 else 0.0
        print(
            f"      stock: median {result['stock_median'] * 1000:.2f} ms, "
            f"{BENCHMARK_CONFIDENCE * 100:.0f}% range "
            f"[{result['stock_low'] * 1000:.2f}, {result['stock_high'] * 1000:.2f}] ms"
        )
        print(
            f"      tuned: median {result['tuned_median'] * 1000:.2f} ms, "
            f"{BENCHMARK_CONFIDENCE * 100:.0f}% range "
            f"[{result['tuned_low'] * 1000:.2f}, {result['tuned_high'] * 1000:.2f}] ms   "
            f"change: {result['change_percent']:+.1f} %"
        )
        if result["reliable"]:
            print(f"      Reliable difference: tuned is {result['verdict']}.")
        elif not result["enough_samples"]:
            print(f"      Noisy result: need at least {MIN_BENCHMARK_SAMPLES} measurements per command.")
        else:
            gap = abs(result["tuned_median"] - result["stock_median"]) * 1000
            print(
                f"      Noisy result: the median gap ({gap:.2f} ms) is inside the noise "
                f"({result['noise_seconds'] * 1000:.2f} ms)."
            )
        stage = {
            "command": cmd,
            "stock_version": stock_version,
            "tuned_version": tuned_version,
            "versions_match": True,
            "stock_mean_seconds": stock_mean,
            "stock_stddev_seconds": stock_sd,
            "tuned_mean_seconds": tuned_mean,
            "tuned_stddev_seconds": tuned_sd,
            "stock_median_seconds": result["stock_median"],
            "stock_confidence_low_seconds": result["stock_low"],
            "stock_confidence_high_seconds": result["stock_high"],
            "tuned_median_seconds": result["tuned_median"],
            "tuned_confidence_low_seconds": result["tuned_low"],
            "tuned_confidence_high_seconds": result["tuned_high"],
            "confidence_percent": round(BENCHMARK_CONFIDENCE * 100),
            "change_percent": round(result["change_percent"], 2),
            "noise_seconds": result["noise_seconds"],
            "reliable": result["reliable"],
            "noisy": result["noisy"],
            "verdict": result["verdict"],
            "runs": self.args.benchmark_runs,
            "pinned_cpu": pinned_cpu,
            "hyperfine_json": str(out_json),
        }
        self.state["stages"]["benchmark"] = stage
        if bench_key and self._build_cache_key:
            self.save_benchmark_cache(self._build_cache_key, bench_key, stage, out_json)

    # --- main ----------------------------------------------------------------
    def check_host_arch(self) -> None:
        """Refuse a -march value that this CPU cannot run."""
        required = ARCH_REQUIRED_FLAGS.get(self.arch)
        if not required or self.args.force_arch:
            return
        flags = host_cpu_flags()
        if not flags:
            print("      CPU flags not available from /proc/cpuinfo. Arch check skipped.")
            return
        missing = sorted(required - flags)
        if missing:
            raise RuntimeError(
                f"This CPU cannot run -march={self.arch} code. Missing CPU flags: {', '.join(missing)}. "
                "Use --arch native or a lower target, or --force-arch to build anyway "
                "(tests and benchmark will fail on this host)."
            )

    def prepare_sandbox(self) -> None:
        if not self.chroot:
            print("[sandbox] Building on the host (--sandbox host). Host libraries can leak into the build.")
            self.state["stages"]["sandbox"] = {"type": "host"}
            return
        print(f"[sandbox] Clean chroot: {self.chroot.root}")
        if self.chroot.exists():
            print("      Using the existing chroot.")
        else:
            ok, why = CleanChroot.supported()
            if not ok:
                raise RuntimeError(
                    "Clean chroot needs unprivileged user namespaces (or root): " + (why or "unshare failed")
                    + ". Use --sandbox host to build on the host (not clean)."
                )
            self.chroot.bootstrap()
        self.state["stages"]["sandbox"] = {
            "type": "chroot", "root": str(self.chroot.root), "series": self.series,
        }

    def run(self) -> None:
        with self.hold_chroot_lock():
            with redacting_output(self.secret_values):
                self._run()

    def _run(self) -> None:
        try:
            self.check_host_arch()
            self.prepare_sandbox()
            # Remove packages left by an interrupted run before this run starts.
            if not self.cleanup_chroot_packages():
                raise RuntimeError(
                    "Could not remove leftover Build-Depends from the chroot. "
                    f"Fix the chroot, or clean it and remove {self.chroot_journal_path()}."
                )
            self.fetch_source()
            self.make_plan()
            self.check_cves()
            self._build_cache_key = self.build_cache_key()
            if not self.restore_build_cache(self._build_cache_key):
                if self.args.pgo_workload:
                    self.build_pgo()
                else:
                    self.build_with_repair()
                self.save_build_cache(self._build_cache_key)
            self.run_tests()
            # Tests gate the result: the build is not a success unless the suite passed.
            tests = self.state["stages"].get("tests", {})
            if tests.get("ok") is not True:
                self.save_state()
                runs = tests.get("runs", [])
                logs = ", ".join(r["log"] for r in runs)
                reason = runs[-1]["reason"] if runs else "no test result"
                if self.state.get("cve_patched"):
                    raise RuntimeError(
                        "CVE patches were applied, but the test suite did not pass on the patched tree. "
                        f"The patched build is not a success ({reason}). Logs: {logs}"
                    )
                if reason == "no test suite found":
                    raise RuntimeError(
                        "No test suite found for this package, so the tuned build cannot be accepted. "
                        "Add --test-cmd CMD to run the package's own test suite."
                    )
                if reason == "no test output":
                    raise RuntimeError(
                        "The test command produced no test output, so the test gate cannot prove that "
                        "tests ran. Logs: " + logs
                    )
                raise RuntimeError("Tests failed on the tuned build. Logs: " + logs)
            self.check_flags()
            self.benchmark()
            self.run_pperf()
            self.publish_repository()
            manifest_path = self.write_provenance_manifest()
            self.save_state()
            if self.state.get("cve_patched"):
                print("NOTE: This build includes CVE patches. It is patched, not clean. "
                      "See stages.cve_gate and stages.tests in state.json.")
            print(f"Done. State file: {self.pkg_work / 'state.json'}")
            print(f"Provenance manifest: {manifest_path}")
        finally:
            # A later run must start from the same clean package set.
            self.cleanup_chroot_packages()


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Rebuild an Ubuntu/Debian package with AMD Ryzen optimizations.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--package", "-p", required=True, help="source package name, e.g. gawk")
    parser.add_argument(
        "--source-dir",
        help="local unpacked source directory (with debian/control); skip apt-get source",
    )
    parser.add_argument("--arch", choices=sorted(ARCHES), default="znver4", help="Ryzen target")
    parser.add_argument("--force-arch", action="store_true", help="build even when this CPU cannot run --arch")
    parser.add_argument(
        "--work-dir", default=os.environ.get("RYZEN_WORK_DIR", "/tmp/ryzen_pkg_builder")
    )
    parser.add_argument("--jobs", type=int, default=0, help="parallel build jobs (0 = all CPUs)")
    parser.add_argument("--max-retries", type=int, default=3, help="LLM repair attempts")
    parser.add_argument("--default-flags", action="store_true", help="skip the LLM plan stage")
    parser.add_argument(
        "--unattended", action="store_true",
        help="apply LLM repair patches without asking (for unattended runs)",
    )
    parser.add_argument("--no-check", action="store_true", help="add nocheck to DEB_BUILD_OPTIONS")
    parser.add_argument("--cve-patch-dir", help="directory with CVE-<id>.patch files to import")
    parser.add_argument("--test-cmd", help="command that runs the package's test suite (default: auto-detect)")
    parser.add_argument("--pgo-workload", help="shell command that trains PGO profiles (enables PGO)")
    parser.add_argument("--benchmark-cmd", help="command to compare stock vs tuned, e.g. 'gawk --version'")
    parser.add_argument(
        "--benchmark-runs", type=int, default=DEFAULT_BENCHMARK_RUNS, metavar="N",
        help="hyperfine measurement runs per command (default: 10; at least 6 for a reliable verdict)",
    )
    parser.add_argument(
        "--cache-keep", type=int, default=DEFAULT_CACHE_KEEP, metavar="N",
        help="keep at most N newest build cache entries per package (default: 3)",
    )
    parser.add_argument(
        "--refresh-cache", action="store_true",
        help="ignore cached build, test, and benchmark results and rebuild fresh",
    )
    parser.add_argument(
        "--builder", choices=["auto", "dpkg", "sbuild"],
        default=os.environ.get("RYZEN_BUILDER", "auto"),
        help="build command: auto uses sbuild on a host build when installed",
    )
    parser.add_argument(
        "--repo-dir", default=os.environ.get("RYZEN_REPO_DIR"),
        help="local APT repository directory for reprepro (default: <work-dir>/repo)",
    )
    parser.add_argument(
        "--profile-tool", choices=["auto", "sampler", "perf", "off"],
        default=os.environ.get("RYZEN_PROFILE_TOOL", "auto"),
        help="profile tool: auto uses sampler then Linux perf fallback; sampler or perf forces one; off skips",
    )
    parser.add_argument(
        "--sandbox", choices=["chroot", "host"], default=os.environ.get("RYZEN_SANDBOX", "chroot"),
        help="build in a clean chroot (default) or on the host (host libraries can leak)",
    )
    parser.add_argument("--sysroot", help="clean chroot directory (default: <work-dir>/sysroot/<release>-<arch>)")
    parser.add_argument(
        "--mirror", default="https://archive.ubuntu.com/ubuntu",
        help="Ubuntu mirror for the clean chroot and temporary source list",
    )
    args = parser.parse_args(argv)
    try:
        validate_package_name(args.package)
    except ValueError as exc:
        parser.error(str(exc))
    if args.benchmark_runs < 1:
        parser.error("--benchmark-runs must be 1 or more")
    if args.cache_keep < 1:
        parser.error("--cache-keep must be 1 or more")
    if args.builder not in ("auto", "dpkg", "sbuild"):
        parser.error("RYZEN_BUILDER must be auto, dpkg, or sbuild")
    if args.profile_tool not in ("auto", "sampler", "perf", "off"):
        parser.error("RYZEN_PROFILE_TOOL must be auto, sampler, perf, or off")
    return args


def main(argv=None) -> int:
    agent = None

    def known_secrets():
        return agent.secret_values() if agent is not None else []

    with redacting_output(known_secrets):
        try:
            agent = DebianOptimizerAgent(parse_args(argv))
            agent.run()
        except RuntimeError as exc:
            print(f"ERROR: {redact_secrets(str(exc), known_secrets())}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

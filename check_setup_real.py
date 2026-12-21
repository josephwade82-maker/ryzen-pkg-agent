#!/usr/bin/env python3
"""Real end-to-end check for Docker and chroot setup.

The Docker stage builds the repository Dockerfile and runs the image entry
point. It then runs a container that checks gpgv and the copied Ubuntu keyring,
verifies a real Ubuntu InRelease signature with gpgv and the keyring, and builds
one small package with dpkg-buildpackage.

The chroot stage runs check_debootstrap_real.py. That check bootstraps a clean
chroot from the real Ubuntu mirror, verifies the Release signature with gpgv and
the pinned keyring, and builds one small package in the chroot.

Both stages run independently, so a failure in one does not skip the other. The
Docker stage needs Docker and its daemon. The chroot stage needs gpgv, dpkg-deb,
network access, and either root or working user namespaces. Neither stage needs
an LLM key.

Usage: python3 check_setup_real.py [--docker-only | --chroot-only]
                                   [--tag IMAGE] [--work-dir DIR]
                                   [--dist DIST] [--mirror URL]
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import ryzen_pkg_agent
from check_debootstrap_real import (
    DEFAULT_MIRROR, PKG, VERSION, CheckFailure, require, write_fixture,
)
from ryzen_pkg_agent import os_release_field, tail

ROOT = Path(__file__).resolve().parent

CONTAINER_SCRIPT = r"""
import hashlib
import os
import pathlib
import pwd
import shutil
import subprocess
import tempfile

import ryzen_pkg_agent

def require(condition, message):
    if not condition:
        raise SystemExit("FAIL: " + message)

user = pwd.getpwuid(os.geteuid()).pw_name
require(os.geteuid() != 0, "the container runs as root")
require(user == "builder", f"expected container user builder, got {user}")
require(os.environ.get("RYZEN_SANDBOX") == "host", "RYZEN_SANDBOX is not host")
require(os.environ.get("RYZEN_BUILDER") == "dpkg", "RYZEN_BUILDER is not dpkg")

keyring = pathlib.Path("/opt/ryzen-agent/ubuntu-archive-keyring.gpg")
require(keyring.is_file(), f"missing keyring: {keyring}")
digest = hashlib.sha256(keyring.read_bytes()).hexdigest()
require(
    digest == ryzen_pkg_agent.UBUNTU_KEYRING_LOCAL_SHA256,
    f"keyring SHA-256 mismatch: {digest}",
)
print(f"PASS: Docker keyring matches the pinned SHA-256 ({digest})", flush=True)

gpgv = shutil.which("gpgv")
require(gpgv is not None, "gpgv is not installed in the image")
series = os.environ["SETUP_DIST"]
mirror = os.environ["SETUP_MIRROR"].rstrip("/")
url = f"{mirror}/dists/{series}/InRelease"
try:
    with ryzen_pkg_agent.https_urlopen(url, timeout=120) as resp:
        data = resp.read()
except Exception as exc:
    raise SystemExit(f"FAIL: could not fetch {url}: {exc}")
with tempfile.NamedTemporaryFile() as release_file:
    release_file.write(data)
    release_file.flush()
    proc = subprocess.run(
        [gpgv, "--keyring", str(keyring), release_file.name],
        capture_output=True,
        text=True,
    )
output = (proc.stdout or "") + "\n" + (proc.stderr or "")
require(
    proc.returncode == 0 and "Good signature" in output,
    f"gpgv did not verify {url} with the pinned keyring:\n" + output[-2000:],
)
print(f"PASS: Docker gpgv verified {url} with the pinned keyring", flush=True)

pkg = os.environ["SETUP_PKG"]
version = os.environ["SETUP_VERSION"]
work = pathlib.Path("/work")
pkg_dir = work / f"{pkg}-{version}"

def relax_work():
    for root, dirs, files in os.walk(work):
        for name in dirs + files:
            path = pathlib.Path(root) / name
            try:
                if path.is_symlink():
                    continue
                mode = path.lstat().st_mode
                path.chmod(mode | (0o777 if path.is_dir() else 0o666))
            except OSError:
                pass

try:
    proc = subprocess.run(
        ["dpkg-buildpackage", "-us", "-uc", "-b"],
        cwd=pkg_dir,
        env={**os.environ, "DEB_BUILD_OPTIONS": "nocheck"},
        capture_output=True,
        text=True,
    )
    require(
        proc.returncode == 0,
        "dpkg-buildpackage failed in the container:\n"
        + (proc.stdout + "\n" + proc.stderr)[-4000:],
    )
    debs = sorted(work.glob(f"{pkg}_*.deb"))
    require(len(debs) == 1, f"expected one built .deb, got: {debs}")
    deb = debs[0]
    meta = subprocess.run(
        ["dpkg-deb", "-f", str(deb), "Package", "Version", "Architecture"],
        capture_output=True,
        text=True,
    )
    require(
        meta.returncode == 0,
        "dpkg-deb -f failed: " + (meta.stderr or meta.stdout)[-2000:],
    )
    require(
        f"Package: {pkg}" in meta.stdout and f"Version: {version}" in meta.stdout,
        "unexpected .deb metadata: " + meta.stdout.strip(),
    )
    binary = pkg_dir / "debian" / pkg / "usr" / "bin" / pkg
    require(binary.is_file(), f"the package did not install {binary}")
    run = subprocess.run([str(binary), "--version"], capture_output=True, text=True)
    require(
        run.returncode == 0 and run.stdout.strip() == f"{pkg} {version}",
        f"the built binary failed: rc={run.returncode}, out={run.stdout!r}, err={run.stderr!r}",
    )
    print(
        f"PASS: Docker dpkg-buildpackage built {deb.name} and the binary reports {pkg} {version}",
        flush=True,
    )
finally:
    relax_work()
"""


def run(cmd, *, cwd=None, env=None, label=None) -> tuple[int, str]:
    shown = label or " ".join(shlex.quote(str(part)) for part in cmd)
    print(f"$ {shown}", flush=True)
    proc = subprocess.Popen(
        [str(part) for part in cmd],
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    lines = []
    assert proc.stdout is not None
    for line in proc.stdout:
        print(line, end="", flush=True)
        lines.append(line)
    return proc.wait(), "".join(lines)


def run_docker_stage(args, series: str) -> None:
    docker = shutil.which("docker")
    require(docker is not None, "docker is not installed")
    rc, out = run(
        [docker, "info", "--format", "{{.ServerVersion}}"],
        label="docker info",
    )
    require(rc == 0, "the Docker daemon is not reachable:\n" + tail(out))

    keyring = ROOT / "ubuntu-archive-keyring.gpg"
    require(keyring.is_file(), f"missing keyring: {keyring}")
    digest = hashlib.sha256(keyring.read_bytes()).hexdigest()
    require(
        digest == ryzen_pkg_agent.UBUNTU_KEYRING_LOCAL_SHA256,
        f"local keyring SHA-256 mismatch: {digest}",
    )

    tag = args.tag
    rc, out = run([docker, "build", "--pull", "-t", tag, str(ROOT)], cwd=ROOT)
    require(rc == 0, "docker build failed:\n" + tail(out))
    print(f"PASS: Docker image {tag} built", flush=True)

    rc, out = run(
        [docker, "run", "--rm", tag, "--help"],
        label=f"docker run --rm {tag} --help",
    )
    require(
        rc == 0 and "usage:" in out.lower(),
        "Docker image entrypoint --help failed:\n" + tail(out),
    )
    print("PASS: Docker image entrypoint runs --help", flush=True)

    with tempfile.TemporaryDirectory(prefix="docker-setup-check-") as temp:
        fixture = Path(temp) / "fixture"
        pkg_dir = fixture / f"{PKG}-{VERSION}"
        write_fixture(pkg_dir, series)
        for path in (fixture, *fixture.rglob("*")):
            if path.is_dir():
                path.chmod(0o777)
            elif path == pkg_dir / "debian" / "rules":
                path.chmod(0o755)
            else:
                path.chmod(0o644)

        cmd = [docker, "run", "--rm", "-v", f"{fixture}:/work:rw"]
        for key, value in {
            "SETUP_DIST": series,
            "SETUP_MIRROR": args.mirror,
            "SETUP_PKG": PKG,
            "SETUP_VERSION": VERSION,
        }.items():
            cmd += ["-e", f"{key}={value}"]
        cmd += ["--entrypoint", "python3", tag, "-c", CONTAINER_SCRIPT]
        rc, out = run(
            cmd,
            label=f"docker run --rm {tag} (gpgv, keyring, package build)",
        )
        require(rc == 0, "Docker container setup check failed:\n" + tail(out))
        for marker in (
            "PASS: Docker keyring matches",
            "PASS: Docker gpgv verified",
            "PASS: Docker dpkg-buildpackage built",
        ):
            require(marker in out, f"Docker container check did not report {marker!r}")

    print("PASS: Docker setup check finished", flush=True)


def run_chroot_stage(args, series: str) -> None:
    cmd = [
        sys.executable,
        str(ROOT / "check_debootstrap_real.py"),
        "--dist", series,
        "--mirror", args.mirror,
    ]
    if args.work_dir:
        cmd += ["--work-dir", str(Path(args.work_dir).resolve() / "chroot")]
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    rc, out = run(
        cmd,
        cwd=ROOT,
        env=env,
        label=" ".join(shlex.quote(str(part)) for part in cmd),
    )
    require(rc == 0, "check_debootstrap_real.py failed:\n" + tail(out))
    for marker in (
        "PASS: gpgv verified",
        "PASS: downloaded, checksum-verified, and extracted the debootstrap package",
        "PASS: debootstrap ran with gpgv verification and the trusted Ubuntu keyring",
        "PASS: dpkg-buildpackage built",
    ):
        require(marker in out, f"chroot check did not report {marker!r}")
    print("PASS: chroot setup check finished", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--docker-only", action="store_true",
        help="run only the Docker setup check",
    )
    group.add_argument(
        "--chroot-only", action="store_true",
        help="run only the chroot setup check",
    )
    parser.add_argument(
        "--tag", default="ryzen-agent:setup-check",
        help="Docker image tag (default: ryzen-agent:setup-check)",
    )
    parser.add_argument(
        "--work-dir",
        help="work directory for the chroot check (default: a temporary directory)",
    )
    parser.add_argument(
        "--dist",
        help="Ubuntu release codename (default: host release codename)",
    )
    parser.add_argument(
        "--mirror", default=DEFAULT_MIRROR,
        help="Ubuntu mirror URL for signature and chroot checks",
    )
    args = parser.parse_args()
    series = args.dist or os_release_field("VERSION_CODENAME") or "noble"
    failures = []

    if not args.chroot_only:
        print("== Docker setup check ==", flush=True)
        try:
            run_docker_stage(args, series)
        except (CheckFailure, OSError, RuntimeError, ValueError) as exc:
            print(f"FAIL: Docker setup: {exc}", flush=True)
            failures.append("Docker setup")

    if not args.docker_only:
        print("== Chroot setup check ==", flush=True)
        try:
            run_chroot_stage(args, series)
        except (CheckFailure, OSError, RuntimeError, ValueError) as exc:
            print(f"FAIL: chroot setup: {exc}", flush=True)
            failures.append("chroot setup")

    if failures:
        print("FAIL: setup checks failed: " + ", ".join(failures), flush=True)
        return 1
    print("PASS: setup checks passed", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

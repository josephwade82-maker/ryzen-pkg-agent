# Ryzen package agent (starter pack)

This agent rebuilds Ubuntu/Debian source packages with flags tuned for AMD Ryzen CPUs.
It fetches the source code, makes a flag plan with an LLM, fetches official patches
for open CVEs, builds the package in a clean chroot, asks the LLM for a fix when the
build fails, runs the package's own test suite in the same chroot, checks that the
Ryzen flags were really used, and compares a command between the stock binary and
the new binary. A failed test fails the run.

Base: **Ubuntu 26.10 (Stonking Stingray)**, the latest Ubuntu release (October 2026).
Toolchain: GCC 15.3, LLVM/Clang 22, Rust 1.97, Python 3.14, glibc 2.44.
26.10 is an interim release (support ends July 2027). For a long-lived build host,
use **Ubuntu 26.04 LTS** instead. The scripts also work there (GCC 15.2, LLVM 21, Rust 1.93).

## Files

| File | Purpose |
| --- | --- |
| `ryzen_pkg_agent.py` | Main pipeline: fetch, plan, CVE check, build with repair, PGO, tests, flag check, benchmark. |
| `cve_patch.py` | Finds open CVEs for the fetched version, fetches official patches, checks and applies them. |
| `Dockerfile` | Ubuntu 26.10 image with the full toolchain. |
| `ubuntu-archive-keyring.gpg` | Pinned local Ubuntu archive keyring for debootstrap Release checks. |
| `setup_toolchain.sh` | Installs the same tools on an Ubuntu 26.10 or 26.04 host and enables `deb-src`. |
| `pre-use-check.sh` | Local pre-use check: runs unit tests, the offline pipeline check, and the packaging tool self-check; `--setup` also runs the real setup checks. |
| `check_test_gate.py` | Self-check: a tuned build with broken behavior must fail the test gate. |
| `check_pipeline.py` | Self-check: the full pipeline runs offline with a fake LLM server, fixture package, and fake sbuild, reprepro, and pperf (sampler) commands. |
| `check_cve_sandbox.py` | Self-check: a CVE patch cannot follow a source-tree symlink to `/tmp` inside the chroot. |
| `check_build_deps_cleanup.py` | Self-check: failed and killed Build-Depends installs are cleaned from the saved baseline by a fresh agent. |
| `check_launchpad_fallback.py` | Self-check: cleanup restores an old package version with a real Launchpad download when APT no longer offers it. |
| `check_chroot.py` | Self-check runner: runs the test gate, full pipeline, CVE sandbox, Build-Depends cleanup, and Launchpad fallback checks in order. |
| `check_benchmark_real.py` | Benchmark check: runs the agent benchmark with a real `hyperfine` binary and a tiny compiled C program. |
| `check_packaging_tools.py` | Self-check: runs the sbuild, reprepro, EECS-NTNU pperf (`sampler`), and Linux perf fallback paths with small executable wrappers. |
| `check_packaging_tools_real.py` | Optional real-tool check: builds with real sbuild and publishes with real reprepro. |
| `check_debootstrap_real.py` | Real chroot setup check: bootstraps with the debootstrap fallback, verifies gpgv and the pinned keyring, and builds a small package. |
| `check_setup_real.py` | Real end-to-end setup check: builds the Docker image, checks gpgv and the Ubuntu keyring in a container, and runs the real chroot setup check. |
| `verify_provenance.py` | Checks a built `.deb` against `provenance.json` and prints the review details. |
| `check_releases.py` | Release check runner: builds or reuses a chroot for each supported Ubuntu release and runs `check_chroot.py` on each one. |

Python 3.10+ is enough. The code uses the standard library only, so there is no `pip install` step.

## Quick start

On an Ubuntu 26.10 (or 26.04) host:

```bash
sudo bash setup_toolchain.sh
export LLM_API_KEY="..."            # cloud LLM key; keep it out of files
export LLM_BASE_URL="https://api.openai.com/v1"   # optional, any OpenAI-compatible API
export LLM_MODEL="gpt-4o"                         # optional
python3 ryzen_pkg_agent.py --package gawk --arch znver4 --benchmark-cmd "gawk --version"
```

With Docker:

```bash
docker build -t ryzen-agent .
docker run --rm -it -v "$PWD/work:/work" -e LLM_API_KEY ryzen-agent \
  --package gawk --arch znver4
```

The image sets `RYZEN_WORK_DIR=/work`, so sources and `.deb` files stay in the mounted volume.
The image also sets `RYZEN_SANDBOX=host`: the container is already clean, and Docker
blocks the mounts that the chroot sandbox needs. With `--sandbox host` inside the
container, builds still cannot see the host's libraries. The image runs as non-root
user `builder` (UID 1000). Make sure the mounted work directory is writable by that
user, or add `-u "$(id -u):$(id -g)"`. Package build scripts, tests, and patches run
in the container, so mount only a dedicated work directory, not sensitive host files.

## Pre-use check

Run `./pre-use-check.sh` before you use the agent. It runs the same checks as
the CI `checks` job: Python unit tests, the offline pipeline check
(`check_pipeline.py`), and the packaging tool self-check
(`check_packaging_tools.py`). The pipeline check builds a fresh clean chroot,
so it needs network access and either root or working user namespaces.

```bash
./pre-use-check.sh
./pre-use-check.sh --setup
```

`--setup` also runs `check_setup_real.py`, which builds the Docker image and
runs the real Docker and chroot setup checks. It needs Docker and network
access, and root or working user namespaces. If your user cannot use user
namespaces or Docker, run it with `sudo`. The script removes its temporary
work directory on exit.

## Continuous integration

`.github/workflows/checks.yml` runs on each push and pull request. It runs all
Python unit tests, the offline pipeline check (`check_pipeline.py`), and the
packaging tool self-check on `ubuntu-latest`. The pipeline step builds a fresh
clean chroot with network access, so it takes a few minutes. It uses a fake LLM
server and needs no LLM key. A separate job checks that the `Dockerfile` base
image is pinned by digest and runs `check_setup_real.py` as root (`sudo`). That
check builds the Docker image, verifies `gpgv` and the Ubuntu keyring in a
container, builds a small package in the container, and runs the real chroot
bootstrap check on the Ubuntu mirror. The chroot check verifies `gpgv`, the
pinned keyring, and a small package build. The `hyperfine` job runs
`check_benchmark_real.py` with real hyperfine `1.20.0` and `2.0.0` binaries and
a tiny compiled C program. The job fails if a binary download fails or its
SHA-256 checksum does not match.

Pinned download sources were live-checked on 2026-12-20 UTC and matched the
pinned values:

- Docker image `ubuntu:26.10`: digest
  `sha256:29ac5e68db830ab61b7d77c1ffdb78c73f0631de88a5d77bf4399868f64f38dd`.
  Source: Docker Hub registry manifest for `library/ubuntu` tag `26.10` at
  `https://registry-1.docker.io/v2/library/ubuntu/manifests/26.10`. The returned
  manifest digest matched the `Docker-Content-Digest` header and the same digest
  computed from the response body.
- hyperfine `1.20.0` archive SHA-256:
  `3285ec7959285288137043dd81dce0dde056227018a8277532d9a364b4f03c2b`.
  Source: `https://github.com/sharkdp/hyperfine/releases/download/v1.20.0/hyperfine-v1.20.0-x86_64-unknown-linux-musl.tar.gz`.
- hyperfine `2.0.0` archive SHA-256:
  `38e59087bd65520930a13cf513d8a493b7043741e8ad62349a8a9929eb61bc5c`.
  Source: `https://github.com/sharkdp/hyperfine/releases/download/v2.0.0/hyperfine-v2.0.0-x86_64-unknown-linux-musl.tar.gz`.

`.github/workflows/weekly-release.yml` runs every Monday at 03:17 UTC and can
also be started by hand with `workflow_dispatch`. It runs
`check_releases.py --releases stonking --arch native` as root. This builds a
fresh clean chroot from the real Ubuntu downloads and runs all chroot checks,
including the Launchpad fallback download. It also runs
`check_packaging_tools_real.py` with real `sbuild` and `reprepro` after preparing
an sbuild unshare chroot. This catches upstream mirror, package, download, and
packaging tool changes that offline CI cannot see.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--package`, `-p` | required | Source package name (`apt-get source` name). |
| `--source-dir DIR` | none | Local unpacked source directory with `debian/control`; skip APT. Pass the same name to `--package`. |
| `--arch` | `znver4` | `znver3`, `znver4`, `znver5`, or `native`. Checked against this CPU first. |
| `--force-arch` | off | Build even when this CPU lacks the flags for `--arch`. Tests will crash. |
| `--work-dir` | `/tmp/ryzen_pkg_builder` | Where sources, logs and `.deb` files go (`RYZEN_WORK_DIR` sets the default). |
| `--jobs` | all CPUs | Value for `parallel=` in `DEB_BUILD_OPTIONS`. |
| `--max-retries` | `3` | LLM repair attempts after a failed build. |
| `--default-flags` | off | Skip the LLM plan and use the built-in flags. |
| `--unattended` | off | Apply LLM repair patches without asking. For unattended runs. |
| `--no-check` | off | Add `nocheck` to `DEB_BUILD_OPTIONS` for the build only. The test stage still runs. |
| `--cve-patch-dir DIR` | none | Optional: apply local `CVE-<id>.patch` (or `.diff`) files from `DIR` before the fetched patches. |
| `--test-cmd CMD` | auto-detect | Command that runs the package's test suite. |
| `--pgo-workload CMD` | none | Run a two-pass PGO build. `CMD` runs on the pass-1 binaries and writes the profile data. |
| `--benchmark-cmd CMD` | none | Command to compare stock vs tuned with `hyperfine`. |
| `--benchmark-runs N` | `10` | Measurement runs per command for `hyperfine`. At least `6` runs are needed for a reliable verdict. |
| `--cache-keep N` | `3` | Keep at most `N` newest build cache entries per package. Older keys are removed after a new build cache save. |
| `--refresh-cache` | off | Ignore cached build, test, and benchmark results for this run. Fresh results replace cache entries without deleting the cache folder. |
| `--builder` | `auto` | Build command: `auto` uses `sbuild` for host builds when it is installed, `sbuild` forces it, `dpkg` uses `dpkg-buildpackage`. |
| `--repo-dir DIR` | `WORK_DIR/repo` | Local APT repository directory for `reprepro`. |
| `--profile-tool` | `auto` | Profile tool: `auto` uses EECS-NTNU pperf (`sampler`) then Linux `perf` fallback; `sampler` or `perf` forces one; `off` skips profiling. |
| `--sandbox` | `chroot` | `chroot` builds in a clean chroot; `host` builds on the host (not clean). `RYZEN_SANDBOX` sets the default. |
| `--sysroot DIR` | `WORK_DIR/sysroot/<release>-<arch>` | Clean chroot directory. Reused when it exists. |
| `--mirror URL` | `https://archive.ubuntu.com/ubuntu` | Ubuntu mirror for the clean chroot and the temporary source list. |

Each run writes `plan.json`, `build-*.log`, `tests.log`, `bench-*.json`, `state.json` and `provenance.json` in `WORK_DIR/<package>/`.
`state.json` has `tuned` (`true`, `false`, or `null`), `stages.tests`, and the `stages.flags` details.

When a run finishes all stages, `provenance.json` lists what went into the built packages so you can review them before installing:

- `artifacts`: every `.deb` file with `filename`, `sha256`, `size`, `package`, `version`, and `architecture`;
- `package`, `source_version`, `arch`, `host`, and `generated_at`;
- `cve_patches`: applied patch names, official patch sources, and local patch names;
- `build_flags`: compiler, linker, and Rust flags, linker choice, plan, and PGO details;
- `benchmark`: the recorded benchmark result, or `null` when no benchmark ran.

Check a built or downloaded `.deb` against `provenance.json` with:

```bash
python3 verify_provenance.py WORK_DIR/<package>/<file>.deb --provenance WORK_DIR/<package>/provenance.json
```

The command verifies the SHA-256 checksum, package name, version, and
architecture. On success it prints the applied CVE patches, build flags, and
benchmark result for review. If `--provenance` is omitted, it reads
`provenance.json` next to the `.deb` file.

Successful builds, passing tests, and completed benchmarks are cached under `WORK_DIR/cache/<package>/<build-key>/`. The build key covers the fetched and patched source tree, plan, build flags, target arch, builder, sandbox identity (mode, release, chroot root), compiler version, sbuild version, other toolchain versions, and PGO workload. Test entries also include the test command, and benchmark entries include the command, run count, pinned CPU, stock binary, and hyperfine version. On the next run with the same inputs, the agent prints a cache hit and reuses the build, test result, and benchmark result. A late failure after those stages therefore does not force a full rerun. Fetch, plan, and CVE stages still run before the cache check. Build cache entries store checksums for their cached source tree, `.deb` files, patches, and build log. The agent rejects symlinked cache paths and cached files, verifies these checksums on restore, and removes a corrupt cache key so the build runs again. Test and benchmark cache entries also store checksums for their result, log, and benchmark files; the agent removes a damaged or symlinked entry so it cannot count as a cached pass or result. The agent keeps up to `N` newest build cache entries per package (default `3`, set with `--cache-keep`) and removes older key folders after saving a new build cache entry. Remove `WORK_DIR/cache` to force fresh builds and tests, or use `--refresh-cache` to ignore cached results for one run without deleting the cache folder. When a fresh build is saved with `--refresh-cache`, old test and benchmark cache entries under that build key are cleared, so an interrupted refresh cannot let a later run reuse old results. Fresh results replace the saved cache entries.

The agent replaces the value of `LLM_API_KEY` with `[REDACTED]` in state files, logs, error output, reports, provenance manifests, and captured subprocess output.

## Source fetching

The agent fetches the source code with `apt-get source` on the host. If that
fails, for example on a host without root or without `deb-src` lines in
`/etc/apt`, the agent retries with a temporary `deb-src` source list. It writes
that list, the APT package lists and the APT cache in a temporary directory and
passes their paths to `apt-get` with `-o` options. It does not change
`/etc/apt`, needs no root, and removes the temporary directory after the fetch.
The list uses this host's release codename and the `--mirror` URL (default
`https://archive.ubuntu.com/ubuntu`). The `fetch` stage in `state.json` records
`method: apt` or `method: apt-temp-sources`.

To skip APT, pass a local unpacked source directory with `--source-dir DIR`.
The directory must contain `debian/control`, or contain one subdirectory that
does. The agent checks that its source package name matches `--package`, copies
the tree into `WORK_DIR/<package>/`, and records `method: local`. The original
directory is not changed.

```bash
python3 ryzen_pkg_agent.py --package hello --source-dir /path/to/hello-2.10 --default-flags
```

## Clean chroot

By default, the build runs in a clean chroot for this Ubuntu release. Only the basic
toolchain and the package's `Build-Depends` are installed there. Host headers and
libraries are not visible, so a missing `Build-Depends` fails the build instead of
silently using a host library, and the `.deb` cannot link to host-only files.

1. If the chroot directory does not exist, the agent downloads the official Ubuntu
   base image for this release from `cdimage.ubuntu.com/ubuntu-base` (about 30 MB).
   The release name comes from `/etc/os-release`. The chroot is cached and reused.
   When a release has no base image on `cdimage.ubuntu.com` (for example Ubuntu
   25.04), the agent downloads `debootstrap` from the Ubuntu mirror and builds the
   base root file system with `debootstrap --variant=minbase` instead. It needs no
   root access, like the base-image path.
   The debootstrap fallback requires `gpgv` and the Ubuntu archive keyring. It uses
   the host keyring or the pinned local copy, and checks the local copy against its
   expected SHA-256. If `gpgv` or a trusted keyring is missing, the agent stops
   with a clear error that starts `debootstrap needs gpgv` or
   `debootstrap needs the Ubuntu archive keyring`. It does not download the keyring
   from the mirror.
   Before the chroot exists, the agent fetches `Packages.gz` to find the
   `debootstrap` package and its checksum. This `Packages.gz` fetch is not checked
   with `gpgv`. The accepted trust model for that fetch is HTTPS plus the in-file
   checksum: `Packages.gz` is fetched only over HTTPS with normal certificate
   checks, the mirror supplies the checksum, and the downloaded `.deb` must match
   it. HTTPS authenticates the mirror connection and protects `Packages.gz` in
   transit. The in-file checksum binds the `.deb` file to that metadata. After that,
   the main chroot bootstrap uses `gpgv`, `--force-check-gpg`, and the pinned
   Ubuntu keyring to verify the signed Ubuntu Release file. The agent does not
   skip GPG verification for the main bootstrap.
2. It writes APT sources (main, universe, updates, security, with `deb-src`) and
   installs the toolchain: compilers, debhelper, fakeroot, quilt, dpkg-repack, ccache,
   mold, lld, cmake, meson, Rust, and friends.
3. The source tree and work directory are bind-mounted at `/build` inside the chroot.
   `dpkg-checkbuilddeps` runs there. Missing packages are installed with
   `apt-get satisfy` inside the chroot, so the package's `Build-Depends` are met.
   The agent saves the installed package list before it installs anything. It
   simulates the `apt-get satisfy` step to find installed packages that apt will
   upgrade or remove. Before any package changes, it checks that each old
   version is still offered by the APT repositories. If one is missing, it
   refuses the install and removes the baseline journal, so the chroot stays
   clean. Otherwise it saves their current `.deb` files with `dpkg-repack`
   before apt changes them. It records the packages added for the run and
   removes them when the run ends, so each run starts from the same clean
   package set. If an install fails or a run is interrupted, the next run or
   the cleanup at the end compares the chroot with the saved list and removes
   or restores the leftover packages. Changed packages are restored from the
   saved `.deb` files, so restore still works when their old version is no
   longer in the APT repositories. Without a saved `.deb` file (for example,
   when a backup failed or a journal comes from an older run), cleanup first
   tries APT. If APT no longer offers the old version, cleanup downloads it
   over HTTPS from the Ubuntu Launchpad archive, allows only Launchpad hosts,
   checks the package name, version and architecture, and verifies the SHA-256
   checksum from Launchpad file metadata before it installs the file.
   If that download also fails, cleanup prints an error and keeps the journal
   for the next run. The next run then stops at
   the start instead of building in the dirty chroot. Before cleanup changes
   packages, it runs `dpkg --configure -a` to recover an apt/dpkg step that was
   killed in the middle. A lock file next to the chroot lets only one run use
   its package set at a time. A second run that uses the same chroot stops
   with an error that shows the lock file and, when known, the PID of the
   other run.
4. `dpkg-buildpackage`, PGO passes, the test stage, CVE patch application and LLM
   patch application run inside the chroot with a minimal environment. Nothing from the host `PATH`,
   `CFLAGS`, `LD_LIBRARY_PATH` or `DPKG_ADMINDIR` reaches the build. For these
   steps the chroot root filesystem is mounted read-only. Only the bind mount
   (source and work files), the ccache directory, a fresh `/tmp` and `/dev/shm`
   are writable. An LLM repair patch runs with only the source tree in `/build`
   writable, so it cannot change files outside the source tree.

The chroot uses Linux user namespaces and does not need root. On a normal Ubuntu
host this works out of the box. If user namespaces are blocked (for example in a
container), the agent stops and tells you to use `--sandbox host`. You can also pass
`--sysroot DIR` with a chroot you prepared yourself.

When the agent runs as a non-root user, a user namespace maps only one uid and gid
to root. Some package install scripts then fail when they `chown` files to daemon
users. For rootfs setup only, the agent compiles a small preload library that turns
those `chown` failures into no-ops. Builds never use it. This setup helper needs
`gcc` on the host; as root it is not needed.

The extracted `.deb` files are checked on the host (`dpkg-deb`, `readelf`) and the
benchmark runs on the host, because the stock binary comes from the host.

## Build tools and local repository

The agent uses these packaging and profiling tools when they are available:

- `sbuild`: with `--builder auto` and `--sandbox host`, the agent runs `sbuild`
  if it is installed. The agent writes `sbuild.conf` with the tuned compiler and
  linker flags and passes it through `SBUILD_CONFIG`. `--builder sbuild` forces
  `sbuild` and requires `--sandbox host`; `--builder dpkg` keeps
  `dpkg-buildpackage`. Before it writes `sbuild.conf`, the agent checks for the
  unshare chroot tarball in `~/.cache/sbuild/`. It looks for the release and
  architecture name (for example `noble-amd64.tar.gz`, `.tar.xz`, `.tar.zst`,
  or a `-sbuild` name) and stops with a clear error and an `mmdebstrap` setup
  command if the tarball is missing, matching the weekly workflow. A build in
  the managed clean chroot uses
  `dpkg-buildpackage` inside that chroot. `setup_toolchain.sh`
  installs `sbuild`, `mmdebstrap`, and `uidmap`.
- `reprepro`: after a successful build, the agent publishes the built `.deb`
  files into `WORK_DIR/repo` (or `--repo-dir DIR`) with `reprepro includedeb`.
  It writes `conf/distributions` for the host release codename. If `reprepro`
  is not installed or fails, the agent prints a warning and keeps the build.
- `pperf`: the EECS-NTNU pperf profiler (https://github.com/EECS-NTNU/pperf).
  It builds one executable named `sampler`. After a successful benchmark, the
  agent runs `sampler -o pperf.data -- <command>` with the tuned command and
  saves the output to `pperf.log`. The profile file is `pperf.data`. The agent
  does not install `sampler`; build it from source and put it on `PATH`.
- Linux perf fallback: if `sampler` is not installed but Linux `perf` is, the
  agent runs `perf stat -e cycles,instructions,branches,branch-misses
  -- <command>` with the tuned command and saves the output to `perf.log`.
  This fallback is clearly named in `state.json` and `provenance.json` as
  `tool: perf` with `fallback: true`. Install `linux-tools-generic` (Ubuntu)
  or `linux-perf` (Debian) to enable it. If neither `sampler` nor `perf` is
  installed, the profile stage is skipped. `--profile-tool auto|sampler|perf|off`
  selects the profile tool; an explicit `sampler` choice does not fall back to
  `perf`. The profile stage records `requested`, `tool`, `fallback`, and
  `reason` in `state.json` and `provenance.json`. The profile and repository
  results are recorded in `state.json` and `provenance.json`.

## What the agent changes

- C/C++/Fortran flags are added with `DEB_CFLAGS_APPEND`, `DEB_CXXFLAGS_APPEND` and
  `DEB_FFLAGS_APPEND`. Existing hardening flags stay in place.
- The linker becomes `mold`, or `lld` when `mold` is missing.
- Rust builds get `RUSTFLAGS=-C target-cpu=<arch> ...`.
- `ccache` is used when it is installed, so repair builds are faster.
- On a failed build, the LLM returns a unified diff. The agent checks the diff,
  shows it, and asks `Apply this patch? [y/N]` before it applies anything. Only
  `y` or `yes` applies the patch; anything else, or no input (non-interactive
  stdin), rejects it and stops the run. With `--unattended` the agent applies the
  patch without asking. The agent runs `patch -p1 --forward --dry-run` first,
  then applies the patch with `patch -p1 --forward --batch`, the build runs
  again, and the patch is saved as `ai_fix_<n>.patch`. A patch that fails the
  dry run leaves the source tree untouched. In chroot mode the patch is applied
  inside the sandbox with a read-only root and only the source tree writable, so
  a patch cannot touch files outside the source tree.
- `-frecord-gcc-switches` is added to the C/C++ flags. GCC and Clang then store their
  flags in the `.GCC.command.line` section of each binary.

## CVE patches

Before the build, the agent lists the CVEs that are not fixed in the fetched package
version. It reads the Debian security tracker JSON file (about 100 MB, cached for
6 hours in `WORK_DIR/cve-cache/`). When the tracker has an entry for the Debian
release in `/etc/debian_version` (for example `trixie` on Ubuntu 24.04), the agent
uses only that release entry; otherwise it uses all releases. If the version in
`debian/changelog` cannot be read, the agent skips the CVE stage with a clear
message. For each open CVE (up to 10 per run), it looks for
official patches in this order:

1. **Debian fixed version**: the lowest fixed version from the tracker that is newer
   than your version. The agent downloads its `.debian.tar.xz` from the Debian
   archive and takes patches from `debian/patches/` that name the CVE, or, when
   the changelog of that version names the CVE, patches that your tree does not
   have yet.
2. **Ubuntu security or updates pocket**: a newer published source version for
   the current Ubuntu series (Launchpad API and files). The agent looks this up
   once per package and reuses the source for all CVEs. Patch selection is the
   same as for Debian.
3. **Upstream commit**: links on the tracker's CVE page for cgit, `git.kernel.org`,
   GitHub (`.patch`) and GitLab (`.diff`) commits. The agent only fetches these
   links over HTTPS from a fixed list of known hosts, such as `github.com`,
   `gitlab.com`, `gitlab.freedesktop.org`, `gitlab.gnome.org`, `git.kernel.org`
   and `cgit.freedesktop.org`. Other links on the page are skipped.

Before each download, the agent resolves the host name and stops if any address
is local, private or not public (for example `127.0.0.1`, `10.x.x.x` or
`169.254.x.x`). The connection then goes to that checked IP address, so a second
DNS answer cannot change the target after the check. TLS still checks the
certificate for the original host name. The agent also checks every redirect
target the same way. For upstream patches, a redirect must also stay on the
known host list. This stops a tracker link from pointing the agent at a local
service or an unknown host.

Every patch is checked before it is applied: it must pass the same path checks as
an LLM diff. It rejects absolute paths, `..`, `debian/changelog`, `.git`, symlinks
created by the diff, and paths that resolve through a symlink outside the source
tree. Symlinks that resolve inside the source tree are allowed. In addition,
`patch -p1 --dry-run` (or `-p0`) must pass against your source tree. In chroot
mode the dry run and apply run inside the read-only chroot with only the source
tree writable, so a patch cannot write outside it; with `--sandbox host` the checks
still run, but there is no sandbox. Applied patches go to `debian/patches/` and `debian/patches/series`
for quilt packages, and are marked applied in `.pc/applied-patches` so the build does
not apply them a second time. The test stage then runs on the patched tree, so a
patch that breaks tests fails the run. A patch that is already applied counts as applied, so
a second run does no damage.

Results per CVE (`applied`, `conflict`, or `no-patch`) are printed and saved in
`state.json` under `stages.cves`. A CVE with no official patch yet, or whose patch
does not apply cleanly, does not fail the run. Check those by hand.

When any official or local CVE patch is applied, the stage prints
`CVE PATCHES APPLIED: ...`, sets `cve_patched` to `true` and writes the applied
patch names to `state.json` under `stages.cve_gate.applied`. A patched build is not
clean. It counts as a success only when the test suite passes on the patched tree.
If the tests fail or no test suite runs, the agent stops with an error and does not
print `Done`.

## Test check

`check_test_gate.py` is a small self-check for this gate. It builds a tiny
package in the clean chroot twice: a good version whose test passes, and a broken
version whose program prints the wrong text. The good run must finish as `TUNED`
with passing tests. The broken run must stop with `Tests failed`, write
`"ok": false` to `state.json`, and skip the flag check. The check then runs the
flag check on the broken `.deb` and requires `TUNED`, so a tuned build with broken
behavior is shown to fail the gate. Run it on a host with a prepared chroot:

```bash
python3 check_test_gate.py --sysroot /path/to/chroot --arch native
```

`check_pipeline.py` runs the whole pipeline offline with a local fake
OpenAI-compatible LLM server and a tiny fixture package named `pipecheck`. It
needs no real LLM key and no network access. The fake server returns a plan
with an extra compiler flag, then a repair diff after the first build fails on a
compile error. The check requires two build attempts, the repair patch file, a
passing test stage, a `TUNED` flag check, a benchmark stage, and a `provenance.json`
manifest with artifact checksums, versions, flags, CVE details, benchmark results,
profile details, and repository details. Small wrappers named `hyperfine`,
`sbuild`, `reprepro`, and `sampler` (the EECS-NTNU pperf command) in the check's
own `PATH` let the benchmark and new stages run offline. The fake hyperfine
records its arguments and runs each command once. The check requires the stock
and tuned commands in the recorded arguments, so a broken benchmark command
fails the check. A second host pass with `--builder sbuild` runs the fake sbuild
command and requires its build, profile, repository, and provenance results.
Run it on a host with a prepared chroot:

```bash
python3 check_pipeline.py --sysroot /path/to/chroot --arch native
```

`check_cve_sandbox.py` is a chroot-backed self-check for the CVE patch path
rule. It creates a source tree with a symlink to a writable path under `/tmp`
and calls the CVE patch applier with the same read-only chroot runner as the
agent. A patch that follows that symlink must be rejected before the runner is
called, with no target file written. A control patch to a regular file must
dry-run and apply through the runner. Run it on a host with a prepared chroot:

```bash
python3 check_cve_sandbox.py --sysroot /path/to/chroot --arch native
```

`check_build_deps_cleanup.py` is a chroot-backed self-check for the saved
package baseline. It uses a fixture that needs `cowsay` and `hello` and runs
two cases. In the first, `install_build_deps` fails after apt changed packages
but before it records them. In the second, a child process runs
`install_build_deps` and the check kills the whole process group when
`apt-get satisfy` has started changing packages. In both cases a fresh agent
must clean up from the saved journal, restore the starting package versions,
and remove the test packages. Run it on a host with a prepared chroot:

```bash
python3 check_build_deps_cleanup.py --sysroot /path/to/chroot
```

`check_launchpad_fallback.py` is a chroot-backed self-check for the real
Launchpad download fallback. It finds a package in the chroot whose installed
version is no longer in the APT repositories. If the chroot is fresh and has no
such package, the check first installs an older version of a package from
Launchpad, then puts it back at the end. Before the upgrade, it checks that
Launchpad still has the old `.deb`. It writes a Build-Depends journal that
marks the old version as changed with no saved backup, then upgrades the
package to an APT version. Cleanup must fail the APT restore, download the old
`.deb` from Launchpad, check its package data, install it, and remove the
journal and backup folder. The check needs network access to Launchpad. Run it
on a host with a prepared chroot:

```bash
python3 check_launchpad_fallback.py --sysroot /path/to/chroot
```

`check_chroot.py` runs all five chroot-backed self-checks in order against one
chroot. When `--sysroot` is not given, it finds the chroot (or chroots) under
the work directory, including per-check subdirectories. Before each check, it
saves the installed package list from `/var/lib/dpkg/status` for each existing
chroot. After each check, it compares the package list and looks for a
Build-Depends journal (`.ryzen-build-deps.json`) or backup folder
(`.ryzen-build-deps-debs`). A chroot with a changed package list or either one
of those is dirty. New chroots created during a check have no saved before list,
so only their journal and backup folder are checked. The script reports
`FAIL: dirty chroot` and exits with code 1 if a check fails or the chroot is
dirty. Pass `--report FILE` to write a JSON report with pass/fail, time per
check, dirty paths, package changes, and host tool versions:

```bash
python3 check_chroot.py --sysroot /path/to/chroot --arch native --report report.json
```

`check_debootstrap_real.py` uses the real Ubuntu mirror and network access with
no mocks. It checks the bundled pinned local keyring SHA-256 and uses real `gpgv`
to verify the Ubuntu `InRelease` signature with that keyring. It downloads,
checksum-verifies, and extracts the real `debootstrap` package, then runs real
`debootstrap` with `--force-check-gpg` and the trusted Ubuntu keyring. It then
installs `build-essential` and `fakeroot` in the new chroot and builds a tiny
fixture package. It verifies the built `.deb` metadata and runs the built binary.
Run it on a host with `gpgv`, `dpkg-deb`, network access, and either root or
working user namespaces:

```bash
python3 check_debootstrap_real.py
```

`check_setup_real.py` runs both setup paths end to end. The Docker stage builds
the repository `Dockerfile` and checks that the image entry point runs `--help`.
In a container, it checks the non-root `builder` user, the `host`/`dpkg`
environment defaults, `gpgv`, and the copied Ubuntu keyring SHA-256. It fetches a
real Ubuntu `InRelease` file and verifies it with `gpgv` and that keyring. It also
builds one small package with `dpkg-buildpackage` inside the container. The
chroot stage runs `check_debootstrap_real.py`. Each stage reports its own pass or
fail, and a failure in one stage does not skip the other. Use `--docker-only` or
`--chroot-only` to run one stage. The Docker stage needs Docker and its daemon.
The chroot stage needs `gpgv`, `dpkg-deb`, network access, and either root or
working user namespaces:

```bash
python3 check_setup_real.py
python3 check_setup_real.py --chroot-only --dist noble
```

`check_releases.py` runs `check_chroot.py` on each supported Ubuntu release:
24.04 LTS (`noble`), 26.04 LTS (`resolute`) and 26.10 (`stonking`). For each
release it reuses `WORK_DIR/sysroot/<series>-<arch>` when the chroot exists.
If not, it builds the chroot first. Each run uses a new timestamped check work
directory under `WORK_DIR/runs/<series>-<arch>/<UTC timestamp>`, and writes its
check report there as `report.json`. Before the runs, it removes chroots and run
folders under `WORK_DIR` that are not for a supported release. The default work
directory is `/tmp/ryzen-chroot-checks`. Pass `--releases` to run only some
releases. Pass `--report FILE` to write a JSON report with pass/fail, time per
check, dirty paths, and tool versions.

Cleanup and retention options:

- `--clean` removes the selected releases' chroots and run folders before the
  run. The chroots are built again from scratch.
- `--keep-runs N` keeps at most the `N` newest run folders for each release and
  target arch. The default is `3`. Use `0` to remove all timestamped run folders.
- `--keep-chroots N` keeps at most the `N` newest chroots for releases that are
  not selected. Selected releases are always kept. The default is `3`. Use `0`
  to remove all chroots that are not selected.

At the end, `check_releases.py` prints a disk-use summary with the size of the
work directory, each chroot, and each run folder. It also adds the summary to
the JSON report under `disk_use` (sizes are in bytes).

```bash
python3 check_releases.py --work-dir /tmp/ryzen-chroot-checks --releases stonking --arch native --report report.json
```

The supported list is the `SUPPORTED_RELEASES` table at the top of
`check_releases.py`. Each row has a codename, a version, and an end-of-life
month, for example `("stonking", "26.10", "2027-07")`. To add a new Ubuntu
release, add one row. At its end-of-life month, remove the row. Use the Ubuntu
releases wiki (`https://wiki.ubuntu.com/Releases`) or the `distro-info-data`
package as the source. The unit tests fail when a row is past its end-of-life
month, so CI shows when the table needs an update.

The test step is a gate. After the build, the agent runs the package's own test
suite on the tuned build. The run counts as a success only when that suite passes.
A failed test or a missing test suite stops the run and exits with code 1. There is
no option to skip the tests.

It uses the first test hook it finds:

1. `--test-cmd CMD`, when you give one;
2. a `Makefile` with a `check` target (or a `test` target) in the source root or in a
   debhelper build directory (`obj-*`);
3. `ctest --output-on-failure` in a build directory with `CTestTestfile.cmake`;
4. `meson test --print-errorlogs` in a build directory with `meson-info/intro-tests.json`;
5. when no hook is found: `dh_auto_test` in the source tree. The agent checks that
   its output shows a test command (for example `make -j2 check`), because
   `dh_auto_test` prints nothing and exits with code 0 when there is no test suite.

The command runs in the source tree, or in the detected `obj-*` directory, inside
the clean chroot when the sandbox is on. Its output goes to `tests.log`.
`DEB_BUILD_OPTIONS` gets no `nocheck`, so the build stage never turns the tests off
by itself.

The gate requires proof that tests ran. A command with exit code 0 must print a
result line from a common test runner. Examples are `PASS: tests/hello-1`,
`# TOTAL: 5`, `1 test passed`, `All 7 tests passed`, `Ran 1 test` with `OK`,
`1 passed`, `100% tests passed`, `Ok: 1`, and `ok 1 - name`. A test line with a
count of zero does not count. Output with no such line fails, even when it is not
empty. So `--test-cmd true`, `--test-cmd "echo hi"`, and an empty `make check`
target fail the gate. A test suite that fails is run one more
time to catch a flaky timing test. If the rerun passes, the run continues and
`stages.tests.flaky` is `true`. `stages.tests.runs` in `state.json` records every
run (`ok`, `reason`, `exit_code`, `log`); the output of the rerun goes to
`tests-rerun.log`. On a failed test or missing test suite, the agent writes
`"ok": false` to `state.json` and stops the run. A build with no test hook fails
with a hint to use `--test-cmd CMD`.

## Flag check

After the build, the agent checks that `-march=<arch>` was really used. For
`--arch native`, GCC records the resolved arch (for example `-march=znver2`), so the
agent asks `gcc -march=native -Q --help=target` for that name and accepts both. It
looks at two sources:

- the built binaries: `readelf -p .GCC.command.line` on each ELF file in the
  extracted `.deb` files (first 400 ELF files);
- the build log of the last successful build: C/C++/Fortran compile commands, and
  all log lines, for `-march=<arch>`.

The agent uses the first source that has data: binary switch records, then compile
commands, then any build log line. It prints one of three results and saves it in
`state.json`:

| Result | `tuned` | Meaning |
| --- | --- | --- |
| `TUNED` | `true` | A binary switch record, a compile command, or (when there is no compile command) a build log line contains the flag. |
| `NOT TUNED` | `false` | Compile commands or switch records exist, but none has the flag. The package ignores `DEB_*_APPEND`. |
| `NOT VERIFIED` | `null` | No compile command, switch record, or matching log line was found. |

## Limits and safety

- Banned flags are removed: `-ffast-math`, `-Ofast`, `-fno-stack-*`,
  `-D_FORTIFY_SOURCE=0` and similar. The LLM cannot re-enable them.
- The agent checks CVE patches and LLM diffs before it applies them. It rejects
  absolute paths, `..`, `debian/changelog`, `.git`, symlinks created or changed by
  the diff, paths that resolve through a source-tree symlink outside the source
  tree, and rename or copy headers in `diff --git` form. Symlinks that resolve
  inside the source tree are allowed. Path checks use normalized paths, so
  `a/./debian/changelog` is still rejected. Hunk content is not read as a header,
  and a hunk with wrong line counts is rejected. The patch must then pass a
  `--dry-run` in the same sandbox. In chroot mode CVE and LLM patches run inside
  the read-only chroot with only the source tree writable (see "Clean chroot").
  With `--sandbox host` the patch runs on the host source tree with the same
  checks.
- `DEB_*_APPEND` reaches packages that use `dpkg-buildflags` through `dh`. A package
  with hand-written `debian/rules` that never calls `dpkg-buildflags` will not get
  the extra flags. The flag check reports this as `NOT TUNED` when compile commands
  are visible in the build log.
- The flag check is a heuristic. Stripped binaries may lose `.GCC.command.line`.
  A quiet build log, a Rust-only build, or a build with wrapped compiler names
  (for example `x86_64-linux-gnu-gcc-15`) can give `NOT VERIFIED` instead of
  `TUNED`. `TUNED` from a binary record is the strongest evidence.
- `znver5` needs GCC 14 or newer. Ubuntu 26.10 has GCC 15.3, so all three targets work.
- Binaries built with `-march=znver*` run only on that CPU generation or newer. Before
  the build, the agent compares `--arch` with the CPU flags in `/proc/cpuinfo` and
  stops when flags are missing (for example `znver4` on a Zen 2 CPU, which crashes
  tests with illegal instructions). Use `--arch native` or `--force-arch`.
- Review every LLM patch and every CVE patch by hand before you publish a package.
  A rejected repair patch is not applied and the run stops; the build output and
  log stay in `WORK_DIR/<package>/` so you can fix it yourself.
- The CVE stage needs network access to the Debian tracker, the Debian archive and
  Launchpad. Without network, the stage is skipped with a message.
- CVE data comes from the Debian tracker, not the Ubuntu CVE tracker. A Debian fixed
  version is not proof that your Ubuntu version lacks the fix, so a CVE can be
  reported as open when Ubuntu already patched it. Check the result by hand.
- Patch selection is a heuristic. Matching uses CVE names in patch names, patch
  bodies and changelogs. A fix that lives in a new upstream release, or a patch
  with no CVE reference, can be reported as `no-patch`.
- Upstream patches often touch files that are missing from release tarballs (for
  example `ChangeLog`). Such patches are reported as `conflict` and not applied.
- Tests run in the build tree in the clean chroot on the tuned objects, not on
  installed packages. A suite that needs installed binaries, root, network access
  or a running service can fail here. Use `--test-cmd CMD` to run a suitable
  command. A package with no test suite cannot pass the run; give `--test-cmd CMD`
  with the package's own tests.
- A package that customizes its test step (an `override_dh_auto_test` with no
  in-tree `check`/`test` target) may need `--test-cmd CMD` for an explicit check.
- The test proof is a heuristic. A command that deliberately prints a fake test
  result line, such as `--test-cmd "echo PASS: ok"`, can still pass the gate.
- PGO runs the workload on the pass-1 binaries, then rebuilds. Pass 2 adds
  `-Wno-error=coverage-mismatch` so configure test programs (`conftest`) can use
  pass-1 profile files that do not match their source; a profile mismatch is a
  hard error in GCC by default. The pass-1 binary should be the same package
  version. A failed PGO step falls back to a normal build.
- The benchmark uses one `hyperfine` run (3 warm-up runs and `--benchmark-runs`
  runs, default 10) on the host with two commands: `stock` uses the host `PATH`,
  and `tuned` puts the extracted binaries first. The command string runs through
  the shell, so pipes and redirects work. The agent runs the first program in
  the command with `--version` for stock and tuned. If the versions differ, or
  both paths resolve to the same binary, the benchmark is skipped and
  `stages.benchmark` records the error and `versions_match`. When `taskset` and
  `os.sched_getaffinity` are available, the agent runs `hyperfine` with `taskset
  -c <cpu>` on the first CPU that the process may use. This reduces scheduling
  noise. `stages.benchmark` records the pinned CPU in `pinned_cpu` (or `null`
  when pinning is not available) and the run count in `runs`. The verdict
  compares the medians from the recorded run times. A 95% range comes from the
  order statistics of each set of runs. The result is reliable only when both
  commands have at least 6 runs and the median gap is larger than the sum of the
  two range half-widths. Otherwise the result is marked noisy (`noisy: true`,
  `reliable: false`, verdict `no reliable difference`). The benchmark JSON goes
  to `bench.json`.
- The clean chroot uses network access to download the base image and packages.
  First creation takes a few minutes and about 2 GB of disk. The chroot is a fixed
  Ubuntu release from `/etc/os-release`; a package that needs a newer `Build-Depends`
  than the release provides still fails in the chroot.
- `--sandbox host` skips the clean chroot. Host libraries can then hide missing
  `Build-Depends` and leak into the result. Do not use it for final packages.

## External tools

The agent calls `sbuild`, `reprepro`, EECS-NTNU pperf (`sampler`), and Linux
`perf` when you install them. It does not install a package for them at runtime.
See "Build tools and local repository" above. For a real sbuild and reprepro
check, install `sbuild` and `reprepro`, prepare an sbuild unshare chroot with
`gcc` and `make`, and run `python3 check_packaging_tools_real.py`.

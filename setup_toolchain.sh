#!/usr/bin/env bash
# Install the build tools for ryzen_pkg_agent.py on Ubuntu 26.10 or 26.04.
# Run as root or with sudo:  sudo bash setup_toolchain.sh
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this script with sudo." >&2
  exit 1
fi

SOURCES=/etc/apt/sources.list.d/ubuntu.sources
if [ ! -f "$SOURCES" ]; then
  echo "$SOURCES not found. This script supports Ubuntu 24.04 and newer (deb822 sources)." >&2
  exit 1
fi

echo "==> Enabling universe and source (deb-src) packages"
sed -i -e 's/^Components: .*/Components: main universe restricted multiverse/' \
       -e 's/^Types: deb$/Types: deb deb-src/' "$SOURCES"

echo "==> Installing build tools"
apt-get update
apt-get install -y --no-install-recommends \
  build-essential dpkg-dev devscripts debhelper fakeroot quilt \
  ccache mold lld \
  cmake ninja-build meson pkg-config autoconf automake libtool \
  gcc g++ gfortran clang rustc cargo \
  hyperfine ca-certificates gpgv git python3 xz-utils \
  sbuild mmdebstrap uidmap reprepro
ccache --max-size=5G || true

echo "==> Tool versions"
gcc --version | head -1
clang --version | head -1
rustc --version
python3 --version
for tool in mold ccache quilt fakeroot hyperfine dpkg-buildpackage sbuild reprepro; do
  if command -v "$tool" >/dev/null; then echo "$tool: $(command -v "$tool")"; else echo "$tool: MISSING"; fi
done

# The agent builds in a clean chroot by default. It needs no extra packages on
# Ubuntu: user namespaces, tar and gcc are enough. It downloads the Ubuntu base
# image and installs the build toolchain inside the chroot on first use.
echo "Done. Run as a normal user:"
echo "  LLM_API_KEY=... python3 ryzen_pkg_agent.py --package gawk --arch znver4"

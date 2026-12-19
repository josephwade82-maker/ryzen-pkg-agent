# Ryzen package agent, based on the latest Ubuntu release (26.10, Stonking Stingray).
# For a long-term support base, change the tag to ubuntu:26.04.
FROM ubuntu:26.10@sha256:29ac5e68db830ab61b7d77c1ffdb78c73f0631de88a5d77bf4399868f64f38dd

ENV DEBIAN_FRONTEND=noninteractive

# Enable universe and source (deb-src) packages.
RUN sed -i -e 's/^Components: .*/Components: main universe restricted multiverse/' \
           -e 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/ubuntu.sources \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential dpkg-dev devscripts debhelper fakeroot quilt \
      ccache mold lld \
      cmake ninja-build meson pkg-config autoconf automake libtool \
      gcc g++ gfortran clang rustc cargo \
      hyperfine ca-certificates git python3 xz-utils \
      sbuild mmdebstrap uidmap reprepro \
 && rm -rf /var/lib/apt/lists/* \
 && ccache --max-size=5G

WORKDIR /opt/ryzen-agent
COPY ryzen_pkg_agent.py cve_patch.py ./

# This container is already a clean environment, and Docker blocks the mounts
# that the chroot sandbox needs. Build directly in the container.
ENV RYZEN_SANDBOX=host
ENV RYZEN_BUILDER=dpkg

# Source packages, logs and .deb files go here. Mount a volume to keep them.
ENV RYZEN_WORK_DIR=/work
VOLUME ["/work"]

ENTRYPOINT ["python3", "/opt/ryzen-agent/ryzen_pkg_agent.py"]
CMD ["--help"]

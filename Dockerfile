# Ryzen package agent, based on Ubuntu 26.10 (Stonking Stingray), an interim release.
# For a long-term support base, change the tag to ubuntu:26.04 and pin its digest.
FROM ubuntu:26.10@sha256:29ac5e68db830ab61b7d77c1ffdb78c73f0631de88a5d77bf4399868f64f38dd

ENV DEBIAN_FRONTEND=noninteractive

# Enable universe and source (deb-src) packages.
RUN sed -i -e 's/^Components: .*/Components: main universe restricted multiverse/' \
           -e 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/ubuntu.sources \
 && apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends \
      build-essential dpkg-dev devscripts debhelper fakeroot quilt \
      ccache mold lld \
      cmake ninja-build meson pkg-config autoconf automake libtool \
      gcc g++ gfortran clang rustc cargo \
      hyperfine ca-certificates gpgv git python3 xz-utils \
      sbuild mmdebstrap uidmap reprepro \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/ryzen-agent
COPY ryzen_pkg_agent.py cve_patch.py ubuntu-archive-keyring.gpg ./

ARG USER_UID=1000
RUN existing="$(getent passwd "${USER_UID}" | cut -d: -f1 || true)" \
 && if [ -n "${existing}" ] && [ "${existing}" != "builder" ]; then \
      usermod --login builder --home "/home/builder" --move-home --shell /bin/bash "${existing}"; \
    elif [ -z "${existing}" ]; then \
      useradd --create-home --uid "${USER_UID}" --shell /bin/bash builder; \
    fi \
 && existing_group="$(getent group "${USER_UID}" | cut -d: -f1 || true)" \
 && if [ -n "${existing_group}" ] && [ "${existing_group}" != "builder" ]; then \
      groupmod --new-name builder "${existing_group}"; \
    fi \
 && mkdir -p /work \
 && chown builder:builder /work
USER builder
RUN ccache --max-size=5G

# This container is already a clean environment, and Docker blocks the mounts
# that the chroot sandbox needs. Build directly in the container.
ENV RYZEN_SANDBOX=host
ENV RYZEN_BUILDER=dpkg

# Source packages, logs and .deb files go here. Mount a volume to keep them.
ENV RYZEN_WORK_DIR=/work
VOLUME ["/work"]

ENTRYPOINT ["python3", "/opt/ryzen-agent/ryzen_pkg_agent.py"]
CMD ["--help"]

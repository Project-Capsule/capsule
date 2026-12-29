# Build the Capsule microVM vmlinux from upstream Linux 6.1 LTS.
#
# Uses the Firecracker CI 6.1 config as the baseline (see kernel/config)
# with Capsule's extra virtio filesystem transports enabled as built-ins.
# The resulting uncompressed vmlinux ELF is what vmm/boot loads.
FROM --platform=linux/amd64 debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
      bc \
      bison \
      flex \
      libelf-dev \
      libssl-dev \
      cpio \
      xz-utils \
      ca-certificates \
      wget \
    && rm -rf /var/lib/apt/lists/*

ARG KERNEL_VERSION=6.1.128
WORKDIR /src
RUN wget -q "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${KERNEL_VERSION}.tar.xz" \
    && tar -xf "linux-${KERNEL_VERSION}.tar.xz" \
    && rm "linux-${KERNEL_VERSION}.tar.xz"

WORKDIR /src/linux-6.1.128
COPY config .config
COPY patches /tmp/patches
RUN for p in /tmp/patches/*.patch; do patch -p1 < "$p"; done \
    && make olddefconfig \
    && make -j"$(nproc)" vmlinux \
    && cp vmlinux /vmlinux

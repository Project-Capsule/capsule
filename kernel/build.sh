#!/bin/bash
# build.sh — build the Capsule microVM kernel (uncompressed x86_64 vmlinux)
# in a local Docker container and copy it to build/vmlinux.
#
# Usage:
#   kernel/build.sh            # build build/vmlinux if missing/stale
#   FORCE=1 kernel/build.sh    # force rebuild
#   VMLINUX=/path/to/vmlinux kernel/build.sh  # use an existing artifact
#
# The kernel config lives in kernel/config: the Firecracker CI 6.1 config
# (provenance: extracted from the prior downloaded vmlinux-6.1.128 IKCONFIG)
# plus CONFIG_NET_9P / CONFIG_NET_9P_VIRTIO / CONFIG_9P_FS /
# CONFIG_9P_FS_POSIX_ACL / CONFIG_VIRTIO_FS / CONFIG_FUSE_FS = y for
# image-as-rootfs microVMs.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$REPO_ROOT/build"
OUT="$BUILD_DIR/vmlinux"
CONFIG="$REPO_ROOT/kernel/config"
DOCKERFILE="$REPO_ROOT/kernel/Dockerfile"
TAG="capsule/kernel-build:6.1.128"

mkdir -p "$BUILD_DIR"

if [ -n "${VMLINUX:-}" ]; then
  [ -f "$VMLINUX" ] || { echo "kernel/build.sh: VMLINUX=$VMLINUX not found" >&2; exit 1; }
  cp -f "$VMLINUX" "$OUT"
  echo "kernel/build.sh: copied $VMLINUX -> $OUT"
  exit 0
fi

fresh=1
for dep in "$CONFIG" "$DOCKERFILE" "$0" "$REPO_ROOT"/kernel/patches/*.patch; do
  [ -e "$dep" ] || continue
  if [ ! "$OUT" -nt "$dep" ]; then fresh=0; break; fi
done
if [ "${FORCE:-0}" != "1" ] && [ -f "$OUT" ] && [ "$fresh" = "1" ]; then
  echo "kernel/build.sh: $OUT is up to date"
  exit 0
fi

echo "==> Building kernel image $TAG (linux/amd64)"
docker buildx build \
  --platform=linux/amd64 \
  -f "$DOCKERFILE" \
  -t "$TAG" \
  --load \
  "$REPO_ROOT/kernel"

CID=$(docker create --platform=linux/amd64 "$TAG" /bin/true)
trap 'docker rm -f "$CID" >/dev/null 2>&1 || true' EXIT
docker cp "$CID:/vmlinux" "$OUT"
docker rm -f "$CID" >/dev/null
trap - EXIT
chmod 0644 "$OUT"
ls -lh "$OUT"

# Capsule microVM kernel

`image/Dockerfile` ships an uncompressed x86_64 `vmlinux` at
`/usr/share/capsule/vmlinux` for MicroVM workloads. It is built from this
directory rather than downloaded as a prebuilt artifact.

## Provenance and config delta

`config` starts from the Firecracker CI 6.1.128 kernel config (extracted from
the previously bundled `vmlinux-6.1.128` embedded IKCONFIG blob), with these
built-in (`=y`, not modules — the VM has no module loader) additions:

- `CONFIG_NET_9P=y`, `CONFIG_NET_9P_VIRTIO=y`, `CONFIG_9P_FS=y`, `CONFIG_9P_FS_POSIX_ACL=y` — 9p rootfs transport
- `CONFIG_VIRTIO_FS=y`, `CONFIG_FUSE_FS=y` — virtio-fs rootfs transport
- Kept from the baseline: `CONFIG_CGROUP_BPF=y` (legacy runc path),
  `CONFIG_VIRTIO_MMIO=y`, `CONFIG_VIRTIO_BLK/NET/VSOCKETS`, `CONFIG_SERIAL_8250*`,
  `CONFIG_EXT4_FS`, `CONFIG_DEVTMPFS`, `CONFIG_BLK_DEV_INITRD`/`CONFIG_RD_GZIP`,
  `CONFIG_IKCONFIG`.

`patches/acpi-skip-pci-config-space.patch` fixes ACPICA on this config:
because `CONFIG_PCI=n`, `ACPI_PCI_CONFIGURED` is undefined, so
`acpi_ev_install_region_handlers()` rejects its own default PCI_CONFIG space
entry with `AE_BAD_PARAMETER` and Linux refuses to load ACPI tables at all
(hiding the LNRO0005 virtio-mmio devices). The patch skips that entry.

## Build

```sh
make vmlinux          # builds via kernel/Dockerfile, writes build/vmlinux
VMLINUX=/path/to/vmlinux make image   # use a prebuilt artifact instead
```

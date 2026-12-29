// Package vmm is an in-process KVM microVM engine written in pure Go. It
// starts and runs one or more Linux x86_64 microVMs inside the calling
// process using /dev/kvm ioctls, an ELF vmlinux loader, ACPI/boot protocol
// tables, virtio-mmio devices (block, net, vsock, 9p), and a 16550 serial
// console. It has no dependency on any other Capsule package and imports only
// the standard library plus golang.org/x/sys.
//
// The public API is deliberately generic: a Config describes the machine,
// New validates it, Start boots the vCPUs, Wait reports guest exit, Stop /
// Shutdown tear everything down, and DialVsock opens a host-side stream to a
// guest vsock port.
package vmm

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

// BlockDevice describes a raw file or block device to expose to the guest as
// a virtio-blk drive. Devices are attached in slice order, so the first becomes
// /dev/vda, the second /dev/vdb, and so on.
type BlockDevice struct {
	// Path is the host path to a regular file or block device.
	Path string
	// ReadOnly opens the backing device read-only and advertises
	// VIRTIO_BLK_F_RO to the guest.
	ReadOnly bool
}

// ShareTransport selects the virtio transport used to export a directory
// share to the guest.
type ShareTransport int

const (
	// Share9P exports over virtio-9p (the default when Transport is zero).
	Share9P ShareTransport = iota
	// ShareVirtioFS exports over virtio-fs (FUSE over a virtqueue).
	ShareVirtioFS
)

// Share describes a host directory exported to the guest with the given mount
// tag, over virtio-9p or virtio-fs.
type Share struct {
	// Tag is the mount tag visible to the guest (e.g. "capsule-rootfs").
	Tag string
	// Path is the host directory to export.
	Path string
	// Transport selects 9p or virtio-fs. Zero means Share9P.
	Transport ShareTransport
}

// Config describes a microVM to be created by New.
type Config struct {
	// VCPUs is the number of virtual CPUs (1..32).
	VCPUs int
	// MemoryMiB is the guest RAM size in MiB (minimum 64). RAM up to the
	// 768 MiB MMIO hole at 0xd0000000 is placed low; additional RAM resumes
	// at 4 GiB.
	MemoryMiB uint64
	// KernelPath is the path to an uncompressed x86_64 vmlinux ELF image.
	KernelPath string
	// Cmdline is the kernel command line (without trailing NUL).
	Cmdline string
	// InitrdPath is an optional initramfs archive (cpio newc, optionally
	// gzip-compressed) loaded into guest RAM and passed via boot_params
	// ramdisk_image/ramdisk_size.
	InitrdPath string
	// BlockDevices are attached in order as virtio-blk drives.
	BlockDevices []BlockDevice
	// TapName is an existing Linux TAP interface name to attach virtio-net
	// to. Empty disables the network device.
	TapName string
	// MAC is the guest network interface MAC address ("aa:bb:cc:dd:ee:ff").
	// Required when TapName is set.
	MAC string
	// VsockGuestCID is the guest context ID advertised by virtio-vsock.
	// Zero defaults to 3; CIDs 0, 1 and 2 are reserved.
	VsockGuestCID uint64
	// Shares are exported to the guest via virtio-9p.
	Shares []Share
	// Serial receives bytes written to COM1 (the guest's console). Nil
	// discards serial output.
	Serial io.Writer
}

// MaxVCPUs is the largest number of vCPUs the ACPI MADT / engine supports.
const MaxVCPUs = 32

// MaxDevices is the number of virtio-mmio slots available with the x86 ISA
// IRQ window used by the engine (IRQs 5..23).
const MaxDevices = 19

// MaxCmdlineLen mirrors the Linux x86 boot protocol command-line limit
// (including the trailing NUL).
const MaxCmdlineLen = 2048

// Validate checks the configuration for structural errors before any KVM or
// host resource is touched. It intentionally does not stat files; path
// failures are reported by Start so validation stays cheap and side-effect
// free.
func (c Config) Validate() error {
	if c.VCPUs < 1 || c.VCPUs > MaxVCPUs {
		return fmt.Errorf("vmm: vcpus must be between 1 and %d (got %d)", MaxVCPUs, c.VCPUs)
	}
	if c.MemoryMiB < 64 {
		return fmt.Errorf("vmm: memory_mib must be at least 64 (got %d)", c.MemoryMiB)
	}
	if c.MemoryMiB > 1<<20 {
		return fmt.Errorf("vmm: memory_mib %d is unreasonably large", c.MemoryMiB)
	}
	if c.KernelPath == "" {
		return errors.New("vmm: kernel path is required")
	}
	if len(c.Cmdline) >= MaxCmdlineLen {
		return fmt.Errorf("vmm: kernel cmdline too long (%d bytes, max %d)", len(c.Cmdline), MaxCmdlineLen-1)
	}
	for i, sh := range c.Shares {
		if sh.Transport != Share9P && sh.Transport != ShareVirtioFS {
			return fmt.Errorf("vmm: share %d (%q) has invalid transport %d", i, sh.Tag, sh.Transport)
		}
	}
	for i, b := range c.BlockDevices {
		if b.Path == "" {
			return fmt.Errorf("vmm: block device %d has empty path", i)
		}
	}
	if c.TapName != "" {
		if len(c.TapName) > 15 {
			return fmt.Errorf("vmm: tap interface name %q exceeds 15 characters", c.TapName)
		}
		if c.MAC == "" {
			return errors.New("vmm: mac address is required when tap_name is set")
		}
	}
	if c.MAC != "" {
		hw, err := net.ParseMAC(c.MAC)
		if err != nil || len(hw) != 6 {
			return fmt.Errorf("vmm: invalid MAC address %q", c.MAC)
		}
	}
	if c.VsockGuestCID != 0 && c.VsockGuestCID <= 2 {
		return fmt.Errorf("vmm: vsock guest CID %d is reserved (0, 1, 2 are reserved)", c.VsockGuestCID)
	}
	seenTags := make(map[string]bool, len(c.Shares))
	for i, s := range c.Shares {
		if s.Tag == "" {
			return fmt.Errorf("vmm: share %d has empty tag", i)
		}
		if len(s.Tag) > 1024 {
			return fmt.Errorf("vmm: share %d tag is too long", i)
		}
		if s.Path == "" {
			return fmt.Errorf("vmm: share %d (%q) has empty path", i, s.Tag)
		}
		if strings.ContainsAny(s.Tag, ",\x00") {
			return fmt.Errorf("vmm: share tag %q contains forbidden characters", s.Tag)
		}
		if seenTags[s.Tag] {
			return fmt.Errorf("vmm: duplicate share tag %q", s.Tag)
		}
		seenTags[s.Tag] = true
	}
	deviceCount := len(c.BlockDevices) + len(c.Shares) + 1 // +1 for vsock
	if c.TapName != "" {
		deviceCount++
	}
	if deviceCount > MaxDevices {
		return fmt.Errorf("vmm: too many virtio-mmio devices: %d (max %d)", deviceCount, MaxDevices)
	}
	return nil
}

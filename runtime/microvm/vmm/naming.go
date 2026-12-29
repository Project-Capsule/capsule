package vmm

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	capsulev1 "github.com/geekgonecrazy/capsule/models/capsule/v1"
)

// Metadata constants for per-VM network identity. Kept in a build-tag-free
// file so the deterministic naming/IP logic is testable on any host.
const (
	bridgeName      = "br0"
	vmSubnetGateway = "172.20.0.1"
	vmSubnetMask    = "255.255.0.0"
	vmThirdOctet    = 254 // 172.20.254.0/24 — isolates VM IPs from CNI's container pool
)

// tapName returns a <=15 char Linux interface name for a VM, derived
// deterministically from the workload name so teardown works even after
// capsuled restarts.
func tapName(workload string) string {
	sum := sha256.Sum256([]byte(workload))
	return "kv-" + hex.EncodeToString(sum[:4]) // 11 chars total
}

// macForName returns a locally-administered MAC derived deterministically
// from the workload name. First byte sets the locally-administered bit
// and clears the multicast bit (0x02).
func macForName(workload string) string {
	sum := sha256.Sum256([]byte(workload))
	b := sum[:6]
	b[0] = (b[0] & 0xFE) | 0x02
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], b[3], b[4], b[5])
}

// guestIPFor deterministically picks 172.20.254.X for a VM based on its
// name. Collisions are possible at homelab scale but unlikely; if we hit
// one in practice we'll add a real IPAM.
func guestIPFor(workload string) string {
	sum := sha256.Sum256([]byte(workload))
	// Use two bytes of hash to pick .2 .. .253.
	host := int(sum[0])<<8 | int(sum[1])
	host = (host % 252) + 2
	return fmt.Sprintf("172.20.%d.%d", vmThirdOctet, host)
}

// kernelIPArg builds the value for the kernel's ip= option.
// Format: client-ip::server-ip:netmask:hostname:device:autoconf
func kernelIPArg(guestIP string) string {
	return fmt.Sprintf("ip=%s::%s:%s::eth0:off", guestIP, vmSubnetGateway, vmSubnetMask)
}

// RootfsTransportEnv overrides the default image-mode rootfs transport
// ("9p", "virtiofs", or "legacy"). Per-workload MicroVMSpec.rootfs_transport
// takes precedence when set.
const RootfsTransportEnv = "CAPSULE_VM_ROOTFS_TRANSPORT"

// defaultRootfsTransport is the built-in image-mode transport.
const defaultRootfsTransport = "virtiofs"

// resolveRootfsTransport picks the image-mode rootfs transport: per-spec
// rootfs_transport, then CAPSULE_VM_ROOTFS_TRANSPORT, then the built-in
// default. "legacy" selects the pre-image-rootfs shared-rootfs + runc path.
func resolveRootfsTransport(spec *capsulev1.MicroVMSpec) (string, error) {
	v := strings.ToLower(strings.TrimSpace(spec.GetRootfsTransport()))
	if v == "" {
		v = strings.ToLower(strings.TrimSpace(os.Getenv(RootfsTransportEnv)))
	}
	if v == "" {
		v = defaultRootfsTransport
	}
	switch v {
	case "9p", "virtiofs", "legacy":
		return v, nil
	default:
		return "", fmt.Errorf("unsupported rootfs_transport %q (want 9p, virtiofs, or legacy)", v)
	}
}

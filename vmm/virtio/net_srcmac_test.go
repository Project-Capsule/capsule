package virtio

import (
	"testing"
)

// Source-MAC pinning in the TX path (audit finding 18, in-engine half): a
// guest transmitting with another workload's MAC is impersonating it on the
// bridge. The engine drops such frames before they reach the TAP, so the
// guarantee holds even on hosts without nftables/ebtables.
func TestNetTXDropsSpoofedSourceMAC(t *testing.T) {
	mem := make([]byte, 0x30000)
	backend := newFakeBackend()
	mac := [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	dev := NewNetDevice(SliceMemory(mem), backend, mac)
	dev.Activate()
	defer dev.Close()

	tx := dev.Queues()[1]
	tx.MaxSize, tx.Size, tx.Ready = 4, 4, true
	tx.DescAddr, tx.AvailAddr, tx.UsedAddr = 0x4000, 0x5000, 0x6000
	tx.mem = SliceMemory(mem)
	tx.InitIndices()

	postTx := func(srcMAC [6]byte, bufAddr uint64) {
		hdr := make([]byte, VirtioNetHdrLen)
		frame := append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, srcMAC[:]...)
		frame = append(frame, 0x08, 0x00)
		copy(mem[bufAddr:], append(hdr, frame...))
		binaryPutU64(mem, 0x4000, bufAddr)
		binaryPutU32(mem, 0x4008, uint32(VirtioNetHdrLen+len(frame)))
		binaryPutU16(mem, 0x400c, 0)
		binaryPutU16(mem, 0x400e, 0)
		binaryPutU16(mem, 0x5004, 0)
		binaryPutU16(mem, 0x5002, 1)
		dev.Notify(1)
	}

	// A frame with the VM's own MAC is forwarded.
	own := mac
	postTx(own, 0x10000)
	// A frame with a SPOOFED MAC (another workload's identity) is dropped.
	spoof := [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x66}
	postTx(spoof, 0x11000)

	backend.mu.Lock()
	wrote := len(backend.wrote)
	var src [6]byte
	if wrote == 1 {
		copy(src[:], backend.wrote[0][6:12])
	}
	backend.mu.Unlock()
	if wrote != 1 {
		t.Fatalf("backend received %d frames, want 1 (the own-MAC frame)", wrote)
	}
	if src != mac {
		t.Fatalf("forwarded frame source MAC = %x, want the configured MAC %x", src, mac)
	}
}

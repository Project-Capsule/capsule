package virtio

import (
	"encoding/binary"
	"testing"
)

func TestNetTXDropsOversizedAndRuntFrames(t *testing.T) {
	mem := make([]byte, 0x40000)
	backend := newFakeBackend()
	dev := NewNetDevice(SliceMemory(mem), backend, [6]byte{2, 0, 0, 0, 0, 1})
	defer dev.Close()

	tx := dev.Queues()[1]
	tx.MaxSize, tx.Size, tx.Ready = 8, 8, true
	tx.DescAddr, tx.AvailAddr, tx.UsedAddr = 0x1000, 0x2000, 0x3000
	tx.InitIndices()

	const dataAddr = 0x10000
	send := func(totalLen int, frame []byte) {
		t.Helper()
		slot := binary.LittleEndian.Uint16(mem[0x2002:])
		slot %= 8
		copy(mem[dataAddr:dataAddr+totalLen], make([]byte, totalLen))
		if frame != nil {
			copy(mem[dataAddr+VirtioNetHdrLen:], frame)
		}
		writeDescRaw(mem, 0x1000, slot, dataAddr, uint32(totalLen), 0, 0)
		binary.LittleEndian.PutUint16(mem[0x2004+int(slot)*2:], slot)
		binary.LittleEndian.PutUint16(mem[0x2002:], binary.LittleEndian.Uint16(mem[0x2002:])+1)
		dev.Notify(1)
	}

	// Oversized: advertised MTU 1500 + Ethernet 14 + vnet header 12 = 1526 max.
	send(netMaxTxChain+32, make([]byte, netMaxTxChain+32-VirtioNetHdrLen))
	// Runt: a 5-byte Ethernet payload after the virtio net header.
	send(VirtioNetHdrLen+5, []byte{1, 2, 3, 4, 5})
	backend.mu.Lock()
	if len(backend.wrote) != 0 {
		backend.mu.Unlock()
		t.Fatalf("oversized/runt TX frames forwarded: %d", len(backend.wrote))
	}
	backend.mu.Unlock()

	// Valid minimum 14-byte Ethernet frame is still accepted. The source
	// MAC must be the device's configured MAC (finding 18 TX pin).
	good := make([]byte, netMinFrameLen)
	copy(good[6:12], []byte{2, 0, 0, 0, 0, 1})
	for i := range good[:6] {
		good[i] = byte(i + 1)
	}
	send(VirtioNetHdrLen+len(good), good)
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.wrote) != 1 || string(backend.wrote[0]) != string(good) {
		t.Fatalf("valid frame not forwarded: %v", backend.wrote)
	}
	// All three chains were completed to the used ring (dropped ones with used
	// length 0) so the guest is never wedged.
	if got := binary.LittleEndian.Uint16(mem[0x3002:]); got != 3 {
		t.Fatalf("used idx = %d, want 3", got)
	}
}

package virtio

import (
	"encoding/binary"
	"testing"
)

func TestVsockTXRejectsOversizedChainBeforeRead(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()

	// Point a single guest TX descriptor at a chain length far larger than
	// header+max payload. The descriptor length alone must be rejected before
	// ReadAll/copying (the backing memory is much smaller than that length,
	// so reading it would fail too, but the point is we never allocate).
	binary.LittleEndian.PutUint64(h.mem[vsockDescTx:], vsockTxBuf)
	binary.LittleEndian.PutUint32(h.mem[vsockDescTx+8:], uint32(VsockHeaderSize+VsockMaxPayload+1))
	binary.LittleEndian.PutUint16(h.mem[vsockDescTx+12:], 0)
	binary.LittleEndian.PutUint16(h.mem[vsockDescTx+14:], 0)
	binary.LittleEndian.PutUint16(h.mem[vsockAvailTx+4:], 0)
	binary.LittleEndian.PutUint16(h.mem[vsockAvailTx+2:], 1)
	h.dev.Notify(1)

	if got := binary.LittleEndian.Uint16(h.mem[vsockUsedTx+2:]); got != 1 {
		t.Fatalf("over-cap TX chain not returned to used ring: used idx=%d", got)
	}
	if _, usedLen := usedElemAt(h.mem, vsockUsedTx, 0); usedLen != 0 {
		t.Fatalf("over-cap TX used len = %d, want 0", usedLen)
	}
}

func usedElemAt(mem []byte, usedBase int, i int) (uint32, uint32) {
	off := usedBase + 4 + i*8
	return binary.LittleEndian.Uint32(mem[off:]), binary.LittleEndian.Uint32(mem[off+4:])
}

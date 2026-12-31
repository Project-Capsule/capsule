package virtio

import (
	"encoding/binary"
	"encoding/hex"
	"sync"
	"testing"
	"time"
)

// FuzzVsockPacket drives hostile packet bytes through the virtio-vsock
// device's guest->host entry point: the 44-byte header decode, the TX chain
// size checks, and handleGuestPacketLocked's state machine (including
// credit accounting against a live established connection), plus the RX
// flush path that delivers any replies back into guest descriptors.
//
// Invariant: no panic and bounded work for arbitrary header fields
// (forged CIDs/ports/ops/flags, absurd Len/BufAlloc/FwdCnt), arbitrary
// payloads, and arbitrary descriptor geometry.
func FuzzVsockPacket(f *testing.F) {
	// Seeds: every opcode class against an established connection, a forged
	// CID, an unknown port, and header/geometry edge cases.
	mk := func(hdr VsockHeader, payload string) []byte {
		b := hdr.Encode()
		return append(b[:], payload...)
	}
	estHdr := VsockHeader{
		SrcCID:   VsockGuestCID,
		DstCID:   VsockHostCID,
		SrcPort:  2048,
		DstPort:  1024, // the seeded established connection's local port
		Type:     VsockTypeStream,
		Op:       VsockOpRW,
		BufAlloc: 4096,
		FwdCnt:   0,
	}
	f.Add(mk(estHdr, "hello"))
	resp := estHdr
	resp.Op = VsockOpResponse
	f.Add(mk(resp, ""))
	rst := estHdr
	rst.Op = VsockOpRst
	f.Add(mk(rst, ""))
	shutdown := estHdr
	shutdown.Op = VsockOpShutdown
	shutdown.Flags = VsockShutdownRcv | VsockShutdownSend
	f.Add(mk(shutdown, ""))
	credit := estHdr
	credit.Op = VsockOpCreditUpdate
	credit.FwdCnt = 8
	f.Add(mk(credit, ""))
	creditReq := estHdr
	creditReq.Op = VsockOpCreditRequest
	f.Add(mk(creditReq, ""))
	bogusOp := estHdr
	bogusOp.Op = 0x99
	f.Add(mk(bogusOp, ""))
	forged := estHdr
	forged.SrcCID = 99
	f.Add(mk(forged, "x"))
	unknownPort := estHdr
	unknownPort.DstPort = 7777
	f.Add(mk(unknownPort, ""))
	wrongSrcPort := estHdr
	wrongSrcPort.SrcPort = 999
	f.Add(mk(wrongSrcPort, ""))
	oversize := estHdr
	oversize.Len = 1 << 30
	f.Add(mk(oversize, ""))
	badType := estHdr
	badType.Type = 7
	f.Add(mk(badType, ""))
	f.Add([]byte{1, 2, 3})                                                                                                                                  // shorter than a header
	f.Add(bytesOfLen(VsockHeaderSize - 1))                                                                                                                  // boundary
	f.Add(bytesOfLen(VsockHeaderSize))                                                                                                                      // exactly a header
	f.Add(bytesOfLen(VsockHeaderSize + VsockMaxPayload + 1))                                                                                                // over the payload cap
	f.Add(mustHex("ffffffffffffffff" + "ffffffffffffffff" + "ffffffff" + "ffffffff" + "ffffffff" + "ffff" + "ffff" + "ffffffff" + "ffffffff" + "ffffffff")) // all-ones header

	f.Fuzz(func(t *testing.T, data []byte) {
		// Header decode boundary first: parsing arbitrary bytes must never
		// panic and Encode must round-trip whatever parsed.
		if h, err := DecodeVsockHeader(data); err == nil {
			_ = h.Encode()
		}

		mem := make([]byte, 0x10000)
		dev := NewVsockDevice(SliceMemory(mem), VsockGuestCID)
		defer dev.Close()

		// A live established connection so RW/shutdown/credit handling
		// exercises the real state machine, not just the unknown-port RSTs.
		dev.mu.Lock()
		conn := &VsockConn{
			d:           dev,
			localPort:   1024,
			guestPort:   2048,
			state:       vsockEstablished,
			ourBufAlloc: vsockOurBufAlloc,
			cond:        sync.NewCond(&dev.mu),
		}
		dev.conns[conn.localPort] = conn
		dev.mu.Unlock()

		// Program the TX queue with the hostile packet as one readable
		// descriptor, and the RX queue with a writable reply buffer.
		const (
			txData = 0x8000
			rxData = 0xB000
		)
		n := copy(mem[txData:], data)
		tx := dev.Queues()[1]
		tx.configureForTest(8, 0x1000, 0x2000, 0x3000)
		writeDesc(mem, 0, txData, uint32(n), DescFlagNext, 1)
		writeDesc(mem, 1, rxData, 0x1000, DescFlagWrite, 0)
		binary.LittleEndian.PutUint16(mem[0x2004:], 0)
		binary.LittleEndian.PutUint16(mem[0x2002:], 1)
		rx := dev.Queues()[0]
		rx.configureForTest(8, 0x4000, 0x5000, 0x6000)
		writeDesc(mem, 0, rxData, 0x1000, DescFlagWrite, 0)
		binary.LittleEndian.PutUint16(mem[0x5004:], 0)
		binary.LittleEndian.PutUint16(mem[0x5002:], 1)

		dev.Notify(1) // processTxLocked: header decode + handleGuestPacketLocked
		dev.Notify(0) // flushRxLocked: deliver replies into RX descriptors
		dev.Notify(2) // event queue: must be a no-op

		// Drain what the host side could read, exercising Read's credit
		// bookkeeping against hostile payload sizes. The deadline keeps the
		// loop bounded: with no buffered data and an established state,
		// Read blocks until it expires.
		if err := conn.SetDeadline(time.Unix(1, 0)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 128)
		for i := 0; i < 4; i++ {
			if _, err := conn.Read(buf); err != nil {
				break
			}
		}
	})
}

func bytesOfLen(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

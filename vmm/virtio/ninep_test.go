package virtio

import (
	"encoding/binary"
	"io"
	"testing"
	"time"
)

func TestNinePTagConfigAndVersionExchange(t *testing.T) {
	root := t.TempDir()
	mem := make([]byte, 0x40000)
	dev := NewNinePDevice(SliceMemory(mem), "capsule-payload", root, 0, 0)
	dev.Activate()
	defer dev.Close()

	// Config space: le16 tag length + tag bytes.
	var cfg [2 + len("capsule-payload")]byte
	dev.ReadConfig(0, cfg[:])
	if got := binary.LittleEndian.Uint16(cfg[0:2]); got != uint16(len("capsule-payload")) {
		t.Fatalf("tag_len = %d", got)
	}
	if string(cfg[2:]) != "capsule-payload" {
		t.Fatalf("tag = %q", cfg[2:])
	}
	if dev.Features()&ninePFeatureMountTag == 0 || dev.Features()&FeatureVersion1 == 0 {
		t.Fatalf("missing required 9p features: %#x", dev.Features())
	}

	// Build a Tversion request (size, type=100, tag, msize, version string).
	version := "9P2000.L"
	msgSize := 4 + 1 + 2 + 4 + 2 + len(version)
	req := make([]byte, msgSize)
	binary.LittleEndian.PutUint32(req[0:4], uint32(msgSize))
	req[4] = 100 // Tversion
	binary.LittleEndian.PutUint16(req[5:7], 1)
	binary.LittleEndian.PutUint32(req[7:11], 65536)
	binary.LittleEndian.PutUint16(req[11:13], uint16(len(version)))
	copy(req[13:], version)

	// Descriptor 0: readable request; descriptor 1: writable reply buffer.
	const descAddr = 0x1000
	const availAddr = 0x2000
	const usedAddr = 0x3000
	const reqAddr = 0x10000
	const repAddr = 0x11000
	const repCap = 4096
	copy(mem[reqAddr:], req)
	binary.LittleEndian.PutUint64(mem[descAddr:], reqAddr)
	binary.LittleEndian.PutUint32(mem[descAddr+8:], uint32(len(req)))
	binary.LittleEndian.PutUint16(mem[descAddr+12:], DescFlagNext)
	binary.LittleEndian.PutUint16(mem[descAddr+14:], 1)
	binary.LittleEndian.PutUint64(mem[descAddr+16:], repAddr)
	binary.LittleEndian.PutUint32(mem[descAddr+24:], repCap)
	binary.LittleEndian.PutUint16(mem[descAddr+28:], DescFlagWrite)
	binary.LittleEndian.PutUint16(mem[descAddr+30:], 0)
	binary.LittleEndian.PutUint16(mem[availAddr+4:], 0)
	binary.LittleEndian.PutUint16(mem[availAddr+2:], 1)

	q := dev.Queues()[0]
	q.DescAddr, q.AvailAddr, q.UsedAddr = descAddr, availAddr, usedAddr
	q.Size = 8
	q.Ready = true
	q.InitIndices()

	dev.Notify(0)
	deadline := time.Now().Add(2 * time.Second)
	for {
		dev.mu.Lock()
		used := binary.LittleEndian.Uint16(mem[usedAddr+2:])
		dev.mu.Unlock()
		if used == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for 9p reply")
		}
		time.Sleep(time.Millisecond)
	}
	dev.mu.Lock()
	usedLen := binary.LittleEndian.Uint32(mem[usedAddr+8:])
	if usedLen < 13 {
		dev.mu.Unlock()
		t.Fatalf("short 9p reply: %d", usedLen)
	}
	reply := append([]byte(nil), mem[repAddr:repAddr+usedLen]...)
	dev.mu.Unlock()
	if gotSize := binary.LittleEndian.Uint32(reply[0:4]); int(gotSize) != len(reply) {
		t.Fatalf("reply size field %d, actual %d", gotSize, len(reply))
	}
	if reply[4] != 101 { // Rversion
		t.Fatalf("reply type = %d, want Rversion(101)", reply[4])
	}
	if gotTag := binary.LittleEndian.Uint16(reply[5:7]); gotTag != 1 {
		t.Fatalf("reply tag = %d", gotTag)
	}
	if gotVer := string(reply[13:]); gotVer != version {
		t.Fatalf("negociated version = %q, want %q", gotVer, version)
	}
	_ = io.EOF // keep io import meaningful if assertions evolve
}

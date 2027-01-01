package virtio

import (
	"encoding/binary"
	"testing"
	"time"
)

// FuzzNinepRequests drives hostile bytes through the virtio-9p device's
// request path: framing/tag parsing in Notify, the request-size/queue-cap
// rejectors, and the confined backend's request handlers reached through
// the p9 server over the device's pipes. Random byte soup must never panic,
// must always complete its chain within a bounded deadline, and must never
// wedge the device: after the hostile message a well-formed Tversion still
// completes, either normally or as the Rlerror EIO of a dead device.
func FuzzNinepRequests(f *testing.F) {
	// Seeds: complete raw messages (size|type|tag|body) for every opcode
	// class the device and confined backend handle, plus garbage. Each seed
	// is exactly the bytes one guest descriptor chain would carry.
	mkMsg := func(typ byte, body []byte) []byte {
		msg := make([]byte, 7+len(body))
		binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
		msg[4] = typ
		binary.LittleEndian.PutUint16(msg[5:7], 0) // tag
		copy(msg[7:], body)
		return msg
	}
	version := mkMsg(100, p9StrBody(nil, 65536, "9P2000.L"))
	attach := func() []byte {
		b := make([]byte, 0, 18)
		var tmp [8]byte
		binary.LittleEndian.PutUint32(tmp[0:4], 1)
		binary.LittleEndian.PutUint32(tmp[4:8], 0xffffffff)
		b = append(b, tmp[:]...)
		b = p9AppendString(b, "")
		b = p9AppendString(b, "")
		binary.LittleEndian.PutUint32(tmp[0:4], 0)
		b = append(b, tmp[0:4]...)
		return mkMsg(104, b)
	}()
	walk := func() []byte {
		b := make([]byte, 10)
		binary.LittleEndian.PutUint32(b[0:4], 1)
		binary.LittleEndian.PutUint32(b[4:8], 2)
		binary.LittleEndian.PutUint16(b[8:10], 1)
		return mkMsg(110, p9AppendString(b, "f"))
	}()
	getattr := func() []byte {
		b := make([]byte, 12)
		binary.LittleEndian.PutUint32(b[0:4], 2)
		binary.LittleEndian.PutUint64(b[4:12], 0x7ff)
		return mkMsg(24, b)
	}()
	lopen := func() []byte {
		b := make([]byte, 8)
		binary.LittleEndian.PutUint32(b[0:4], 2)
		return mkMsg(12, b)
	}()
	read := func() []byte {
		b := make([]byte, 23)
		binary.LittleEndian.PutUint32(b[0:4], 2)
		binary.LittleEndian.PutUint32(b[19:23], 4096)
		return mkMsg(116, b)
	}()
	readdir := func() []byte {
		b := make([]byte, 23)
		binary.LittleEndian.PutUint32(b[0:4], 1)
		binary.LittleEndian.PutUint32(b[19:23], 4096)
		return mkMsg(40, b)
	}()
	symlink := func() []byte {
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b[0:4], 1)
		b = p9AppendString(b, "evil")
		b = p9AppendString(b, "/etc/shadow")
		var gid [4]byte
		return mkMsg(16, append(b, gid[:]...))
	}()
	unlinkat := func() []byte {
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b[0:4], 1)
		b = p9AppendString(b, "f")
		var fl [4]byte
		return mkMsg(76, append(b, fl[:]...))
	}()
	clunk := func() []byte {
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b[0:4], 2)
		return mkMsg(120, b)
	}()
	flush := func() []byte {
		b := make([]byte, 2)
		binary.LittleEndian.PutUint16(b, 1) // oldtag
		return mkMsg(108, b)
	}()
	bogus := append([]byte{7, 0, 0, 0, 116}, make([]byte, 10)...) // size < 7 payload
	// A truncated Tattach (declared size covers only part of the body): the
	// p9 server cannot decode it and answers with Rlerror NOTAG, which must
	// never leave the request chain pending (finding 24c family).
	truncatedAttach := mkMsg(104, []byte{
		0x01, 0x00, 0x00, 0x00, // fid 1
		0xff, 0xff, 0xff, 0xff, // afid NOFID
		0x00, 0x00, // uname "" (truncated: aname and n_uid missing)
	})

	f.Add(version)
	f.Add(attach)
	f.Add(truncatedAttach)
	f.Add(walk)
	f.Add(getattr)
	f.Add(lopen)
	f.Add(read)
	f.Add(readdir)
	f.Add(symlink)
	f.Add(unlinkat)
	f.Add(clunk)
	f.Add(flush)
	f.Add([]byte{1, 2, 3}) // too short
	f.Add(make([]byte, 4<<20))
	f.Add(bogus)

	f.Fuzz(func(t *testing.T, data []byte) {
		// Shrink the blocking-lock and Close timeouts so a hostile Tlock or
		// a server death cannot stretch a fuzz exec past a second.
		oldLockTimeout := ninePLockWaitTimeout
		oldCloseTimeout := ninePCloseWaitTimeout
		ninePLockWaitTimeout = 200 * time.Millisecond
		ninePCloseWaitTimeout = 200 * time.Millisecond
		defer func() {
			ninePLockWaitTimeout = oldLockTimeout
			ninePCloseWaitTimeout = oldCloseTimeout
		}()

		root := t.TempDir()
		mem := make([]byte, 0x40000)
		dev := NewNinePDevice(SliceMemory(mem), "capsule-payload", root, 0, 0)
		defer dev.Close()
		dev.Activate()
		q := dev.Queues()[0]
		configureQueue(q, 8, 0x1000, 0x2000, 0x3000)

		const (
			msgAddr = 0x8000
			repAddr = 0x20000
			repCap  = 8192
		)
		seq := uint16(0)

		// post places raw bytes as one request chain, kicks the queue and
		// waits (bounded) for the used ring to hand the chain back. The
		// bytes are sent verbatim: framing, size and tag stay fuzz-controlled.
		post := func(raw []byte) (uint32, bool) {
			seq++
			slot := (seq - 1) % 8
			n := copy(mem[msgAddr:], raw)
			writeDesc(mem, slot, msgAddr, uint32(n), DescFlagNext, (slot+1)%8)
			writeDesc(mem, (slot+1)%8, repAddr, uint32(repCap), DescFlagWrite, 0)
			binary.LittleEndian.PutUint16(mem[0x2004+int(slot)*2:], slot)
			binary.LittleEndian.PutUint16(mem[0x2002:], seq)
			dev.Notify(0)
			deadline := time.Now().Add(2 * time.Second)
			for {
				dev.mu.Lock()
				used := binary.LittleEndian.Uint16(mem[0x3002:])
				dev.mu.Unlock()
				if int(used) >= int(seq) {
					break
				}
				if time.Now().After(deadline) {
					return 0, false
				}
				time.Sleep(time.Millisecond)
			}
			usedLen := binary.LittleEndian.Uint32(mem[0x3004+uint64((seq-1)%8)*8+4:])
			return usedLen, true
		}

		// Negotiate the version like an honest mount so the msize path is
		// exercised before the hostile bytes arrive.
		usedLen, ok := post(version)
		if !ok {
			t.Fatalf("Tversion did not complete (device wedged)")
		}
		if usedLen > 0 {
			assertNinepReplyShape(t, mem[repAddr:repAddr+uint64(usedLen)], repCap)
		}

		// The hostile message itself.
		usedLen, ok = post(data)
		if !ok {
			t.Fatalf("hostile request never completed (device wedged)")
		}
		if usedLen > 0 {
			assertNinepReplyShape(t, mem[repAddr:repAddr+uint64(usedLen)], repCap)
		}

		// No-wedge check: a well-formed request must still complete, either
		// with a normal reply or with the clean Rlerror EIO of a dead device.
		usedLen, ok = post(version)
		if !ok {
			t.Fatalf("device wedged: follow-up Tversion got no reply")
		}
		if usedLen > 0 {
			assertNinepReplyShape(t, mem[repAddr:repAddr+uint64(usedLen)], repCap)
		}
	})
}

// assertNinepReplyShape checks that a device-completed reply is a well-formed
// 9p message: size field == written length, size >= 7, and it fits the reply
// descriptor. An Rlerror (type 7) must carry a plausible errno field.
func assertNinepReplyShape(t *testing.T, reply []byte, capBytes uint32) {
	t.Helper()
	if len(reply) < 7 {
		t.Fatalf("reply shorter than a 9p header: %d", len(reply))
	}
	size := binary.LittleEndian.Uint32(reply[0:4])
	if uint64(size) != uint64(len(reply)) {
		t.Fatalf("reply size field %d != written length %d", size, len(reply))
	}
	if size > capBytes {
		t.Fatalf("reply size %d exceeds reply descriptor cap %d", size, capBytes)
	}
	if typ := reply[4]; typ == 7 {
		if len(reply) < 11 {
			t.Fatalf("truncated Rlerror: %x", reply)
		}
		errno := binary.LittleEndian.Uint32(reply[7:11])
		if errno == 0 || errno > 512 {
			t.Fatalf("Rlerror with implausible errno %d", errno)
		}
	}
}

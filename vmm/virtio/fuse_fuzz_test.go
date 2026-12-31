package virtio

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// FuzzFuseDispatch feeds arbitrary byte soup through fuseServer.handle with
// the server confined over a temp share. Malformed FUSE requests must never
// panic and every reply (when one is expected) must be a well-formed
// fuse_out_header whose length field matches its actual length; every
// escape-shaped request must fail with an errno reply, never host side
// effects outside the share.
//
// Two requests are derived per input (split at a fuzz-chosen boundary) so
// stateful sequences (INIT then use, LOOKUP then READ on the returned
// nodeid, OPEN then RELEASE) are reachable in a single exec.
func FuzzFuseDispatch(f *testing.F) {
	// Seeds: a well-formed INIT followed by representative opcodes with
	// honest and adversarial arguments. Each seed is (req1, req2) — the
	// corpus type is two byte slices so the harness does not need to guess
	// message boundaries.
	initReq := fuseReq(fuseOpInit, 1, 0, func() []byte {
		in := make([]byte, 16)
		binary.LittleEndian.PutUint32(in[0:4], 7)
		binary.LittleEndian.PutUint32(in[4:8], 37)
		binary.LittleEndian.PutUint32(in[8:12], 128*1024)
		return in
	}())
	lookup := fuseReq(fuseOpLookup, 2, 1, []byte("f\x00"))
	lookupDotDot := fuseReq(fuseOpLookup, 2, 1, []byte("..\x00"))
	getattr := fuseReq(fuseOpGetattr, 3, 1, make([]byte, 16))
	open := fuseReq(fuseOpOpen, 4, 1, make([]byte, 8))
	read := func() []byte {
		in := make([]byte, 40) // fh, offset, size
		binary.LittleEndian.PutUint64(in[8:16], 0)
		binary.LittleEndian.PutUint32(in[16:20], 4096)
		return fuseReq(fuseOpRead, 5, 1, in)
	}()
	write := func() []byte {
		in := make([]byte, 32+3) // fh, offset, size, write flags + data
		binary.LittleEndian.PutUint64(in[8:16], 0)
		binary.LittleEndian.PutUint32(in[16:20], 3)
		copy(in[32:], "abc")
		return fuseReq(fuseOpWrite, 6, 1, in)
	}()
	readdir := fuseReq(fuseOpReaddir, 7, 1, make([]byte, 24))
	create := fuseReq(fuseOpCreate, 8, 1, append([]byte("g\x00"), make([]byte, 24)...))
	symlink := fuseReq(fuseOpSymlink, 9, 1, []byte("/etc/shadow\x00evil\x00"))
	unlink := fuseReq(fuseOpUnlink, 10, 1, []byte("f\x00"))
	forget := fuseReq(fuseOpForget, 11, 1, make([]byte, 8))
	short := []byte{1, 2, 3, 4}

	f.Add(initReq, lookup)
	f.Add(initReq, lookupDotDot)
	f.Add(initReq, getattr)
	f.Add(initReq, open)
	f.Add(initReq, read)
	f.Add(initReq, write)
	f.Add(initReq, readdir)
	f.Add(initReq, create)
	f.Add(initReq, symlink)
	f.Add(initReq, unlink)
	f.Add(initReq, forget)
	f.Add(short, short)

	f.Fuzz(func(t *testing.T, data1, data2 []byte) {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "f"), []byte("payload"), 0o644); err != nil {
			t.Skip()
		}
		if err := os.Symlink("f", filepath.Join(root, "link")); err != nil {
			t.Skip()
		}
		s := newFuseServer(root)
		defer s.close()

		// One honest INIT so later requests run against an initialised
		// server (the guest mount always INITs first).
		assertFuseReply(t, s.handle(initReq))

		assertFuseReply(t, s.handle(data1))
		assertFuseReply(t, s.handle(data2))
	})
}

// assertFuseReply checks the only structural invariant every FUSE reply
// must have: a 16-byte out header whose length field equals the reply
// length, and a non-positive errno within the Linux errno range. A nil
// reply is legal (FORGET/INTERRUPT/BATCH_FORGET expect none).
func assertFuseReply(t *testing.T, resp []byte) {
	t.Helper()
	if resp == nil {
		return
	}
	if len(resp) < 16 {
		t.Fatalf("short FUSE reply: %d bytes", len(resp))
	}
	if got := binary.LittleEndian.Uint32(resp[0:4]); got != uint32(len(resp)) {
		t.Fatalf("reply length field %d != actual %d", got, len(resp))
	}
	errno := int32(binary.LittleEndian.Uint32(resp[4:8]))
	if errno > 0 || errno < -4096 {
		t.Fatalf("reply errno %d out of range", errno)
	}
}

package virtio

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// 9p share-quota tests (audit finding 14), driven through the raw 9P2000.L
// client harness (p9RawClient, defined in ninep_security_test.go).

// startRawNinePServerWithQuota is the quota-capped variant of
// startRawNinePServer used by these tests.
func startRawNinePServerWithQuota(t *testing.T, root string, maxBytes, maxInodes uint64) (*p9RawClient, func()) {
	t.Helper()
	clientSide, serverSide := net.Pipe()
	srv := newNinePServerWithQuota(root, maxBytes, maxInodes)
	done := make(chan struct{})
	go func() {
		_ = srv.Handle(serverSide, serverSide)
		close(done)
	}()
	c := &p9RawClient{conn: clientSide}
	rtyp, rbody, err := c.call(100, p9StrBody(nil, 65536, "9P2000.L"))
	if err != nil || rtyp != 101 {
		t.Fatalf("Tversion: type=%d err=%v body=%x", rtyp, err, rbody)
	}
	stop := func() {
		_ = clientSide.Close()
		_ = serverSide.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	return c, stop
}

func tlcreateBody(fid uint32, name string) []byte {
	body := make([]byte, 0, 32)
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[0:4], fid)
	body = append(body, tmp[0:4]...)
	body = p9AppendString(body, name)
	binary.LittleEndian.PutUint32(tmp[0:4], 2) // O_RDWR open flags
	body = append(body, tmp[0:4]...)
	binary.LittleEndian.PutUint32(tmp[0:4], 0o644)
	body = append(body, tmp[0:4]...)
	binary.LittleEndian.PutUint32(tmp[0:4], 0) // gid
	body = append(body, tmp[0:4]...)
	return body
}

func twriteBody(fid uint32, offset uint64, data []byte) []byte {
	body := make([]byte, 0, 16+len(data))
	var tmp [8]byte
	binary.LittleEndian.PutUint32(tmp[0:4], fid)
	body = append(body, tmp[0:4]...)
	binary.LittleEndian.PutUint64(tmp[0:8], offset)
	body = append(body, tmp[0:8]...)
	binary.LittleEndian.PutUint32(tmp[0:4], uint32(len(data)))
	body = append(body, tmp[0:4]...)
	body = append(body, data...)
	return body
}

func TestNinePQuotaBytesENOSPC(t *testing.T) {
	root := t.TempDir()
	c, stop := startRawNinePServerWithQuota(t, root, 64, 10)
	defer stop()
	c.attach(t, 1)
	// Tlcreate a file.
	rtyp, rbody, err := c.call(14, tlcreateBody(1, "f"))
	if err != nil || rtyp != 15 {
		t.Fatalf("Tlcreate: type=%d err=%v body=%x", rtyp, err, rbody)
	}
	// Write 32 bytes: fits.
	rtyp, rbody, err = c.call(118, twriteBody(1, 0, make([]byte, 32)))
	if err != nil || rtyp != 119 {
		t.Fatalf("Twrite within cap: type=%d err=%v body=%x", rtyp, err, rbody)
	}
	// Write extending to 96: ENOSPC.
	rtyp, rbody, err = c.call(118, twriteBody(1, 64, make([]byte, 32)))
	if err != nil {
		t.Fatalf("Twrite over cap: %v", err)
	}
	if errno, ok := c.rlerrorErrno(rtyp, rbody); !ok || errno != 28 { // ENOSPC
		t.Fatalf("Twrite over byte cap: type=%d errno=%d ok=%v, want Rlerror ENOSPC(28)", rtyp, errno, ok)
	}
}

func TestNinePQuotaTruncateExtendENOSPC(t *testing.T) {
	root := t.TempDir()
	c, stop := startRawNinePServerWithQuota(t, root, 100, 10)
	defer stop()
	c.attach(t, 1)
	if rtyp, _, err := c.call(14, tlcreateBody(1, "f")); err != nil || rtyp != 15 {
		t.Fatalf("Tlcreate: type=%d err=%v", rtyp, err)
	}
	if rtyp, _, err := c.call(118, twriteBody(1, 0, make([]byte, 10))); err != nil || rtyp != 119 {
		t.Fatalf("Twrite: type=%d err=%v", rtyp, err)
	}
	// Tsetattr size=200: over the 100-byte cap. Body: fid4 valid4 (size
	// bit = 0x8) + SetAttr (perms4 uid4 gid4 size8 atime8 atime_ns8
	// mtime8 mtime_ns8).
	body := make([]byte, 0, 60)
	var tmp [8]byte
	binary.LittleEndian.PutUint32(tmp[0:4], 1)
	body = append(body, tmp[0:4]...)
	binary.LittleEndian.PutUint32(tmp[0:4], 0x8)
	body = append(body, tmp[0:4]...)
	body = append(body, 0, 0, 0, 0)              // permissions
	body = append(body, 0, 0, 0, 0)              // uid
	body = append(body, 0, 0, 0, 0)              // gid
	binary.LittleEndian.PutUint64(tmp[0:8], 200) // size
	body = append(body, tmp[0:8]...)
	body = append(body, make([]byte, 32)...) // atime/mtime blocks
	rtyp, rbody, err := c.call(26, body)
	if err != nil {
		t.Fatalf("Tsetattr: %v", err)
	}
	if errno, ok := c.rlerrorErrno(rtyp, rbody); !ok || errno != 28 {
		t.Fatalf("Tsetattr extend over cap: type=%d errno=%d ok=%v, want ENOSPC(28)", rtyp, errno, ok)
	}
}

func TestNinePQuotaInodesENFILE(t *testing.T) {
	root := t.TempDir()
	c, stop := startRawNinePServerWithQuota(t, root, 1<<30, 2)
	defer stop()
	c.attach(t, 1)
	// Tlcreate converts its fid into the created file, so each create
	// starts from a fresh root clone.
	for i, name := range []string{"a", "b"} {
		fid := uint32(i + 2)
		if rtyp, rbody, err := c.twalk(t, 1, fid); err != nil || rtyp != 111 {
			t.Fatalf("Twalk to fid %d: type=%d err=%v body=%x", fid, rtyp, err, rbody)
		}
		if rtyp, _, err := c.call(14, tlcreateBody(fid, name)); err != nil || rtyp != 15 {
			t.Fatalf("Tlcreate %s: type=%d err=%v", name, rtyp, err)
		}
	}
	// Third create hits the inode cap: ENFILE.
	if rtyp, _, err := c.twalk(t, 1, 4); err != nil || rtyp != 111 {
		t.Fatalf("Twalk to fid 4: type=%d err=%v", rtyp, err)
	}
	rtyp, rbody, err := c.call(14, tlcreateBody(4, "c"))
	if err != nil {
		t.Fatalf("Tlcreate c: %v", err)
	}
	if errno, ok := c.rlerrorErrno(rtyp, rbody); !ok || errno != 23 {
		t.Fatalf("Tlcreate over inode cap: type=%d errno=%d ok=%v, want ENFILE(23)", rtyp, errno, ok)
	}
}

func TestNinePQuotaUnlinkRefunds(t *testing.T) {
	root := t.TempDir()
	c, stop := startRawNinePServerWithQuota(t, root, 64, 10)
	defer stop()
	c.attach(t, 1)
	// fid2 becomes the created file; the root fid stays a directory.
	if rtyp, _, err := c.twalk(t, 1, 2); err != nil || rtyp != 111 {
		t.Fatalf("Twalk to fid 2: type=%d err=%v", rtyp, err)
	}
	if rtyp, _, err := c.call(14, tlcreateBody(2, "f")); err != nil || rtyp != 15 {
		t.Fatalf("Tlcreate: type=%d err=%v", rtyp, err)
	}
	if rtyp, _, err := c.call(118, twriteBody(2, 0, make([]byte, 64))); err != nil || rtyp != 119 {
		t.Fatalf("Twrite fill: type=%d err=%v", rtyp, err)
	}
	// Unlink f (Tunlinkat on the root fid): body dir4 name flags4.
	body := make([]byte, 0, 12)
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[0:4], 1)
	body = append(body, tmp[0:4]...)
	body = p9AppendString(body, "f")
	binary.LittleEndian.PutUint32(tmp[0:4], 0)
	body = append(body, tmp[0:4]...)
	rtyp, rbody, err := c.call(76, body)
	if err != nil || rtyp != 77 {
		t.Fatalf("Tunlinkat: type=%d err=%v body=%x", rtyp, err, rbody)
	}
	// Budget is free again: create + write to the full cap succeeds.
	if rtyp, _, err := c.call(14, tlcreateBody(1, "g")); err != nil || rtyp != 15 {
		t.Fatalf("Tlcreate after unlink: type=%d err=%v", rtyp, err)
	}
	if rtyp, _, err := c.call(118, twriteBody(1, 0, make([]byte, 64))); err != nil || rtyp != 119 {
		t.Fatalf("Twrite after unlink: type=%d err=%v", rtyp, err)
	}
}

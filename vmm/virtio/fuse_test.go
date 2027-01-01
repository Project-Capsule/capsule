package virtio

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func fuseReq(op uint32, unique uint64, nodeid uint64, body []byte) []byte {
	b := make([]byte, 40+len(body))
	putU32(b[0:4], uint32(len(b)))
	putU32(b[4:8], op)
	putU64(b[8:16], unique)
	putU64(b[16:24], nodeid)
	copy(b[40:], body)
	return b
}

func fuseResp(t *testing.T, raw []byte) (errno int32, body []byte) {
	t.Helper()
	if len(raw) < 16 {
		t.Fatalf("short FUSE response: %d", len(raw))
	}
	if got := int(binary.LittleEndian.Uint32(raw[0:4])); got != len(raw) {
		t.Fatalf("response len header=%d actual=%d", got, len(raw))
	}
	return int32(binary.LittleEndian.Uint32(raw[4:8])), raw[16:]
}

func TestFuseServerFileOps(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello world"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("hello.txt", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	s := newFuseServer(root)

	// INIT
	in := make([]byte, 16)
	putU32(in[0:4], 7)
	putU32(in[4:8], 37)
	putU32(in[8:12], 128*1024)
	putU32(in[12:16], 0)
	resp := s.handle(fuseReq(fuseOpInit, 1, 0, in))
	errno, body := fuseResp(t, resp)
	if errno != 0 || len(body) < 24 {
		t.Fatalf("init errno=%d len=%d", errno, len(body))
	}
	if binary.LittleEndian.Uint32(body[0:4]) != 7 || binary.LittleEndian.Uint32(body[20:24]) != 128*1024 {
		t.Fatalf("bad init reply: %x", body[:24])
	}

	// LOOKUP hello.txt
	resp = s.handle(fuseReq(fuseOpLookup, 2, 1, append([]byte("hello.txt"), 0)))
	errno, body = fuseResp(t, resp)
	if errno != 0 || len(body) != 128 {
		t.Fatalf("lookup errno=%d len=%d", errno, len(body))
	}
	nodeid := binary.LittleEndian.Uint64(body[0:8])
	if nodeid == 0 {
		t.Fatalf("lookup nodeid=0")
	}
	attrOff := body[40:128]
	if size := binary.LittleEndian.Uint64(attrOff[8:16]); size != 11 {
		t.Fatalf("lookup attr size=%d", size)
	}
	if mode := binary.LittleEndian.Uint32(attrOff[60:64]); mode&0170000 != 0100000 {
		t.Fatalf("lookup mode=%#o", mode)
	}

	// LOOKUP missing -> -ENOENT
	resp = s.handle(fuseReq(fuseOpLookup, 3, 1, append([]byte("missing"), 0)))
	errno, _ = fuseResp(t, resp)
	if errno != -fuseErrNoEnt {
		t.Fatalf("missing lookup errno=%d", errno)
	}

	// GETATTR
	resp = s.handle(fuseReq(fuseOpGetattr, 4, nodeid, make([]byte, 16)))
	errno, body = fuseResp(t, resp)
	if errno != 0 || len(body) != 104 {
		t.Fatalf("getattr errno=%d len=%d", errno, len(body))
	}

	// OPEN + READ
	resp = s.handle(fuseReq(fuseOpOpen, 5, nodeid, make([]byte, 8)))
	errno, body = fuseResp(t, resp)
	if errno != 0 || len(body) != 16 {
		t.Fatalf("open errno=%d len=%d", errno, len(body))
	}
	fh := binary.LittleEndian.Uint64(body[0:8])
	rd := make([]byte, 40)
	putU64(rd[0:8], fh)
	putU64(rd[8:16], 6)
	putU32(rd[16:20], 5)
	resp = s.handle(fuseReq(fuseOpRead, 6, nodeid, rd))
	errno, body = fuseResp(t, resp)
	if errno != 0 || string(body) != "world" {
		t.Fatalf("read errno=%d body=%q", errno, body)
	}

	// CREATE + WRITE + READ back + RELEASE
	cr := make([]byte, 16)
	putU32(cr[0:4], 1) // O_WRONLY
	putU32(cr[4:8], 0644)
	cr = append(cr, append([]byte("new.txt"), 0)...)
	resp = s.handle(fuseReq(fuseOpCreate, 7, 1, cr))
	errno, body = fuseResp(t, resp)
	if errno != 0 || len(body) != 144 {
		t.Fatalf("create errno=%d len=%d", errno, len(body))
	}
	newID := binary.LittleEndian.Uint64(body[0:8])
	newFH := binary.LittleEndian.Uint64(body[128:136])
	wr := make([]byte, 40)
	putU64(wr[0:8], newFH)
	putU64(wr[8:16], 0)
	putU32(wr[16:20], 5)
	wr = append(wr, []byte("abcde")...)
	resp = s.handle(fuseReq(fuseOpWrite, 8, newID, wr))
	errno, body = fuseResp(t, resp)
	if errno != 0 || len(body) != 8 || binary.LittleEndian.Uint32(body[0:4]) != 5 {
		t.Fatalf("write errno=%d body=%x", errno, body)
	}
	got, err := os.ReadFile(filepath.Join(root, "new.txt"))
	if err != nil || string(got) != "abcde" {
		t.Fatalf("host file = %q err=%v", got, err)
	}
	resp = s.handle(fuseReq(fuseOpRelease, 9, newID, rd[:24]))
	if errno, _ = fuseResp(t, resp); errno != 0 {
		t.Fatalf("release errno=%d", errno)
	}

	// READDIR lists ., .., dir, hello.txt, link, new.txt
	body = make([]byte, 8)
	putU64(body[0:8], 0) // placeholder replaced below after OPENDIR
	resp = s.handle(fuseReq(fuseOpOpendir, 10, 1, make([]byte, 8)))
	errno, body = fuseResp(t, resp)
	if errno != 0 || len(body) != 16 {
		t.Fatalf("opendir errno=%d len=%d", errno, len(body))
	}
	dirFH := binary.LittleEndian.Uint64(body[0:8])
	rdd := make([]byte, 40)
	putU64(rdd[0:8], dirFH)
	putU32(rdd[16:20], 4096)
	resp = s.handle(fuseReq(fuseOpReaddir, 11, 1, rdd))
	errno, body = fuseResp(t, resp)
	if errno != 0 || len(body) == 0 {
		t.Fatalf("readdir errno=%d len=%d", errno, len(body))
	}
	names := map[string]bool{}
	for off := 0; off < len(body); {
		namelen := int(binary.LittleEndian.Uint32(body[off+16 : off+20]))
		name := string(body[off+24 : off+24+namelen])
		names[name] = true
		rec := (24 + namelen + 7) &^ 7
		off += rec
	}
	for _, want := range []string{".", "..", "hello.txt", "dir", "link", "new.txt"} {
		if !names[want] {
			t.Fatalf("readdir missing %q: %v", want, names)
		}
	}

	// READLINK
	resp = s.handle(fuseReq(fuseOpLookup, 12, 1, append([]byte("link"), 0)))
	_, body = fuseResp(t, resp)
	linkID := binary.LittleEndian.Uint64(body[0:8])
	resp = s.handle(fuseReq(fuseOpReadlink, 13, linkID, nil))
	errno, body = fuseResp(t, resp)
	if errno != 0 || string(body) != "hello.txt" {
		t.Fatalf("readlink errno=%d body=%q", errno, body)
	}

	// MKDIR + RENAME + UNLINK/RMDIR
	mk := make([]byte, 8)
	putU32(mk[0:4], 0755)
	mk = append(mk, append([]byte("sub"), 0)...)
	resp = s.handle(fuseReq(fuseOpMkdir, 14, 1, mk))
	if errno, _ := fuseResp(t, resp); errno != 0 {
		t.Fatalf("mkdir errno=%d", errno)
	}
	rn := make([]byte, 8)
	putU64(rn[0:8], 1)
	rn = append(rn, append([]byte("new.txt"), 0)...)
	rn = append(rn, append([]byte("moved.txt"), 0)...)
	resp = s.handle(fuseReq(fuseOpRename, 15, 1, rn))
	if errno, _ := fuseResp(t, resp); errno != 0 {
		t.Fatalf("rename errno=%d", errno)
	}
	if _, err := os.Stat(filepath.Join(root, "moved.txt")); err != nil {
		t.Fatalf("rename target missing: %v", err)
	}
	resp = s.handle(fuseReq(fuseOpUnlink, 16, 1, append([]byte("moved.txt"), 0)))
	if errno, _ := fuseResp(t, resp); errno != 0 {
		t.Fatalf("unlink errno=%d", errno)
	}
	resp = s.handle(fuseReq(fuseOpRmdir, 17, 1, append([]byte("sub"), 0)))
	if errno, _ := fuseResp(t, resp); errno != 0 {
		t.Fatalf("rmdir errno=%d", errno)
	}

	// FORGET expects no reply.
	if got := s.handle(fuseReq(fuseOpForget, 18, nodeid, make([]byte, 8))); got != nil {
		t.Fatalf("forget returned a reply: %x", got)
	}

	// SETATTR truncate hello.txt to 5 bytes.
	st := make([]byte, 88)
	putU32(st[0:4], 1<<3) // FATTR_SIZE
	putU64(st[16:24], 5)
	resp = s.handle(fuseReq(fuseOpSetattr, 19, nodeid, st))
	if errno, _ := fuseResp(t, resp); errno != 0 {
		t.Fatalf("setattr errno=%d", errno)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "hello.txt")); !bytes.Equal(got, []byte("hello")) {
		t.Fatalf("truncated hello.txt = %q", got)
	}
}

func TestVirtioFSConfigAndID(t *testing.T) {
	mem := make([]byte, 0x1000)
	dev := NewVirtioFSDevice(SliceMemory(mem), "capsule-rootfs", t.TempDir(), 0, 0)
	if dev.DeviceID() != DeviceIDFS {
		t.Fatalf("DeviceID = %d, want %d", dev.DeviceID(), DeviceIDFS)
	}
	if dev.Features()&FeatureVersion1 == 0 {
		t.Fatalf("missing VERSION_1 feature: %#x", dev.Features())
	}
	if len(dev.Queues()) != 2 {
		t.Fatalf("queues = %d, want hiprio + request", len(dev.Queues()))
	}
	var cfg [40]byte
	dev.ReadConfig(0, cfg[:])
	if string(cfg[:14]) != "capsule-rootfs" || cfg[14] != 0 {
		t.Fatalf("tag bytes = %q", cfg[:20])
	}
	if n := binary.LittleEndian.Uint32(cfg[36:40]); n != 1 {
		t.Fatalf("num_request_queues = %d, want 1", n)
	}
}

func TestVirtioFSVirtqueueRequest(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "x"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	mem := make([]byte, 0x40000)
	dev := NewVirtioFSDevice(SliceMemory(mem), "capsule-rootfs", root, 0, 0)
	dev.Activate()
	defer dev.Close()

	// Submit a LOOKUP("x") on the request queue with a writable reply buffer.
	reqBody := append([]byte("x"), 0)
	req := fuseReq(fuseOpLookup, 42, 1, reqBody)
	const descAddr = 0x1000
	const availAddr = 0x2000
	const usedAddr = 0x3000
	const reqAddr = 0x10000
	const repAddr = 0x11000
	const repCap = 512
	copy(mem[reqAddr:], req)
	binary.LittleEndian.PutUint64(mem[descAddr:], reqAddr)
	binary.LittleEndian.PutUint32(mem[descAddr+8:], uint32(len(req)))
	binary.LittleEndian.PutUint16(mem[descAddr+12:], DescFlagNext)
	binary.LittleEndian.PutUint16(mem[descAddr+14:], 1)
	binary.LittleEndian.PutUint64(mem[descAddr+16:], repAddr)
	binary.LittleEndian.PutUint32(mem[descAddr+24:], repCap)
	binary.LittleEndian.PutUint16(mem[descAddr+28:], DescFlagWrite)
	binary.LittleEndian.PutUint16(mem[descAddr+30:], 0)
	binary.LittleEndian.PutUint16(mem[availAddr+2:], 1)

	q := dev.Queues()[1]
	q.DescAddr, q.AvailAddr, q.UsedAddr = descAddr, availAddr, usedAddr
	q.Size = 8
	q.Ready = true
	q.InitIndices()

	dev.Notify(1)
	if got := binary.LittleEndian.Uint16(mem[usedAddr+2:]); got != 1 {
		t.Fatalf("used idx = %d, want 1", got)
	}
	usedLen := binary.LittleEndian.Uint32(mem[usedAddr+8:])
	if usedLen != 16+128 {
		t.Fatalf("used len = %d, want %d", usedLen, 16+128)
	}
	reply := mem[repAddr : repAddr+usedLen]
	errno, body := fuseResp(t, reply)
	if errno != 0 {
		t.Fatalf("lookup errno = %d", errno)
	}
	if binary.LittleEndian.Uint64(reply[8:16]) != 42 {
		t.Fatalf("reply unique mismatch")
	}
	if size := binary.LittleEndian.Uint64(body[48:56]); size != 4 {
		t.Fatalf("lookup file size = %d, want 4", size)
	}
}

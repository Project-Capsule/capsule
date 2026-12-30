package virtio

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func fuseDo(t *testing.T, s *fuseServer, op uint32, unique, nodeid uint64, body []byte) (int32, []byte) {
	t.Helper()
	raw := s.handle(fuseReq(op, unique, nodeid, body))
	if raw == nil {
		t.Fatalf("op %d returned no reply", op)
	}
	return fuseResp(t, raw)
}

func assertConfinedErr(t *testing.T, what string, errno int32) {
	t.Helper()
	if errno != -fuseErrCrossDev && errno != -fuseErrLoop && errno != -fuseErrPerm && errno != -fuseErrAcces {
		t.Fatalf("%s: errno = %d, want EXDEV/ELOOP/EPERM-equivalent", what, errno)
	}
}

func mkCString(parts ...string) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, []byte(p)...)
		b = append(b, 0)
	}
	return b
}

func TestFuseSymlinkEscapeRejected(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(outside, "secret")
	const sentinel = "outside target must not be touched"
	if err := os.WriteFile(target, []byte(sentinel), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "victim"), []byte("victim"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "inside.txt"), []byte("inside"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := newFuseServer(root)
	defer s.close()

	// Create symlink "evil" -> outside directory via the server itself.
	errno, body := fuseDo(t, s, fuseOpSymlink, 1, 1, mkCString("evil", outside))
	if errno != 0 {
		t.Fatalf("symlink evil errno=%d", errno)
	}
	evilID := binary.LittleEndian.Uint64(body[0:8])

	// LOOKUP through the symlink must be confined.
	errno, _ = fuseDo(t, s, fuseOpLookup, 2, evilID, mkCString("secret"))
	assertConfinedErr(t, "lookup through symlink", errno)

	// OPEN the symlink node must not open the host target.
	errno, _ = fuseDo(t, s, fuseOpOpen, 3, evilID, make([]byte, 8))
	assertConfinedErr(t, "open symlink", errno)

	// CREATE through the symlinked parent must fail and create nothing.
	cr := make([]byte, 16)
	putU32(cr[0:4], 0o644)
	cr = append(cr, mkCString("newfile")...)
	errno, _ = fuseDo(t, s, fuseOpCreate, 4, evilID, cr)
	assertConfinedErr(t, "create through symlink", errno)
	if _, statErr := os.Lstat(filepath.Join(outside, "newfile")); statErr == nil {
		t.Fatalf("create escaped: %s created", filepath.Join(outside, "newfile"))
	}

	// UNLINK through the symlinked parent must not remove the host file.
	errno, _ = fuseDo(t, s, fuseOpUnlink, 5, evilID, mkCString("secret"))
	assertConfinedErr(t, "unlink through symlink", errno)

	// RENAME from the symlinked parent must not move the host file.
	rn := make([]byte, 8)
	putU64(rn[0:8], 1)
	rn = append(rn, mkCString("secret", "stolen")...)
	errno, _ = fuseDo(t, s, fuseOpRename, 6, evilID, rn)
	assertConfinedErr(t, "rename through symlink", errno)
	if _, statErr := os.Lstat(filepath.Join(root, "stolen")); statErr == nil {
		t.Fatalf("rename escaped: file moved into share")
	}

	// LINK into the symlinked parent must not hardlink outside.
	errno, body = fuseDo(t, s, fuseOpLookup, 7, 1, mkCString("victim"))
	if errno != 0 {
		t.Fatalf("lookup victim errno=%d", errno)
	}
	victimID := binary.LittleEndian.Uint64(body[0:8])
	linkBody := make([]byte, 8)
	putU64(linkBody[0:8], victimID)
	linkBody = append(linkBody, mkCString("hardlink")...)
	errno, _ = fuseDo(t, s, fuseOpLink, 8, evilID, linkBody)
	assertConfinedErr(t, "link through symlink", errno)
	if _, statErr := os.Lstat(filepath.Join(outside, "hardlink")); statErr == nil {
		t.Fatalf("link escaped to outside directory")
	}

	// SETATTR on the symlink node itself must not truncate the target.
	setattr := make([]byte, 88)
	putU32(setattr[0:4], fuseAttrSize)
	putU64(setattr[16:24], 0)
	errno, _ = fuseDo(t, s, fuseOpSetattr, 9, evilID, setattr)
	assertConfinedErr(t, "setattr symlink", errno)

	// Relative "../../"-style symlink to the outside directory.
	errno, body = fuseDo(t, s, fuseOpSymlink, 10, 1, mkCString("rel", "../outside"))
	if errno != 0 {
		t.Fatalf("symlink rel errno=%d", errno)
	}
	relID := binary.LittleEndian.Uint64(body[0:8])
	errno, _ = fuseDo(t, s, fuseOpLookup, 11, relID, mkCString("secret"))
	assertConfinedErr(t, "lookup through ../ symlink", errno)
	errno, _ = fuseDo(t, s, fuseOpOpen, 12, relID, make([]byte, 8))
	assertConfinedErr(t, "open ../ symlink", errno)
	errno, _ = fuseDo(t, s, fuseOpSetattr, 13, relID, setattr)
	assertConfinedErr(t, "setattr ../ symlink", errno)

	// Magic-link style target (/proc/self/fd/N) must not be traversed.
	errno, body = fuseDo(t, s, fuseOpSymlink, 14, 1, mkCString("magic", "/proc/self/fd/0"))
	if errno != 0 {
		t.Fatalf("symlink magic errno=%d", errno)
	}
	magicID := binary.LittleEndian.Uint64(body[0:8])
	errno, _ = fuseDo(t, s, fuseOpOpen, 15, magicID, make([]byte, 8))
	assertConfinedErr(t, "open magic link", errno)
	errno, _ = fuseDo(t, s, fuseOpLookup, 16, magicID, mkCString("fd"))
	assertConfinedErr(t, "lookup through magic link", errno)

	// Host target must be byte-for-byte intact after all of the above.
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read host target: %v", err)
	}
	if string(got) != sentinel {
		t.Fatalf("host target modified: %q", got)
	}

	// Legitimate rootfs-internal relative symlinks must keep working.
	errno, body = fuseDo(t, s, fuseOpSymlink, 17, 1, mkCString("good", "inside.txt"))
	if errno != 0 {
		t.Fatalf("symlink good errno=%d", errno)
	}
	goodID := binary.LittleEndian.Uint64(body[0:8])
	errno, body = fuseDo(t, s, fuseOpOpen, 18, goodID, make([]byte, 8))
	if errno != 0 {
		t.Fatalf("open internal symlink errno=%d", errno)
	}
	fh := binary.LittleEndian.Uint64(body[0:8])
	rd := make([]byte, 40)
	putU64(rd[0:8], fh)
	putU32(rd[16:20], 64)
	errno, body = fuseDo(t, s, fuseOpRead, 19, goodID, rd)
	if errno != 0 || string(body) != "inside" {
		t.Fatalf("read through internal symlink errno=%d body=%q", errno, body)
	}
}

func TestFuseDirfdSwapReaddirConfined(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(filepath.Join(root, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "d", "inside_only.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "outside_secret.txt"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := newFuseServer(root)
	defer s.close()

	errno, body := fuseDo(t, s, fuseOpLookup, 1, 1, mkCString("d"))
	if errno != 0 {
		t.Fatalf("lookup d errno=%d", errno)
	}
	dirID := binary.LittleEndian.Uint64(body[0:8])
	errno, body = fuseDo(t, s, fuseOpOpendir, 2, dirID, make([]byte, 8))
	if errno != 0 {
		t.Fatalf("opendir errno=%d", errno)
	}
	dirFH := binary.LittleEndian.Uint64(body[0:8])

	// Swap the directory path for a symlink to the outside directory after
	// OPENDIR. A path-based readdir would now read the outside directory.
	if err := os.Rename(filepath.Join(root, "d"), filepath.Join(root, "d.old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "d")); err != nil {
		t.Fatal(err)
	}

	rdd := make([]byte, 40)
	putU64(rdd[0:8], dirFH)
	putU32(rdd[16:20], 4096)
	errno, body = fuseDo(t, s, fuseOpReaddir, 3, dirID, rdd)
	if errno != 0 {
		t.Fatalf("readdir after swap errno=%d", errno)
	}
	var names []string
	for off := 0; off < len(body); {
		namelen := int(binary.LittleEndian.Uint32(body[off+16 : off+20]))
		name := string(body[off+24 : off+24+namelen])
		names = append(names, name)
		rec := (24 + namelen + 7) &^ 7
		off += rec
	}
	foundInside := false
	for _, n := range names {
		if n == "outside_secret.txt" {
			t.Fatalf("readdir escaped through dirfd swap: names=%v", names)
		}
		if n == "inside_only.txt" {
			foundInside = true
		}
	}
	if !foundInside {
		t.Fatalf("stored dirfd did not read original directory: names=%v", names)
	}
}

func TestFuseFinalComponentSwapSetattrFH(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("AAAAAAAAAA"), 0o644); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(outside, "target")
	const targetContent = "BBBBBBBBBB"
	if err := os.WriteFile(target, []byte(targetContent), 0o644); err != nil {
		t.Fatal(err)
	}
	s := newFuseServer(root)
	defer s.close()

	errno, body := fuseDo(t, s, fuseOpLookup, 1, 1, mkCString("a.txt"))
	if errno != 0 {
		t.Fatalf("lookup errno=%d", errno)
	}
	nodeID := binary.LittleEndian.Uint64(body[0:8])
	errno, body = fuseDo(t, s, fuseOpOpen, 2, nodeID, make([]byte, 8))
	if errno != 0 {
		t.Fatalf("open errno=%d", errno)
	}
	fh := binary.LittleEndian.Uint64(body[0:8])

	// Swap the final component to a symlink pointing at the outside target
	// while the original inode lives under a new name.
	if err := os.Rename(filepath.Join(root, "a.txt"), filepath.Join(root, "a.old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "a.txt")); err != nil {
		t.Fatal(err)
	}

	// SETATTR with FATTR_FH must operate on the opened fd (original inode),
	// not the swapped path/symlink target.
	st := make([]byte, 88)
	putU32(st[0:4], fuseAttrSize|fuseAttrFH)
	putU64(st[8:16], fh)
	putU64(st[16:24], 4)
	errno, _ = fuseDo(t, s, fuseOpSetattr, 3, nodeID, st)
	if errno != 0 {
		t.Fatalf("setattr with fh errno=%d", errno)
	}
	got, err := os.ReadFile(filepath.Join(root, "a.old"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("AAAA")) {
		t.Fatalf("original inode truncated to %q, want AAAA", got)
	}
	if got, _ := os.ReadFile(target); string(got) != targetContent {
		t.Fatalf("outside target modified via FH path: %q", got)
	}

	// SETATTR without FATTR_FH on the swapped node must fail (ELOOP/EXDEV)
	// and leave the outside target untouched.
	st2 := make([]byte, 88)
	putU32(st2[0:4], fuseAttrSize)
	putU64(st2[16:24], 0)
	errno, _ = fuseDo(t, s, fuseOpSetattr, 4, nodeID, st2)
	assertConfinedErr(t, "setattr after final-component swap", errno)
	if got, _ := os.ReadFile(target); string(got) != targetContent {
		t.Fatalf("outside target modified via swapped final component: %q", got)
	}
}

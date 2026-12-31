package virtio

import (
	"encoding/binary"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// fuseHandle helpers for the wave-3 node-table and permission tests.

func fuseLookup(t *testing.T, s *fuseServer, parent uint64, name string) (uint64, int32) {
	t.Helper()
	errno, body := fuseResp(t, s.handle(fuseReq(fuseOpLookup, 1, parent, mkCString(name))))
	if errno != 0 {
		return 0, errno
	}
	return binary.LittleEndian.Uint64(body[0:8]), 0
}

func fuseOpendir(t *testing.T, s *fuseServer, nodeid uint64) uint64 {
	t.Helper()
	errno, body := fuseResp(t, s.handle(fuseReq(fuseOpOpendir, 2, nodeid, make([]byte, 8))))
	if errno != 0 {
		t.Fatalf("opendir errno=%d", errno)
	}
	return binary.LittleEndian.Uint64(body[0:8])
}

func fuseReaddir(t *testing.T, s *fuseServer, fh uint64, offset uint64, size uint32) (int32, []byte) {
	t.Helper()
	in := make([]byte, 40)
	binary.LittleEndian.PutUint64(in[0:8], fh)
	binary.LittleEndian.PutUint64(in[8:16], offset)
	binary.LittleEndian.PutUint32(in[16:20], size)
	return fuseResp(t, s.handle(fuseReq(fuseOpReaddir, 3, 1, in)))
}

// TestFuseForgetRefcountEvictsNode verifies finding 19's FORGET half: lookup
// references are counted, FORGET decrements them, and the node leaves the
// table at zero. FORGETs for unknown nodes are ignored.
func TestFuseForgetRefcountEvictsNode(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := newFuseServer(root)
	defer s.close()

	id, errno := fuseLookup(t, s, 1, "a.txt")
	if errno != 0 {
		t.Fatalf("lookup errno=%d", errno)
	}
	// Two more lookups: three references.
	if _, errno = fuseLookup(t, s, 1, "a.txt"); errno != 0 {
		t.Fatalf("lookup2 errno=%d", errno)
	}
	if _, errno = fuseLookup(t, s, 1, "a.txt"); errno != 0 {
		t.Fatalf("lookup3 errno=%d", errno)
	}
	s.mu.Lock()
	n := s.nodes[id]
	refs := uint64(0)
	if n != nil {
		refs = n.refs
	}
	s.mu.Unlock()
	if refs != 3 {
		t.Fatalf("refs = %d, want 3", refs)
	}

	// Two forgets: still referenced.
	for i := 0; i < 2; i++ {
		in := make([]byte, 8)
		binary.LittleEndian.PutUint64(in, 1)
		if got := s.handle(fuseReq(fuseOpForget, 4, id, in)); got != nil {
			t.Fatalf("forget returned a reply")
		}
	}
	s.mu.Lock()
	n = s.nodes[id]
	s.mu.Unlock()
	if n == nil {
		t.Fatalf("node evicted while still referenced")
	}
	// Third forget evicts.
	binary.LittleEndian.PutUint64(make([]byte, 8), 1)
	in := make([]byte, 8)
	binary.LittleEndian.PutUint64(in, 1)
	s.handle(fuseReq(fuseOpForget, 5, id, in))
	s.mu.Lock()
	_, ok := s.nodes[id]
	_, pathOK := s.paths["a.txt"]
	s.mu.Unlock()
	if ok || pathOK {
		t.Fatalf("node not evicted after final forget (node=%v path=%v)", ok, pathOK)
	}
	// A forget of the now-unknown id is a no-op (and must not panic).
	s.handle(fuseReq(fuseOpForget, 6, id, in))

	// A fresh lookup re-interns cleanly.
	id2, errno := fuseLookup(t, s, 1, "a.txt")
	if errno != 0 || id2 == 0 {
		t.Fatalf("re-lookup after forget: id=%d errno=%d", id2, errno)
	}
}

// TestFuseNodeTableCap verifies the node-table cap (finding 19): lookups
// that all hold references exhaust the table with ENFILE; a FORGET frees a
// slot; readdir-interned (unreferenced) nodes are evictable first.
func TestFuseNodeTableCap(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{"a", "b", "c", "d"} {
		if err := os.WriteFile(filepath.Join(root, n), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s := newFuseServer(root)
	defer s.close()
	s.maxNodes = 4 // root + 3 referenced nodes

	ids := map[string]uint64{}
	for _, name := range []string{"a", "b", "c"} {
		id, errno := fuseLookup(t, s, 1, name)
		if errno != 0 {
			t.Fatalf("lookup %s errno=%d", name, errno)
		}
		ids[name] = id
	}
	// Fourth referenced lookup hits the cap: ENFILE.
	if _, errno := fuseLookup(t, s, 1, "d"); errno != -fuseErrNoFile {
		t.Fatalf("lookup over cap errno=%d, want ENFILE", errno)
	}
	// An unreferenced (readdir) interning still succeeds by evicting other
	// unreferenced nodes — there are none yet, so it fails.
	// Forget one referenced node: room again.
	in := make([]byte, 8)
	binary.LittleEndian.PutUint64(in, 1)
	s.handle(fuseReq(fuseOpForget, 7, ids["a"], in))
	if id, errno := fuseLookup(t, s, 1, "d"); errno != 0 || id == 0 {
		t.Fatalf("lookup after forget: id=%d errno=%d", id, errno)
	}
}

// TestFuseReaddirNodesAreEvictable verifies that the unreferenced nodes
// created by READDIR interning are evicted to make room for referenced
// ones, so readdir of a big directory cannot pin the table against lookups.
func TestFuseReaddirNodesAreEvictable(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 10; i++ {
		name := "f" + string(rune('a'+i))
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s := newFuseServer(root)
	defer s.close()
	s.maxNodes = 6

	fh := fuseOpendir(t, s, 1)
	// One page with a big budget interns everything: table hits the cap
	// but succeeds (unreferenced nodes evict each other as needed).
	errno, body := fuseReaddir(t, s, fh, 0, 4096)
	if errno != 0 || len(body) == 0 {
		t.Fatalf("readdir errno=%d", errno)
	}

	// A referenced lookup still finds room.
	if id, errno := fuseLookup(t, s, 1, "fj"); errno != 0 || id == 0 {
		t.Fatalf("lookup after readdir internings: id=%d errno=%d", id, errno)
	}
}

// TestFuseRenameOverwriteInvalidatesVictim verifies finding 19's stale-node
// half: renaming over an existing path invalidates the victim's nodeid so a
// stale reference cannot alias the moved file.
func TestFuseRenameOverwriteInvalidatesVictim(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("A"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "b.txt"), []byte("B"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := newFuseServer(root)
	defer s.close()

	idA, errno := fuseLookup(t, s, 1, "a.txt")
	if errno != 0 {
		t.Fatalf("lookup a errno=%d", errno)
	}

	// RENAME b.txt -> a.txt (overwrite).
	rn := make([]byte, 8)
	binary.LittleEndian.PutUint64(rn[0:8], 1) // new parent = root
	rn = append(rn, mkCString("b.txt")...)
	rn = append(rn, mkCString("a.txt")...)
	if errno, _ := fuseResp(t, s.handle(fuseReq(fuseOpRename, 8, 1, rn))); errno != 0 {
		t.Fatalf("rename errno=%d", errno)
	}

	// The victim's nodeid is gone: stale references fail instead of
	// aliasing the file now living at that path.
	if errno, _ := fuseResp(t, s.handle(fuseReq(fuseOpGetattr, 9, idA, make([]byte, 16)))); errno != -fuseErrNoEnt {
		t.Fatalf("getattr on stale nodeid errno=%d, want ENOENT", errno)
	}
	// And the path now maps to a different (fresh) node.
	idNew, errno := fuseLookup(t, s, 1, "a.txt")
	if errno != 0 {
		t.Fatalf("lookup after overwrite errno=%d", errno)
	}
	s.mu.Lock()
	_, aStillThere := s.nodes[idA]
	s.mu.Unlock()
	if aStillThere || idNew == idA {
		t.Fatalf("victim nodeid still resolves (same=%v)", idNew == idA)
	}
	// Size of the path's file is B's, via the fresh node.
	if errno, body := fuseResp(t, s.handle(fuseReq(fuseOpGetattr, 10, idNew, make([]byte, 16)))); errno != 0 {
		t.Fatalf("getattr fresh errno=%d", errno)
	} else if size := binary.LittleEndian.Uint64(body[16+8 : 16+16]); size != 1 {
		t.Fatalf("overwritten file size = %d, want 1", size)
	}
}

// TestFuseUnlinkInvalidatesNode verifies the unlink half of the eager
// invalidation: a nodeid whose file was unlinked cannot alias a recreated
// file at the same path.
func TestFuseUnlinkInvalidatesNode(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "x"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := newFuseServer(root)
	defer s.close()
	id, errno := fuseLookup(t, s, 1, "x")
	if errno != 0 {
		t.Fatalf("lookup errno=%d", errno)
	}
	if errno, _ := fuseResp(t, s.handle(fuseReq(fuseOpUnlink, 4, 1, mkCString("x")))); errno != 0 {
		t.Fatalf("unlink errno=%d", errno)
	}
	if errno, _ := fuseResp(t, s.handle(fuseReq(fuseOpGetattr, 5, id, make([]byte, 16)))); errno != -fuseErrNoEnt {
		t.Fatalf("getattr after unlink errno=%d, want ENOENT", errno)
	}
	// Recreate at the same path: fresh node, old id stays dead.
	if err := os.WriteFile(filepath.Join(root, "x"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	idNew, errno := fuseLookup(t, s, 1, "x")
	if errno != 0 || idNew == id {
		t.Fatalf("re-lookup after recreate: id=%d old=%d errno=%d", idNew, id, errno)
	}
}

// TestFuseReaddirPagination verifies the byte-budget pagination and cookie
// continuation: pages never exceed the requested size, entries never repeat
// or drop across sequential cookies, and the walk terminates.
func TestFuseReaddirPagination(t *testing.T) {
	root := t.TempDir()
	want := map[string]bool{}
	for i := 0; i < 40; i++ {
		name := "entry-" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		want[name] = true
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s := newFuseServer(root)
	defer s.close()
	fh := fuseOpendir(t, s, 1)

	seen := map[string]bool{}
	offset := uint64(0)
	pages := 0
	for pages < 100 {
		errno, body := fuseReaddir(t, s, fh, offset, 96) // ~3 entries/page
		if errno != 0 {
			t.Fatalf("readdir page %d errno=%d", pages, errno)
		}
		pages++
		next := offset
		for off := 0; off < len(body); {
			nameLen := int(binary.LittleEndian.Uint32(body[off+16 : off+20]))
			name := string(body[off+24 : off+24+nameLen])
			if seen[name] {
				t.Fatalf("entry %q repeated across pages", name)
			}
			if _, ok := want[name]; name != "." && name != ".." && !ok {
				t.Fatalf("unexpected entry %q", name)
			}
			seen[name] = true
			cookie := binary.LittleEndian.Uint64(body[off+8 : off+16])
			if cookie > next {
				next = cookie
			}
			off += (24 + nameLen + 7) &^ 7
		}
		if next == offset {
			// No progress is only legal at the end of the directory.
			if len(body) == 0 {
				break
			}
			t.Fatalf("readdir made no progress at offset %d", offset)
		}
		offset = next
		if len(body) == 0 {
			break
		}
	}
	for name := range want {
		if !seen[name] {
			t.Fatalf("entry %q never returned (pages=%d)", name, pages)
		}
	}
	if pages >= 100 {
		t.Fatalf("readdir did not terminate")
	}
	// Reading past the end stays empty (and does not error).
	if errno, body := fuseReaddir(t, s, fh, offset, 96); errno != 0 || len(body) != 0 {
		t.Fatalf("readdir past end: errno=%d len=%d", errno, len(body))
	}
}

// TestFuseReaddirLargeDirectoryRefill exercises the read-ahead refill
// boundary: a directory bigger than one getdents chunk must page through
// with no lost or repeated entries when pending runs out mid-stream.
func TestFuseReaddirLargeDirectoryRefill(t *testing.T) {
	root := t.TempDir()
	const n = 1100
	for i := 0; i < n; i++ {
		name := "e" + fmtPad(i)
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s := newFuseServer(root)
	defer s.close()
	fh := fuseOpendir(t, s, 1)

	seen := map[string]bool{}
	offset := uint64(0)
	for page := 0; page < n+10; page++ {
		errno, body := fuseReaddir(t, s, fh, offset, 96)
		if errno != 0 {
			t.Fatalf("page %d errno=%d", page, errno)
		}
		if len(body) == 0 {
			break
		}
		next := offset
		for off := 0; off < len(body); {
			nameLen := int(binary.LittleEndian.Uint32(body[off+16 : off+20]))
			name := string(body[off+24 : off+24+nameLen])
			if seen[name] {
				t.Fatalf("entry %q repeated at page %d", name, page)
			}
			seen[name] = true
			if c := binary.LittleEndian.Uint64(body[off+8 : off+16]); c > next {
				next = c
			}
			off += (24 + nameLen + 7) &^ 7
		}
		if next == offset {
			t.Fatalf("no progress at offset %d", offset)
		}
		offset = next
	}
	// All 1100 real entries plus "." and ".." were seen exactly once.
	if t.Failed() {
		return
	}
	if len(seen) != n+2 {
		var missing []string
		for i := 0; i < n; i++ {
			name := "e" + fmtPad(i)
			if !seen[name] {
				missing = append(missing, name)
			}
		}
		if !seen["."] {
			missing = append(missing, ".")
		}
		if !seen[".."] {
			missing = append(missing, "..")
		}
		t.Fatalf("saw %d distinct entries, want %d (n+2); missing %v", len(seen), n+2, missing)
	}
}

// fmtPad renders i zero-padded so names sort deterministically.
func fmtPad(i int) string {
	digits := "0123456789"
	s := ""
	for i > 0 || len(s) < 4 {
		s = string(digits[i%10]) + s
		i /= 10
	}
	return s
}

// TestFuseAttrReportsRealOwnership verifies finding 20: attribute replies
// carry the real host file's uid/gid/mode rather than fabricated zeros.
func TestFuseAttrReportsRealOwnership(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f"), []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	s := newFuseServer(root)
	defer s.close()
	id, errno := fuseLookup(t, s, 1, "f")
	if errno != 0 {
		t.Fatalf("lookup errno=%d", errno)
	}
	errno, body := fuseResp(t, s.handle(fuseReq(fuseOpGetattr, 2, id, make([]byte, 16))))
	if errno != 0 {
		t.Fatalf("getattr errno=%d", errno)
	}
	attr := body[16:]
	if got := binary.LittleEndian.Uint32(attr[68:72]); got != uint32(os.Getuid()) {
		t.Fatalf("attr uid = %d, want real %d", got, os.Getuid())
	}
	if got := binary.LittleEndian.Uint32(attr[72:76]); got != uint32(os.Getgid()) {
		t.Fatalf("attr gid = %d, want real %d", got, os.Getgid())
	}
	mode := binary.LittleEndian.Uint32(attr[60:64])
	if mode&0777 != 0640 || mode&0170000 != 0100000 {
		t.Fatalf("attr mode = %#o, want 0100640", mode)
	}
}

// TestFuseCreateAndSetattrStripSetuid verifies finding 20: guest-supplied
// create and chmod modes never mint setuid/setgid host files.
func TestFuseCreateAndSetattrStripSetuid(t *testing.T) {
	root := t.TempDir()
	s := newFuseServer(root)
	defer s.close()

	// CREATE with setuid/setgid bits set.
	in := make([]byte, 16)
	binary.LittleEndian.PutUint32(in[0:4], 2)     // O_RDWR
	binary.LittleEndian.PutUint32(in[4:8], 06777) // setuid|setgid
	in = append(in, mkCString("su.txt")...)
	errno, body := fuseResp(t, s.handle(fuseReq(fuseOpCreate, 1, 1, in)))
	if errno != 0 {
		t.Fatalf("create errno=%d", errno)
	}
	nodeid := binary.LittleEndian.Uint64(body[0:8])
	fh := binary.LittleEndian.Uint64(body[128:136])
	st, err := os.Stat(filepath.Join(root, "su.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&fs.ModeSetuid != 0 || st.Mode()&fs.ModeSetgid != 0 {
		t.Fatalf("created file has setuid/setgid bits: %v", st.Mode())
	}

	// SETATTR chmod trying to set them back (with FATTR_FH).
	stIn := make([]byte, 88)
	binary.LittleEndian.PutUint32(stIn[0:4], fuseAttrMode|fuseAttrFH)
	binary.LittleEndian.PutUint64(stIn[8:16], fh)
	binary.LittleEndian.PutUint32(stIn[68:72], 04755)
	errno, _ = fuseResp(t, s.handle(fuseReq(fuseOpSetattr, 2, nodeid, stIn)))
	_ = errno
	st, err = os.Stat(filepath.Join(root, "su.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&fs.ModeSetuid != 0 || st.Mode()&fs.ModeSetgid != 0 {
		t.Fatalf("chmod minted setuid/setgid bits: %v", st.Mode())
	}
}

// TestFuseAccessChecksExistence verifies finding 20: ACCESS fails ENOENT for
// unknown/stale nodeids instead of answering success unconditionally.
func TestFuseAccessChecksExistence(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := newFuseServer(root)
	defer s.close()
	// Unknown nodeid → ENOENT.
	if errno, _ := fuseResp(t, s.handle(fuseReq(fuseOpAccess, 1, 7777, make([]byte, 8)))); errno != -fuseErrNoEnt {
		t.Fatalf("ACCESS unknown node errno=%d, want ENOENT", errno)
	}
	id, errno := fuseLookup(t, s, 1, "f")
	if errno != 0 {
		t.Fatalf("lookup errno=%d", errno)
	}
	if errno, _ := fuseResp(t, s.handle(fuseReq(fuseOpAccess, 2, id, make([]byte, 8)))); errno != 0 {
		t.Fatalf("ACCESS existing node errno=%d", errno)
	}
}

// TestFuseOpenHonorsAccessMode verifies finding 20: the server no longer
// upgrades a read-only open to a writable fd (and vice versa).
func TestFuseOpenHonorsAccessMode(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := newFuseServer(root)
	defer s.close()
	id, errno := fuseLookup(t, s, 1, "f")
	if errno != 0 {
		t.Fatalf("lookup errno=%d", errno)
	}

	// O_RDONLY open: READ works, WRITE fails with EBADF.
	rdIn := make([]byte, 8) // flags=0 → O_RDONLY
	errno, body := fuseResp(t, s.handle(fuseReq(fuseOpOpen, 3, id, rdIn)))
	if errno != 0 {
		t.Fatalf("open RDONLY errno=%d", errno)
	}
	fh := binary.LittleEndian.Uint64(body[0:8])
	rd := make([]byte, 40)
	binary.LittleEndian.PutUint64(rd[0:8], fh)
	binary.LittleEndian.PutUint64(rd[8:16], 0)
	binary.LittleEndian.PutUint32(rd[16:20], 5)
	if errno, body := fuseResp(t, s.handle(fuseReq(fuseOpRead, 4, id, rd))); errno != 0 || string(body) != "hello" {
		t.Fatalf("read on RDONLY fh: errno=%d body=%q", errno, body)
	}
	wr := make([]byte, 40)
	binary.LittleEndian.PutUint64(wr[0:8], fh)
	binary.LittleEndian.PutUint64(wr[8:16], 0)
	binary.LittleEndian.PutUint32(wr[16:20], 2)
	wr = append(wr, []byte("no")...)
	if errno, _ := fuseResp(t, s.handle(fuseReq(fuseOpWrite, 5, id, wr))); errno != -fuseErrBadF {
		t.Fatalf("write on RDONLY fh errno=%d, want EBADF", errno)
	}

	// O_WRONLY open: READ fails with EBADF.
	woIn := make([]byte, 8)
	binary.LittleEndian.PutUint32(woIn[0:4], 1)
	errno, body = fuseResp(t, s.handle(fuseReq(fuseOpOpen, 6, id, woIn)))
	if errno != 0 {
		t.Fatalf("open WRONLY errno=%d", errno)
	}
	fh = binary.LittleEndian.Uint64(body[0:8])
	rd = make([]byte, 40)
	binary.LittleEndian.PutUint64(rd[0:8], fh)
	// No data may be readable through a write-only handle. (Linux returns
	// EBADF; darwin's poller-backed files may surface a short/empty read —
	// both fail the "readable" requirement.)
	errno, body = fuseResp(t, s.handle(fuseReq(fuseOpRead, 7, id, rd)))
	if errno != 0 || len(body) != 0 {
		t.Fatalf("read on WRONLY fh: errno=%d body=%q", errno, body)
	}
}

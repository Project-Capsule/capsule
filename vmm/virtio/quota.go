package virtio

import "sync"

// Share resource quotas (audit finding 14).
//
// The 9p and virtio-fs shares are the guest's writable window onto host
// storage. Without a cap a guest fills the backing filesystem — sparse
// truncate-extend, millions of tiny files for inode exhaustion — until the
// host disk is out of space, and every other workload on the box fails with
// ENOSPC. The legacy ext4 payload path was inherently size-bounded (its
// backing file had a fixed size); this restores that bound for the share
// backends, and additionally lets the guest see the bound (FUSE STATFS
// reports the cap) so honest guests fail cleanly instead of dying in a
// confusing way deep into a full disk.
//
// Accounting model: charge-before-write with refund on failure. File bytes
// are charged on the grow delta of each write/truncate-extend; inodes on
// create/mkdir/symlink/hardlink. Refunds happen on failure and on
// unlink/rmdir, so leaks self-correct; residual over-counting (an external
// process shrinking files) only makes the quota stricter, never weaker —
// the safe direction. ENOSPC is returned beyond the byte cap, ENFILE beyond
// the inode cap.

// Default share caps (used when the Share leaves the fields zero):
// 8 GiB of file content and 100k inodes is far beyond any honest payload
// working set while keeping a guest from filling the backing filesystem.
const (
	defaultShareMaxBytes  uint64 = 8 << 30
	defaultShareMaxInodes uint64 = 100000
)

// shareQuota is the per-share accounting object shared by every file of one
// 9p connection or FUSE server. Nil-safe: the *at methods treat a nil quota
// as unconfigured... except tests, which construct explicit ones.
type shareQuota struct {
	mu         sync.Mutex
	usedBytes  uint64
	usedInodes uint64
	maxBytes   uint64
	maxInodes  uint64
}

func newShareQuota(maxBytes, maxInodes uint64) *shareQuota {
	if maxBytes == 0 {
		maxBytes = defaultShareMaxBytes
	}
	if maxInodes == 0 {
		maxInodes = defaultShareMaxInodes
	}
	return &shareQuota{maxBytes: maxBytes, maxInodes: maxInodes}
}

// errQuotaExceeded values; kept as plain errors so backends translate them
// (FUSE errno numbers / p9 Errno) at their call sites.
var (
	errShareNoSpace  = errNoSpace{}
	errShareNoInodes = errNoInodes{}
)

type errNoSpace struct{}

func (errNoSpace) Error() string { return "share quota exceeded (ENOSPC)" }

type errNoInodes struct{}

func (errNoInodes) Error() string { return "share inode quota exceeded (ENFILE)" }

// chargeFile accounts a grow of delta bytes, returning ENOSPC when the cap
// would be exceeded. delta <= 0 is a no-op (shrinks and rewrites within the
// existing size are free).
func (q *shareQuota) chargeFile(delta int64) error {
	if q == nil || delta <= 0 {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.usedBytes >= q.maxBytes || uint64(delta) > q.maxBytes-q.usedBytes {
		return errShareNoSpace
	}
	q.usedBytes += uint64(delta)
	return nil
}

// releaseFile refunds delta bytes (failed write, unlink, shrink observed).
func (q *shareQuota) releaseFile(delta uint64) {
	if q == nil || delta == 0 {
		return
	}
	q.mu.Lock()
	if delta > q.usedBytes {
		q.usedBytes = 0
	} else {
		q.usedBytes -= delta
	}
	q.mu.Unlock()
}

// chargeInode consumes one inode slot, returning ENFILE when the cap is
// exhausted.
func (q *shareQuota) chargeInode() error {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.usedInodes >= q.maxInodes {
		return errShareNoInodes
	}
	q.usedInodes++
	return nil
}

// releaseInode refunds n inode slots (failed create, unlink/rmdir).
func (q *shareQuota) releaseInode(n uint64) {
	if q == nil || n == 0 {
		return
	}
	q.mu.Lock()
	if n > q.usedInodes {
		q.usedInodes = 0
	} else {
		q.usedInodes -= n
	}
	q.mu.Unlock()
}

// used returns the current accounting snapshot.
func (q *shareQuota) used() (bytes, inodes uint64) {
	if q == nil {
		return 0, 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.usedBytes, q.usedInodes
}

// caps returns the configured caps (0 = uncapped for that dimension).
func (q *shareQuota) caps() (maxBytes, maxInodes uint64) {
	if q == nil {
		return 0, 0
	}
	return q.maxBytes, q.maxInodes
}

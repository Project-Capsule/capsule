package virtio

import (
	"github.com/hugelgupf/p9/p9"
)

// newNinePServer returns a 9p2000.L server rooted at dir. Kept in its own
// file so the dependency on the p9 library is isolated and easy to see.
//
// The backend is Capsule's confined fd/*at implementation (ninep_confine.go)
// rather than fsimpl/localfs: localfs follows symlinks on setattr/xattr and
// calls umask(0) process-wide on every Tattach. The confined backend never
// touches the process umask and refuses any operation that would resolve
// outside the share root.
func newNinePServer(dir string) *p9.Server {
	return newNinePServerWithLimits(dir, ninePMaxFids, ninePMaxOpenFiles)
}

// newNinePServerWithLimits is newNinePServer with explicit per-connection fid
// and open-file caps; tests use smaller caps to exercise ENFILE/EMFILE.
func newNinePServerWithLimits(dir string, maxFids, maxOpen int) *p9.Server {
	return p9.NewServer(&confinedP9Attacher{
		dir:    dir,
		limits: newP9Limits(maxFids, maxOpen),
	})
}

// newNinePServerWithQuota is newNinePServer with share byte/inode caps
// (finding 14); zero caps select the package defaults.
func newNinePServerWithQuota(dir string, maxBytes, maxInodes uint64) *p9.Server {
	return p9.NewServer(&confinedP9Attacher{
		dir:    dir,
		limits: newP9Limits(ninePMaxFids, ninePMaxOpenFiles),
		quota:  newShareQuota(maxBytes, maxInodes),
	})
}

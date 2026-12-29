package virtio

import (
	"github.com/hugelgupf/p9/fsimpl/localfs"
	"github.com/hugelgupf/p9/p9"
)

// newNinePServer returns a 9p2000.L server rooted at dir. Kept in its own
// file so the dependency on the p9 library is isolated and easy to see.
func newNinePServer(dir string) *p9.Server {
	return p9.NewServer(localfs.Attacher(dir))
}

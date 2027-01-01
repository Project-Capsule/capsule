package virtio

import (
	"encoding/binary"
	"sync"
)

// DeviceIDFS is the virtio device type ID for virtio-fs (virtio spec 5.13).
const DeviceIDFS uint32 = 26

// VirtioFSDevice exposes a host directory to the guest over virtio-fs. It
// implements the virtio-fs transport (config: 36-byte tag + number of request
// queues; queues: hiprio + one request queue) and delegates FUSE protocol
// handling to fuseServer. It is single-request-queue, non-DAX (DAX OFF), and
// processes requests synchronously from the virtqueue notification path, like
// the other devices in this package.
type VirtioFSDevice struct {
	mu      sync.Mutex
	mem     Memory
	tag     string
	root    string
	hiprio  *Queue
	req     *Queue
	irq     func()
	server  *fuseServer
	closed  bool
	started bool
}

// NewVirtioFSDevice creates a virtio-fs device exporting root under mountTag.
// maxBytes/maxInodes are the share's byte/inode caps (finding 14); zero
// selects the package defaults (8 GiB / 100k inodes).
func NewVirtioFSDevice(mem Memory, mountTag, root string, maxBytes, maxInodes uint64) *VirtioFSDevice {
	return &VirtioFSDevice{
		mem:    mem,
		tag:    mountTag,
		root:   root,
		hiprio: NewQueue(64, mem),
		req:    NewQueue(256, mem),
		server: newFuseServerQuota(root, maxBytes, maxInodes),
	}
}

func (d *VirtioFSDevice) DeviceID() uint32 { return DeviceIDFS }

// Features advertises modern virtio only. We do not offer VIRTIO_FS_F_DAX or
// notification features; the guest uses ordinary FUSE READ/WRITE.
func (d *VirtioFSDevice) Features() uint64 { return FeatureVersion1 }

// ReadConfig returns struct virtio_fs_config: char tag[36]; __le32
// num_request_queues (one request queue).
func (d *VirtioFSDevice) ReadConfig(offset uint64, p []byte) {
	var cfg [40]byte
	copy(cfg[0:36], []byte(d.tag))
	binary.LittleEndian.PutUint32(cfg[36:40], 1)
	for i := range p {
		o := offset + uint64(i)
		if o < uint64(len(cfg)) {
			p[i] = cfg[o]
		} else {
			p[i] = 0
		}
	}
}

func (d *VirtioFSDevice) WriteConfig(uint64, []byte) {}

func (d *VirtioFSDevice) Queues() []*Queue { return []*Queue{d.hiprio, d.req} }

func (d *VirtioFSDevice) SetIRQ(raise func()) { d.irq = raise }

func (d *VirtioFSDevice) Activate() {
	d.mu.Lock()
	d.started = true
	d.mu.Unlock()
}

func (d *VirtioFSDevice) Reset() {
	d.mu.Lock()
	// Closing the old server releases its root dirfd and any open file
	// handles instead of leaking them across a guest reset.
	old := d.server
	if old != nil {
		old.close()
	}
	d.server = newFuseServerQuota(d.root, 0, 0)
	if old != nil && old.quota != nil {
		// Keep the SAME quota object across resets: its counters reflect
		// files that still exist in the share (close does not release
		// them), and a fresh counter would let a guest reset its way out
		// of the byte cap (finding 14).
		d.server.quota = old.quota
	}
	d.mu.Unlock()
}

// Notify processes completed request chains on hiprio (q=0) or the request
// queue (q=1).
func (d *VirtioFSDevice) Notify(q int) {
	var queue *Queue
	switch q {
	case 0:
		queue = d.hiprio
	case 1:
		queue = d.req
	default:
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	usedAny := false
	// Bound the work per doorbell to the queue size so a guest cannot pin a
	// vCPU inside one Notify call; the next kick re-arms the drain.
	limit := int(queue.SizeSnapshot())
	for processed := 0; processed < limit; processed++ {
		chain, err := queue.PopChain()
		if chain == nil {
			break
		}
		if err != nil {
			_ = queue.PushUsed(chain, 0)
			usedAny = true
			continue
		}
		out, rerr := chain.ReadOut(d.mem)
		if rerr != nil {
			_ = queue.PushUsed(chain, 0)
			usedAny = true
			continue
		}
		resp := d.server.handle(out)
		if resp == nil {
			// Requests without FR_ISREPLY (FORGET/INTERRUPT) or malformed
			// requests: return the descriptor with zero used length.
			_ = queue.PushUsed(chain, 0)
			usedAny = true
			continue
		}
		usedLen := uint32(0)
		if uint64(len(resp)) <= chain.WritableLen() {
			if werr := chain.WriteWritable(d.mem, resp); werr == nil {
				usedLen = uint32(len(resp))
			}
		}
		_ = queue.PushUsed(chain, usedLen)
		usedAny = true
	}
	if usedAny && d.irq != nil {
		d.irq()
	}
}

func (d *VirtioFSDevice) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	if d.server != nil {
		d.server.close()
	}
	return nil
}

var _ Device = (*VirtioFSDevice)(nil)

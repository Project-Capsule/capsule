package virtio

import (
	"encoding/binary"
	"fmt"
)

// Virtio-vsock constants (linux/virtio_vsock.h).
const (
	VsockHostCID  uint64 = 2 // reserved host CID in virtio-vsock
	VsockGuestCID uint64 = 3 // default guest CID assigned by the VMM

	VsockTypeStream uint16 = 1

	VsockOpInvalid       uint16 = 0
	VsockOpRequest       uint16 = 1
	VsockOpResponse      uint16 = 2
	VsockOpRst           uint16 = 3
	VsockOpShutdown      uint16 = 4
	VsockOpRW            uint16 = 5
	VsockOpCreditUpdate  uint16 = 6
	VsockOpCreditRequest uint16 = 7

	VsockShutdownRcv  uint32 = 1
	VsockShutdownSend uint32 = 2

	// VsockHeaderSize is the packed size of struct virtio_vsock_hdr.
	VsockHeaderSize = 44

	// VsockMaxPayload caps a single guest->host packet payload we accept
	// (matching the 64 KiB+header buffer ceiling of the guest transport).
	VsockMaxPayload = 64 * 1024
)

// VsockHeader is the 44-byte virtio-vsock packet header:
//
//	le64 src_cid; le64 dst_cid; le32 src_port; le32 dst_port;
//	le32 len; le16 type; le16 op; le32 flags; le32 buf_alloc; le32 fwd_cnt;
type VsockHeader struct {
	SrcCID   uint64
	DstCID   uint64
	SrcPort  uint32
	DstPort  uint32
	Len      uint32
	Type     uint16
	Op       uint16
	Flags    uint32
	BufAlloc uint32
	FwdCnt   uint32
}

// Encode serializes the header into its packed little-endian wire form.
func (h VsockHeader) Encode() [VsockHeaderSize]byte {
	var b [VsockHeaderSize]byte
	binary.LittleEndian.PutUint64(b[0:8], h.SrcCID)
	binary.LittleEndian.PutUint64(b[8:16], h.DstCID)
	binary.LittleEndian.PutUint32(b[16:20], h.SrcPort)
	binary.LittleEndian.PutUint32(b[20:24], h.DstPort)
	binary.LittleEndian.PutUint32(b[24:28], h.Len)
	binary.LittleEndian.PutUint16(b[28:30], h.Type)
	binary.LittleEndian.PutUint16(b[30:32], h.Op)
	binary.LittleEndian.PutUint32(b[32:36], h.Flags)
	binary.LittleEndian.PutUint32(b[36:40], h.BufAlloc)
	binary.LittleEndian.PutUint32(b[40:44], h.FwdCnt)
	return b
}

// DecodeVsockHeader parses a packed virtio-vsock header from b (which must be
// at least VsockHeaderSize bytes).
func DecodeVsockHeader(b []byte) (VsockHeader, error) {
	if len(b) < VsockHeaderSize {
		return VsockHeader{}, fmt.Errorf("vsock header too short: %d bytes", len(b))
	}
	return VsockHeader{
		SrcCID:   binary.LittleEndian.Uint64(b[0:8]),
		DstCID:   binary.LittleEndian.Uint64(b[8:16]),
		SrcPort:  binary.LittleEndian.Uint32(b[16:20]),
		DstPort:  binary.LittleEndian.Uint32(b[20:24]),
		Len:      binary.LittleEndian.Uint32(b[24:28]),
		Type:     binary.LittleEndian.Uint16(b[28:30]),
		Op:       binary.LittleEndian.Uint16(b[30:32]),
		Flags:    binary.LittleEndian.Uint32(b[32:36]),
		BufAlloc: binary.LittleEndian.Uint32(b[36:40]),
		FwdCnt:   binary.LittleEndian.Uint32(b[40:44]),
	}, nil
}

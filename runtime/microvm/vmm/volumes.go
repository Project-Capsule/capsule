//go:build linux && amd64

package vmm

import (
	"fmt"
	"os"

	engine "github.com/geekgonecrazy/capsule/vmm"

	corevolume "github.com/geekgonecrazy/capsule/core/volume"
	capsulev1 "github.com/geekgonecrazy/capsule/models/capsule/v1"
)

// prepareVolumeDrives takes the workload's declared volume mounts, verifies
// each volume's LV block device exists, appends it to the VMM block-device
// list in attach order, and returns the matching guest-side VolumeMount list
// (device + mount_path + fstype) for capsule-guest's StartPayloadRequest.
//
// Drive-letter mapping:
//
//	vda = shared rootfs (index 0)
//	vdb = payload disk, when present (index 1)
//	vdc, vdd, ... = user volumes, in spec order
//
// When the payload is served entirely over virtio-9p (no payload block
// device attached), user volumes begin at vdb; firstVolumeLetter is computed
// by the caller from the number of already-attached block devices.
//
// Volumes must already exist (created via `capsulectl volume create`).
// A missing LV is a hard error — unlike the pre-LVM world, we don't
// silently materialize volumes here; that's the volume service's job and
// hiding it caused mount-time surprises.
func (d *Driver) prepareVolumeDrives(mounts []*capsulev1.VolumeMount, drives *[]engine.BlockDevice, firstVolumeLetter byte) ([]*capsulev1.GuestVolumeMount, error) {
	if len(mounts) == 0 {
		return nil, nil
	}
	out := make([]*capsulev1.GuestVolumeMount, 0, len(mounts))
	letter := firstVolumeLetter
	for i, m := range mounts {
		name := m.GetVolumeName()
		mountPath := m.GetMountPath()
		if name == "" || mountPath == "" {
			return nil, fmt.Errorf("mount[%d]: volume_name and mount_path are required", i)
		}
		dev := corevolume.HostPath(name)
		if _, err := os.Stat(dev); err != nil {
			return nil, fmt.Errorf("volume %q: %w (run `capsulectl volume create %s`)", name, err, name)
		}
		*drives = append(*drives, engine.BlockDevice{
			Path:     dev,
			ReadOnly: m.GetReadOnly(),
		})
		out = append(out, &capsulev1.GuestVolumeMount{
			Device:    "/dev/vd" + string(letter),
			MountPath: mountPath,
			Fstype:    "ext4",
			ReadOnly:  m.GetReadOnly(),
		})
		letter++
	}
	return out, nil
}

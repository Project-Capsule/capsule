package helper

import (
	"testing"
)

// Seccomp BPF builder tests. These run the generated program through a
// tiny interpreter so the jump arithmetic is verified on any host — the
// filter's correctness is exactly the kind of thing that must be proven
// before the child runs with default-KILL.

const (
	nrRead  = uint32(63)
	nrWrite = uint32(64)
	nrIoctl = uint32(29)
	nrKDirk = uint32(1234) // not allowlisted
)

func TestSeccompProgramShape(t *testing.T) {
	p := seccompPolicy{AllowNR: []uint32{nrRead, nrWrite}, IoctlNR: nrIoctl, IoctlFDs: []uint32{5, 7, 9}}
	prog := buildSeccompProgram(p)
	// Layout: ld, 2 allow jeqs, ioctl jeq, reload, 3 fd jeqs, ret, ret.
	if len(prog) != 1+2+1+1+3+2 {
		t.Fatalf("program length %d, want %d", len(prog), 1+2+1+1+3+2)
	}
	if prog[0] != (seccompBPFInsn{Code: bpfOpLDW | bpfOpW | bpfOpABS, K: seccompOffsetNR}) {
		t.Fatalf("first instruction = %+v, want ld [nr]", prog[0])
	}
	if act := prog[len(prog)-1]; act.K != bpfRetAllow || act.Code != bpfOpRET|bpfOpK {
		t.Fatalf("last instruction = %+v, want ret ALLOW", act)
	}
	if act := prog[len(prog)-2]; act.K != bpfRetKillThread {
		t.Fatalf("default action = %d, want KILL_THREAD", act.K)
	}
}

func TestSeccompAllowsListedCalls(t *testing.T) {
	p := seccompPolicy{AllowNR: []uint32{nrRead, nrWrite}, IoctlNR: nrIoctl, IoctlFDs: []uint32{5, 7, 9}}
	prog := buildSeccompProgram(p)
	var args [6]uint64
	if act := runSeccompSimulation(prog, nrRead, args); act != bpfRetAllow {
		t.Fatalf("read → %x, want ALLOW", act)
	}
	if act := runSeccompSimulation(prog, nrWrite, args); act != bpfRetAllow {
		t.Fatalf("write → %x, want ALLOW", act)
	}
}

func TestSeccompKillsUnknownSyscall(t *testing.T) {
	p := seccompPolicy{AllowNR: []uint32{nrRead, nrWrite}, IoctlNR: nrIoctl, IoctlFDs: []uint32{5, 7, 9}}
	prog := buildSeccompProgram(p)
	if act := runSeccompSimulation(prog, nrKDirk, [6]uint64{}); act != bpfRetKillThread {
		t.Fatalf("unknown syscall → %x, want KILL", act)
	}
}

func TestSeccompIoctlRestrictedToHandedOffFds(t *testing.T) {
	p := seccompPolicy{AllowNR: []uint32{nrRead}, IoctlNR: nrIoctl, IoctlFDs: []uint32{5, 7, 9}}
	prog := buildSeccompProgram(p)
	mk := func(fd uint64) [6]uint64 { var a [6]uint64; a[0] = fd; return a }
	if act := runSeccompSimulation(prog, nrIoctl, mk(7)); act != bpfRetAllow {
		t.Fatalf("ioctl on handed-off fd 7 → %x, want ALLOW", act)
	}
	if act := runSeccompSimulation(prog, nrIoctl, mk(8)); act != bpfRetKillThread {
		t.Fatalf("ioctl on foreign fd 8 → %x, want KILL", act)
	}
	// ioctl with no args still takes the fd path (args[0]=0 is foreign).
	if act := runSeccompSimulation(prog, nrIoctl, [6]uint64{}); act != bpfRetKillThread {
		t.Fatalf("ioctl arg0=0 → %x, want KILL", act)
	}
}

func TestSeccompDefaultLogMode(t *testing.T) {
	p := seccompPolicy{AllowNR: []uint32{nrRead}, IoctlNR: nrIoctl, IoctlFDs: nil, DefaultLog: true}
	prog := buildSeccompProgram(p)
	if act := runSeccompSimulation(prog, nrKDirk, [6]uint64{}); act != bpfRetLog {
		t.Fatalf("debug mode unknown syscall → %x, want LOG", act)
	}
	// Without debug the same call is killed.
	p.DefaultLog = false
	prog = buildSeccompProgram(p)
	if act := runSeccompSimulation(prog, nrKDirk, [6]uint64{}); act != bpfRetKillThread {
		t.Fatalf("production unknown syscall → %x, want KILL", act)
	}
}

func TestSeccompLargeLadderJumpArithmetic(t *testing.T) {
	// A wide allowlist + wide fd set: the jt chains must still land exactly
	// on allow for every listed nr and on kill for every non-listed one.
	allow := make([]uint32, 0, 60)
	for i := uint32(0); i < 60; i++ {
		allow = append(allow, 100+i)
	}
	fds := make([]uint32, 0, 40)
	for i := uint32(0); i < 40; i++ {
		fds = append(fds, 3+i)
	}
	p := seccompPolicy{AllowNR: allow, IoctlNR: nrIoctl, IoctlFDs: fds}
	prog := buildSeccompProgram(p)
	for _, nr := range allow {
		if act := runSeccompSimulation(prog, nr, [6]uint64{}); act != bpfRetAllow {
			t.Fatalf("allowed nr %d → %x, want ALLOW", nr, act)
		}
	}
	for _, fd := range fds {
		var a [6]uint64
		a[0] = uint64(fd)
		if act := runSeccompSimulation(prog, nrIoctl, a); act != bpfRetAllow {
			t.Fatalf("ioctl fd %d → %x, want ALLOW", fd, act)
		}
	}
	if act := runSeccompSimulation(prog, nrIoctl, mkArgs(uint64(99))); act != bpfRetKillThread {
		t.Fatalf("ioctl fd 99 → %x, want KILL", act)
	}
	if act := runSeccompSimulation(prog, 99999, [6]uint64{}); act != bpfRetKillThread {
		t.Fatalf("nr 99999 → %x, want KILL", act)
	}
}

func mkArgs(fd uint64) [6]uint64 {
	var a [6]uint64
	a[0] = fd
	return a
}

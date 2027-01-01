package helper

// Hand-built classic BPF seccomp filter (no libseccomp, no cgo — the
// vmm tree stays stdlib + x/sys only).
//
// Program shape (helper-process jail, PLAN.md §0):
//
//	ld   [seccomp_data.nr]                       ; load the syscall number
//	jeq  <allowed nr> → allow                    ; one per allowlisted call
//	jeq  <ioctl nr>  → ioctl fd check            ; ioctl is fd-restricted
//	   → ret <KILL | LOG>                        ; default action
//	   ioctl fd check: ld [args[0]]
//	jeq  <handed-off fd> → allow                 ; one per permitted fd
//	   → ret <KILL | LOG>
//	allow: ret ALLOW
//
// ioctl is additionally restricted BY FD NUMBER: the engine only issues
// ioctls against the descriptors the parent handed off (the KVM vm and
// vCPU fds, the TAP fd, the block-device fds), so the filter compares
// args[0] against that set and defaults to the kill action for ioctl
// against any other fd. That is the "where feasible" fd pinning from the
// design: every engine ioctl carries its target fd in arg0, which is
// exactly what seccomp_data exposes.
//
// buildSeccompProgram is pure and unit-testable on any host, including a
// small BPF interpreter that simulates the program against synthetic
// seccomp_data; applySeccomp (linux) loads it with
// prctl(PR_SET_NO_NEW_PRIVS) + seccomp(SECCOMP_SET_MODE_FILTER).

// seccompDataOffsets into struct seccomp_data { int nr; __u32 arch;
// __u64 ip; __u64 args[6]; }.
const (
	seccompOffsetNR   = 0
	seccompOffsetArgs = 16 // args[0], little-endian low word at +0
)

// seccomp actions (the return value).
const (
	bpfRetKillProcess uint32 = 0x80000000 // SECCOMP_RET_KILL_PROCESS
	bpfRetKillThread  uint32 = 0x00030000 // SECCOMP_RET_KILL_THREAD
	bpfRetLog         uint32 = 0x7ffc0000 // SECCOMP_RET_LOG (log + allow)
	bpfRetAllow       uint32 = 0x7fff0000 // SECCOMP_RET_ALLOW
)

// seccompBPFInsn is one classic-BPF instruction (struct sock_filter).
// Mirrored here because x/sys's SockFilter type is GOOS/GOARCH-tagged and
// the builder must run on every host for the unit tests.
type seccompBPFInsn struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

// Classic BPF classes/opcodes used by this builder.
const (
	bpfOpLDW uint16 = 0x00 // BPF_LD class | BPF_W size | BPF_ABS mode components
	bpfOpJMP uint16 = 0x05
	bpfOpRET uint16 = 0x06
	bpfOpW   uint16 = 0x00
	bpfOpABS uint16 = 0x20
	bpfOpJEQ uint16 = 0x10
	bpfOpK   uint16 = 0x00
)

func bpfLoadAbs(off uint32) seccompBPFInsn {
	return seccompBPFInsn{Code: bpfOpLDW | bpfOpW | bpfOpABS, K: off}
}

func bpfJEQ(k uint32, jt, jf uint8) seccompBPFInsn {
	return seccompBPFInsn{Code: bpfOpJMP | bpfOpJEQ | bpfOpK, Jt: jt, Jf: jf, K: k}
}

func bpfRet(k uint32) seccompBPFInsn {
	return seccompBPFInsn{Code: bpfOpRET | bpfOpK, K: k}
}

// seccompPolicy describes the filter to build. Syscall numbers are
// arch-specific and supplied by the caller (see seccomp_linux_amd64.go).
type seccompPolicy struct {
	// AllowNR lists syscall numbers allowed unconditionally.
	AllowNR []uint32
	// IoctlNR is the syscall number of ioctl; it is allowed only when
	// args[0] is one of IoctlFDs (empty IoctlFDs disables ioctl entirely).
	IoctlNR  uint32
	IoctlFDs []uint32
	// DefaultLog switches the default action from KILL to
	// SECCOMP_RET_LOG (log + allow) — the live-tuning capture mode
	// (CAPSULE_VMM_SECCOMP_DEBUG). Never ship a production child with
	// this on: it logs every non-allowlisted syscall and allows it.
	DefaultLog bool
}

// buildSeccompProgram assembles the BPF program for p. Layout (indices
// relative, n = len(AllowNR), k = len(IoctlFDs)):
//
//	0:            ld nr
//	1..n:         jeq AllowNR[i] → allow
//	n+1:          jeq IoctlNR    → +1 (reload args[0]); else → default
//	n+2:          ld args[0] (low word)
//	n+3..n+3+k:   jeq args[0]==IoctlFDs[j] → allow; else next
//	n+3+k+1:      ret default
//	n+3+k+2:      ret allow
func buildSeccompProgram(p seccompPolicy) []seccompBPFInsn {
	n := len(p.AllowNR)
	k := len(p.IoctlFDs)
	def := bpfRetKillThread
	if p.DefaultLog {
		def = bpfRetLog
	}

	prog := make([]seccompBPFInsn, 0, n+k+6)
	prog = append(prog, bpfLoadAbs(seccompOffsetNR))
	// Plain allowlist: each match jumps straight to the trailing allow.
	// jt must skip (n-1-i) remaining plain checks + the whole ioctl block
	// (jeq, reload, k fd checks, default ret = k+3) to land on allow.
	for i, nr := range p.AllowNR {
		jt := uint8((n - 1 - i) + (k + 3))
		prog = append(prog, bpfJEQ(nr, jt, 0))
	}
	if k > 0 {
		// ioctl: true → the next instruction reloads args[0]; false →
		// skip reload + k fd checks to the default ret.
		prog = append(prog, bpfJEQ(p.IoctlNR, 0, uint8(1+k)))
		prog = append(prog, bpfLoadAbs(seccompOffsetArgs))
		for j, fd := range p.IoctlFDs {
			// True → skip remaining fd checks (k-j) + default ret to
			// allow; false → next fd check (or the default ret).
			jt := uint8(k - j)
			prog = append(prog, bpfJEQ(fd, jt, 0))
		}
	}
	prog = append(prog, bpfRet(def))
	prog = append(prog, bpfRet(bpfRetAllow))
	return prog
}

// bpfOffsetInsnCount is the number of instructions before the allow ret;
// exported for tests only via the simulator below.

// runSeccompSimulation interprets prog against a synthetic seccomp_data
// (syscall number nr, args) and returns the action. jt/jf are absolute
// skips per the BPF jump semantics (next = pc + offset + 1).
func runSeccompSimulation(prog []seccompBPFInsn, nr uint32, args [6]uint64) uint32 {
	pc := 0
	for {
		in := prog[pc]
		switch in.Code {
		case bpfOpLDW | bpfOpW | bpfOpABS:
			switch in.K {
			case seccompOffsetNR:
				regA = nr
			case seccompOffsetArgs:
				regA = uint32(args[0])
			default:
				regA = 0
			}
		default:
			panic("unexpected non-load/jump/ret")
		case bpfOpJMP | bpfOpJEQ | bpfOpK:
			if regA == in.K {
				pc += int(in.Jt) + 1
			} else {
				pc += int(in.Jf) + 1
			}
			continue
		case bpfOpRET | bpfOpK:
			return in.K
		}
		pc++
	}
}

// regA is the BPF accumulator for the simulator.
var regA uint32

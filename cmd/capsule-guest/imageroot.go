//go:build linux

package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	capsulev1 "github.com/geekgonecrazy/capsule/models/capsule/v1"
)

// rootfsShareTags / rootfs tags for the image-as-rootfs boot path. The host
// adapter exports the flattened OCI image directory under rootfsShareTag.
const rootfsShareTag = "capsule-rootfs"

// runImageRootfs is PID 1 from the initramfs: mount the shared OCI image
// directory as the root filesystem, pivot_root into it, remount the core
// pseudo-filesystems, then serve the vsock gRPC agent from the new root.
func runImageRootfs(transport string) error {
	if transport != "9p" && transport != "virtiofs" {
		return fmt.Errorf("unsupported rootfs transport %q", transport)
	}
	if err := mountAndPivotRootfs(transport); err != nil {
		return err
	}
	if err := postPivotMounts(); err != nil {
		return fmt.Errorf("post-pivot mounts: %w", err)
	}
	ensureResolvConf()
	stage2, err := installStage2Copy()
	if err != nil {
		return fmt.Errorf("install stage2 helper: %w", err)
	}
	a := newAgent()
	a.imageRootfs = true
	a.stage2Path = stage2
	log.Printf("capsule-guest: image-rootfs ready transport=%s tag=%s", transport, rootfsShareTag)
	return serveAgent(a)
}

// installStage2Copy copies our own executable into the /run tmpfs so the
// payload's PID-namespace init can re-exec us as a stage-2 helper after
// pivot_root (when the initramfs binary is no longer on the image rootfs).
func installStage2Copy() (string, error) {
	data, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		return "", err
	}
	const p = "/run/capsule-guest-stage2"
	if err := os.WriteFile(p, data, 0o755); err != nil {
		return "", err
	}
	return p, nil
}

// runStage2 runs inside the payload's new PID/mount namespace as PID 1:
// mount a /proc for this PID namespace, set the payload hostname, drop
// credentials, and exec the payload in place (same PID 1).
func runStage2(args []string) error {
	// args: <uid> <gid> <cwd> <argv...>
	if len(args) < 4 {
		return fmt.Errorf("bad args")
	}
	uid, err := strconv.ParseUint(args[0], 10, 32)
	if err != nil {
		return fmt.Errorf("uid: %w", err)
	}
	gid, err := strconv.ParseUint(args[1], 10, 32)
	if err != nil {
		return fmt.Errorf("gid: %w", err)
	}
	cwd := args[2]
	argv := args[3:]
	if err := syscall.Mount("proc", "/proc", "proc", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err != nil && err != syscall.EBUSY {
		return fmt.Errorf("mount /proc for payload pidns: %w", err)
	}
	_ = syscall.Sethostname([]byte("payload"))
	if err := syscall.Chdir(cwd); err != nil {
		return fmt.Errorf("chdir %s: %w", cwd, err)
	}
	if gid != 0 || uid != 0 {
		if gid != 0 {
			if err := syscall.Setgid(int(gid)); err != nil {
				return fmt.Errorf("setgid %d: %w", gid, err)
			}
		}
		if uid != 0 {
			if err := syscall.Setuid(int(uid)); err != nil {
				return fmt.Errorf("setuid %d: %w", uid, err)
			}
		}
	}
	path, err := lookPath(argv[0], os.Getenv("PATH"))
	if err != nil {
		return err
	}
	return syscall.Exec(path, argv, os.Environ())
}

func lookPath(file, pathEnv string) (string, error) {
	if strings.Contains(file, "/") {
		return file, nil
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			dir = "."
		}
		cand := filepath.Join(dir, file)
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() && fi.Mode()&0111 != 0 {
			return cand, nil
		}
	}
	return "", fmt.Errorf("executable file not found in $PATH: %q", file)
}

func mountAndPivotRootfs(transport string) error {
	const newRoot = "/newroot"
	if err := os.MkdirAll(newRoot, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", newRoot, err)
	}
	fstype := "9p"
	data := "trans=virtio,version=9p2000.L,msize=262144"
	if transport == "virtiofs" {
		fstype = "virtiofs"
		// Kernel-side permission enforcement: the 6.1 kernel family
		// implies default_permissions on every virtiofs mount —
		// fs/fuse/virtio_fs.c virtio_fs_fill_super() calls
		// virtio_fs_ctx_set_defaults() which sets
		// ctx->default_permissions = 1 unconditionally (allow_other
		// likewise). There is no mount option to turn it on:
		// virtio_fs_parse_param() only accepts dax / dax=<enum>, and
		// mount(2) with data "default_permissions" fails with EINVAL
		// ("virtiofs: Unknown parameter 'default_permissions'"). The
		// FUSE server (vmm/virtio/fuse.go) still answers every request
		// with the truthful host uid/gid/mode of the real file, so the
		// checks the kernel runs under default_permissions are made
		// against the truth — non-root guest processes get real
		// permission checks, root passes as usual.
		data = ""
	}
	if err := syscall.Mount(rootfsShareTag, newRoot, fstype, 0, data); err != nil {
		return fmt.Errorf("mount %s rootfs %q at %s: %w", fstype, rootfsShareTag, newRoot, err)
	}
	log.Printf("capsule-guest: mounted %s rootfs tag=%s at %s", fstype, rootfsShareTag, newRoot)

	// Linux cannot pivot_root(2) away from the initramfs rootfs mount
	// (Documentation/filesystems/ramfs-rootfs-initramfs.rst: "initramfs is
	// rootfs: you can neither pivot_root rootfs, nor unmount it"). Use the
	// kernel-documented switch_root equivalent: chdir into the new root,
	// move that mount over "/", then chroot(".") into it. The old rootfs
	// stays overmounted (hidden) and is reclaimed when the VM exits.
	if err := syscall.Chdir(newRoot); err != nil {
		return fmt.Errorf("chdir %s: %w", newRoot, err)
	}
	if err := syscall.Mount(".", "/", "", syscall.MS_MOVE, ""); err != nil {
		return fmt.Errorf("mount --move %s -> /: %w", newRoot, err)
	}
	if err := syscall.Chroot("."); err != nil {
		return fmt.Errorf("chroot %s: %w", newRoot, err)
	}
	if err := syscall.Chdir("/"); err != nil {
		return fmt.Errorf("chdir /: %w", err)
	}
	return nil
}

func postPivotMounts() error {
	ensureDir := func(p string, mode os.FileMode) {
		_ = os.MkdirAll(p, mode)
	}
	ensureDir("/proc", 0o755)
	ensureDir("/sys", 0o755)
	ensureDir("/dev", 0o755)
	ensureDir("/dev/pts", 0o755)
	ensureDir("/run", 0o755)
	ensureDir("/sys/fs/cgroup", 0o755)

	type m struct {
		source, target, fstype string
		flags                  uintptr
		data                   string
		fatal                  bool
	}
	mounts := []m{
		{"proc", "/proc", "proc", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC, "", true},
		{"sysfs", "/sys", "sysfs", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC, "", true},
		{"devtmpfs", "/dev", "devtmpfs", syscall.MS_NOSUID, "mode=0755", true},
		{"devpts", "/dev/pts", "devpts", syscall.MS_NOSUID | syscall.MS_NOEXEC, "ptmxmode=0666,mode=0620,gid=5", false},
		{"tmpfs", "/run", "tmpfs", syscall.MS_NOSUID | syscall.MS_NODEV, "mode=0755", true},
		{"cgroup2", "/sys/fs/cgroup", "cgroup2", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC, "", false},
	}
	for _, mt := range mounts {
		err := syscall.Mount(mt.source, mt.target, mt.fstype, mt.flags, mt.data)
		if err == nil || err == syscall.EBUSY {
			continue
		}
		if mt.fatal {
			return fmt.Errorf("mount %s -> %s: %w", mt.source, mt.target, err)
		}
		log.Printf("capsule-guest: mount %s -> %s (non-fatal): %v", mt.source, mt.target, err)
	}
	if _, err := os.Lstat("/dev/ptmx"); os.IsNotExist(err) {
		_ = os.Symlink("pts/ptmx", "/dev/ptmx")
	}
	return nil
}

func ensureResolvConf() {
	const p = "/etc/resolv.conf"
	if _, err := os.Lstat(p); err == nil {
		return
	}
	_ = os.MkdirAll("/etc", 0o755)
	_ = os.WriteFile(p, []byte("nameserver 1.1.1.1\nnameserver 8.8.8.8\n"), 0o644)
}

func (a *agent) startImageRootPayload(req *capsulev1.StartPayloadRequest) (*capsulev1.StartPayloadResponse, error) {
	a.mu.Lock()
	if a.started {
		a.mu.Unlock()
		return nil, fmt.Errorf("payload already started")
	}
	a.mu.Unlock()
	if len(req.GetCommand()) == 0 {
		return nil, fmt.Errorf("command is required")
	}

	// Mount declared user volumes into the image rootfs before starting the
	// payload. In image-rootfs mode there are no rootfs/payload block devices
	// ahead of them, so the first volume is /dev/vda.
	for _, vm := range req.GetMounts() {
		dev := vm.GetDevice()
		mp := vm.GetMountPath()
		fstype := vm.GetFstype()
		if fstype == "" {
			fstype = "ext4"
		}
		if mp == "" || !strings.HasPrefix(mp, "/") {
			return nil, fmt.Errorf("volume mount path must be absolute, got %q", mp)
		}
		hostMP := filepath.Clean(mp)
		if err := os.MkdirAll(hostMP, 0o755); err != nil {
			a.unmountVolumes()
			return nil, fmt.Errorf("mkdir volume %s: %w", hostMP, err)
		}
		var flags uintptr
		if vm.GetReadOnly() {
			flags |= syscall.MS_RDONLY
		}
		if err := syscall.Mount(dev, hostMP, fstype, flags, ""); err != nil && err != syscall.EBUSY {
			a.unmountVolumes()
			return nil, fmt.Errorf("mount %s -> %s: %w", dev, hostMP, err)
		}
		a.mu.Lock()
		a.volumeMounts = append(a.volumeMounts, hostMP)
		a.mu.Unlock()
	}

	ensureResolvConf()

	cred, err := resolveUserCredential(req.GetUser())
	if err != nil {
		a.unmountVolumes()
		return nil, fmt.Errorf("resolve user %q: %w", req.GetUser(), err)
	}

	cwd := req.GetWorkingDir()
	if cwd == "" {
		cwd = "/"
	}
	argv := append([]string(nil), req.GetCommand()...)
	env := ensurePath(append([]string(nil), req.GetEnv()...))

	_ = os.Remove(logPath)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		a.unmountVolumes()
		return nil, fmt.Errorf("open log %s: %w", logPath, err)
	}
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		logFile.Close()
		a.unmountVolumes()
		return nil, err
	}
	defer devNull.Close()

	stage2 := a.stage2Path
	if stage2 == "" {
		logFile.Close()
		a.unmountVolumes()
		return nil, fmt.Errorf("stage2 helper path not initialized")
	}
	var wantUID, wantGID uint32
	if cred != nil {
		wantUID, wantGID = cred.Uid, cred.Gid
	}
	stageArgs := []string{
		"__capsule_stage2",
		strconv.FormatUint(uint64(wantUID), 10),
		strconv.FormatUint(uint64(wantGID), 10),
		cwd,
	}
	stageArgs = append(stageArgs, argv...)
	cmd := exec.Command(stage2, stageArgs...)
	cmd.Env = env
	cmd.Dir = "/"
	cmd.Stdin = devNull
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	// Run the payload as PID 1 of its own PID (and mount) namespace via the
	// stage-2 helper: it shares the VM's network namespace (eth0 is the
	// VM's NIC) and inherits the pivoted image root + mounted volumes.
	// CLONE_NEWNS isolates the payload's /proc remount to its own mount ns.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWPID | syscall.CLONE_NEWNS | syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC,
	}

	if err := cmd.Start(); err != nil {
		logFile.Close()
		a.unmountVolumes()
		return nil, fmt.Errorf("exec payload %v: %w", argv, err)
	}

	done := make(chan struct{})
	a.mu.Lock()
	a.started = true
	a.phase = capsulev1.PayloadPhase_PAYLOAD_PHASE_RUNNING
	a.exitCode = 0
	a.message = ""
	a.logDone = false
	a.payloadCmd = cmd
	a.payloadDone = done
	a.payloadEnv = env
	a.mu.Unlock()

	go a.watchImageRootPayload(cmd, logFile, done)

	log.Printf("capsule-guest: payload started pid=%d (host ns; pid 1 in payload pidns) argv=%v", cmd.Process.Pid, argv)
	return &capsulev1.StartPayloadResponse{PayloadPid: int32(cmd.Process.Pid)}, nil
}

// watchImageRootPayload waits for the payload (PID 1 of its PID namespace),
// records its exit status, flushes logs/volumes, and powers the VM off.
func (a *agent) watchImageRootPayload(cmd *exec.Cmd, logFile *os.File, done chan struct{}) {
	err := cmd.Wait()
	_ = logFile.Sync()
	_ = logFile.Close()

	code := int32(0)
	msg := ""
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = int32(ee.ExitCode())
		} else {
			code = -1
			msg = err.Error()
		}
	}

	a.mu.Lock()
	a.phase = capsulev1.PayloadPhase_PAYLOAD_PHASE_EXITED
	if code < 0 && msg != "" {
		a.phase = capsulev1.PayloadPhase_PAYLOAD_PHASE_FAILED
		a.message = msg
	}
	a.exitCode = code
	a.payloadCmd = nil
	a.logDone = true
	a.logCond.Broadcast()
	close(done)
	a.mu.Unlock()

	log.Printf("capsule-guest: payload exited code=%d; unmounting volumes and powering off VM", code)
	a.unmountVolumes()
	syscall.Sync()
	// Give log followers a brief window to drain the final output.
	time.Sleep(200 * time.Millisecond)
	if perr := poweroffGuest(); perr != nil {
		log.Printf("capsule-guest: poweroff failed: %v (agent staying up for inspection)", perr)
	}
}

func (a *agent) execImageRoot(cfg *capsulev1.ExecConfig, stream capsulev1.GuestAgent_ExecServer) error {
	a.mu.Lock()
	baseEnv := append([]string(nil), a.payloadEnv...)
	a.mu.Unlock()
	envMap := map[string]string{}
	order := []string{}
	for _, e := range baseEnv {
		k, v, ok := strings.Cut(e, "=")
		if ok {
			if _, seen := envMap[k]; !seen {
				order = append(order, k)
			}
			envMap[k] = v
		}
	}
	for k, v := range cfg.GetEnv() {
		if _, seen := envMap[k]; !seen {
			order = append(order, k)
		}
		envMap[k] = v
	}
	env := make([]string, 0, len(order))
	for _, k := range order {
		env = append(env, k+"="+envMap[k])
	}
	env = ensurePath(env)

	argv := append([]string(nil), cfg.GetCommand()...)
	// exec.Command LookPath's argv[0] against capsule-guest's own PATH,
	// which is empty (pid 1 in the initramfs). Resolve against the exec
	// env we built instead, falling back to the standard PATH, so
	// `workload exec vm -- sh -c ...` works like it does for containers.
	if !strings.Contains(argv[0], "/") {
		pathEnv := ""
		for _, e := range env {
			if k, v, ok := strings.Cut(e, "="); ok && k == "PATH" {
				pathEnv = v
				break
			}
		}
		resolved, err := lookPath(argv[0], pathEnv)
		if err == nil {
			argv[0] = resolved
		}
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Dir = "/"
	return runExecStream(cmd, cfg.GetTty(), stream)
}

func (a *agent) stopImageRoot(req *capsulev1.StopRequest) (*capsulev1.StopResponse, error) {
	a.mu.Lock()
	cmd := a.payloadCmd
	done := a.payloadDone
	a.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		grace := time.Duration(req.GetGraceSeconds()) * time.Second
		if grace <= 0 {
			grace = 10 * time.Second
		}
		timer := time.NewTimer(grace)
		if done != nil {
			select {
			case <-done:
			case <-timer.C:
				_ = cmd.Process.Kill()
				select {
				case <-done:
				case <-time.After(2 * time.Second):
				}
			}
		} else {
			timer.Stop()
		}
	}

	a.unmountVolumes()
	syscall.Sync()
	a.mu.Lock()
	a.started = false
	a.payloadCmd = nil
	a.mu.Unlock()
	return &capsulev1.StopResponse{}, nil
}

// unmountVolumes unmounts user volumes in reverse mount order so ext4
// commits its journal before the VM is torn down. Safe to call repeatedly.
func (a *agent) unmountVolumes() {
	a.volMu.Lock()
	a.mu.Lock()
	mps := a.volumeMounts
	a.volumeMounts = nil
	a.mu.Unlock()
	a.volMu.Unlock()
	for i := len(mps) - 1; i >= 0; i-- {
		if err := syscall.Unmount(mps[i], 0); err != nil {
			if err2 := syscall.Unmount(mps[i], syscall.MNT_DETACH); err2 != nil {
				log.Printf("capsule-guest: umount %s: %v / %v", mps[i], err, err2)
			}
		}
	}
	if len(mps) > 0 {
		syscall.Sync()
	}
}

// resolveUserCredential parses an OCI image User value ("uid", "uid:gid",
// "name", "name:group") using the image's /etc/passwd and /etc/group.
func resolveUserCredential(spec string) (*syscall.Credential, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "root" || spec == "0" || spec == "0:0" {
		return nil, nil
	}
	userPart, groupPart, hasGroup := strings.Cut(spec, ":")
	uid, passwdGID, err := lookupUser(userPart)
	if err != nil {
		return nil, err
	}
	gid := passwdGID
	if hasGroup && groupPart != "" {
		gid, err = lookupGroup(groupPart)
		if err != nil {
			return nil, err
		}
	} else if !hasGroup && passwdGID == 0 {
		num, perr := strconv.ParseUint(userPart, 10, 32)
		if perr == nil {
			uid = uint32(num)
			gid = 0
		}
	}
	if uid == 0 && gid == 0 {
		return nil, nil
	}
	return &syscall.Credential{Uid: uid, Gid: gid}, nil
}

func lookupUser(s string) (uid, gid uint32, err error) {
	if n, perr := strconv.ParseUint(s, 10, 32); perr == nil {
		// Numeric user: prefer its passwd entry for the primary group.
		if id, p, ok := scanPasswd(s); ok {
			return id, p, nil
		}
		return uint32(n), 0, nil
	}
	if id, g, ok := scanPasswd(s); ok {
		return id, g, nil
	}
	return 0, 0, fmt.Errorf("unknown user %q", s)
}

func scanPasswd(want string) (uid, gid uint32, ok bool) {
	b, rerr := os.ReadFile("/etc/passwd")
	if rerr != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 {
			continue
		}
		if f[0] == want {
			u, e1 := strconv.ParseUint(f[2], 10, 32)
			g, e2 := strconv.ParseUint(f[3], 10, 32)
			if e1 == nil && e2 == nil {
				return uint32(u), uint32(g), true
			}
		}
	}
	return 0, 0, false
}

func lookupGroup(s string) (uint32, error) {
	if n, perr := strconv.ParseUint(s, 10, 32); perr == nil {
		return uint32(n), nil
	}
	b, rerr := os.ReadFile("/etc/group")
	if rerr == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Split(line, ":")
			if len(f) >= 3 && f[0] == s {
				if g, e := strconv.ParseUint(f[2], 10, 32); e == nil {
					return uint32(g), nil
				}
			}
		}
	}
	return 0, fmt.Errorf("unknown group %q", s)
}

// poweroffGuest tells the VMM to stop the VM cleanly via its ACPI PM1a_CNT
// style poweroff port (SLP_EN bit 13 in the high byte).
func poweroffGuest() error {
	return guestPoweroff()
}

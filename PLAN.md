# Plan

Where Capsule is, where it's going, and the gotchas that need cleaning up before it's not a toy.

## What's working today

Walk this checklist top-to-bottom on a running capsule and every item is a green light:

- **Boot** — `make image && make qemu`; `capsuled` runs as PID 1, mounts /perm, brings up eth0, supervises containerd, listens on :50000 over TLS 1.3.
- **Auth (mTLS + adopt + EdDSA JWT)** — `capsuled` generates `/perm/tls/server.{crt,key}` on first boot; `capsulectl adopt <host>` pins the server fingerprint TOFU and enrolls the operator's pubkey via the boot-time claim window (zero keys + 30-min timer). Every subsequent RPC requires a per-call EdDSA JWT; replay-protected by a JTI cache. `auth/doc.go` is the source of truth.
- **Containers** — `capsulectl apply -f` → `containerd` pulls + runs. Host networking works. Bridge networking via CNI works with port mappings (container port ↔ host port via CNI portmap plugin).
- **MicroVMs** — in-process pure-Go KVM engine (`vmm/`). Image-mode VMs boot a Capsule-built Linux 6.1 kernel with a tiny initramfs containing `capsule-guest`; the flattened OCI image directory is exported directly as the VM's root filesystem over **virtio-fs (default) or virtio-9p** (mount tag `capsule-rootfs`), and the entrypoint is exec'd as PID 1 by a stage-2 helper (no `/dev/vda` rootfs, no payload.ext4, no runc; the hardware VM boundary replaces the container sandbox). The vsock agent survives switch_root for logs/exec/stop and user volumes attach as virtio-blk (`/dev/vda`, …), mounted into the image root before payload start. The old shared-rootfs (`vm-shared.ext4`) + runc payload path remains for BYO-kernel/non-image-mode VMs and via `rootfsTransport: legacy`. No per-VM hypervisor process or API socket. `--serial` streams kernel+capsule-guest serial output for debugging.
- **MicroVM port mapping** — iptables DNAT tagged with `capsule-vm:<workload>` comment; teardown finds + removes. Tested with nginx on :8080 reachable via curl.
- **MicroVM NAT / DNS** — MASQUERADE rule for `172.20.0.0/16`; capsule-guest injects a default `/etc/resolv.conf` (`1.1.1.1`, `8.8.8.8`) into the OCI payload if absent.
- **Volumes, unified** — thin LVs in VG `capsule` at `/dev/capsule/vol-<name>`, ext4 formatted. Containers mount directly; VMs attach as virtio-blk. Same block device, one mounter at a time.
- **Storage substrate** — `/perm` is a plain LV in the capsule VG; user volumes are thin LVs in the sibling `thinpool`. VG is initialized on first boot if the PERM partition is blank. (VM payloads are flattened directories exported as the VM rootfs over virtio-fs or virtio-9p; the legacy path also supports ext4 payload fallback; unifying payload snapshots into the thin pool is tracked in Next §2.)
- **Custom VM kernel** — `kernel/config` + `kernel/Dockerfile` + `kernel/build.sh` build the microVM `vmlinux` from Linux 6.1 LTS in Docker (Firecracker CI config baseline plus built-in `CONFIG_NET_9P{,_VIRTIO}`, `CONFIG_9P_FS`, `CONFIG_VIRTIO_FS`, `CONFIG_FUSE_FS`). `make image` / `make update-bundle` automatically stage `build/vmlinux` (clean checkouts build it; `VMLINUX=/path` overrides).
- **Lifecycle** — `workload stop / start / restart`; `desired_state=STOPPED` persists across capsule reboots.
- **Logs + Exec** — container workloads via containerd; MicroVM workloads via the vsock agent (`capsule.v1.GuestAgent`). Same `capsulectl` commands, kind-transparent.
- **`workload cp`** — scp-style file/directory copy in and out of containers and MicroVMs (kubectl-style tar-pipe through Exec; see "Gotchas" below for the rewrite tracked).
- **Persistence** — SQLite at `/perm/state.db`. Workloads + volumes survive capsule reboots.
- **Reconciler spec-drift detection** — `apply -f` on a workload whose spec changed (image, command, env, mounts, etc.) recreates the workload instead of silently keeping the old container/VM. The drift check lives in `core/reconciler/`.
- **Image push (side-loading)** — `capsulectl image push <docker-save.tar | oci-tar>` streams an image into containerd's local cache. Lets workloads run without a reachable registry (air-gapped, private images, etc.). `capsulectl image list` shows the cache.
- **Per-capsule hostname** — `/perm/capsule/hostname` if set; otherwise derived from the primary MAC. Survives A/B slot flips because it lives on `/perm`, not the rootfs.
- **A/B OS updates** — `capsulectl capsule update push <bundle.tar>` streams a new rootfs+kernel+initramfs to the inactive slot, GRUB flips active, capsule reboots; tentative-commit on first successful boot, auto-rollback to the known-good slot on health failure. `update confirm` locks it in.
- **Breakglass / debug** — `capsulectl capsule debug` deploys a privileged container with host PID + bind-mounted `/dev` + `/sys` + `/perm` + `/sbin`/`/usr/sbin`/`/usr/bin`, drops you into an interactive shell, cleans up on exit (or `--keep`).
- **System introspection** — `capsulectl capsule info` (hostname, kernel, uptime, CPU, memory, boot disk, thinpool fill %), `capsulectl capsule logs -f` (tails `capsuled`'s own slog over gRPC, no SSH needed).
- **Real hardware** — boots end-to-end on Beelink (Intel Jasper Lake) with UEFI, AHCI/SATA M.2 SSDs, and the linux-lts 6.18 kernel. Same image boots under QEMU.
- **mDNS discovery + short IDs** — every capsule announces itself as `_capsule._tcp.local.` with `capsule_id`, stable 16-bit short ID (`capsule-a3f2`), adopted flag, and version. `capsulectl discover` browses the LAN and prints a table with TLS fingerprints fetched directly per row. HDMI banner shows the short ID next to the IP.
- **One-pass install** — boots in **installer mode** automatically when running on removable media (USB stick / SD card) with at least one viable internal target (non-removable, large enough, no existing Capsule MBR). In installer mode, capsuled exposes only `InstallService` (unauthenticated, gated by physical USB possession — same trust model as the claim window) and skips containerd, the reconciler, scheduler, and every workload path. `capsulectl install <short-id>` resolves the installer via mDNS, captures + confirms the fingerprint, generates an operator keypair, and drives `InstallService.Install`. The installer writes a fresh MBR (`b1a570ff` BLASTOFF signature), copies the boot + slot_a + slot_b partitions byte-for-byte from the USB to the target, initializes LVM on PERM, and seeds `/perm/firstboot.json` with a pre-generated capsule_id + TLS keypair + the operator's pubkey. On first boot of the target disk, capsuled ingests the bundle, skips the claim window, and comes up already adopted as the context the CLI already saved.

## Proposals

Designs we've committed to *on paper* but not yet started building. Each is its own doc under `docs/`; read before touching the relevant code area.

- **[docs/encrypted-volumes.md](docs/encrypted-volumes.md)** — Per-volume LUKS2 with a TPM-sealed node master, recovery codes printed once at create/init. The full failure-mode matrix is in the doc.
- **[docs/external-disks.md](docs/external-disks.md)** — Pools as a first-class concept: attach / adopt / detach secondary and external (USB) disks, with optional whole-pool or per-volume encryption. Companion to encrypted-volumes.
- **[docs/pci-devices.md](docs/pci-devices.md)** — Operator-registered device passthrough for containers (GPUs, FPGAs, USB-serial). v1 is containers-only; microVM passthrough waits on PCI/virtio-gpu support in the VMM (see Next #7).
- **[docs/fabric.md](docs/fabric.md)** — A WireGuard mesh between capsules with declarative per-workload allow-list policy. Stable cross-host workload IPs in `100.64.0.0/10`. Default-deny. Operator-driven enrollment, no central control plane.
- **[docs/edge.md](docs/edge.md)** — Exposing fabric workloads to the public internet via a capsule-managed Caddy. Direct DNS or behind a cloud LB / CDN. Builds on the fabric proposal.
- **[docs/live-migration.md](docs/live-migration.md)** — Operator-orchestrated migration between capsules for containers and microVMs: CRIU paths, optional backend snapshots, and LVM-thin volume transfer/cutover.

## Next (in rough priority order)

### 0. VMM isolation / hardening (HIGH PRIORITY for multi-tenant)

The in-process Go VMM runs vCPU threads and device models inside capsuled's address space (PID 1, root). That eliminates the old per-VM subprocess attack surface and socket, but it also means the VMM shares capsuled's memory, capabilities, and crash domain. Before running untrusted multi-tenant workloads, consider defense-in-depth:

- a restricted helper process per VM (or a set of VMs) with seccomp and minimal caps, moving the KVM/device code out of PID 1
- cgroup memory/CPU limits around that helper
- keeping KVM device access and host-side file descriptors narrowly scoped

For single-tenant homelab the current embedded engine is acceptable; this matters most if/when we run untrusted workloads, multi-tenant, or compliance-adjacent workloads. The `vmm/` package is deliberately dependency-free so it can be lifted into a helper process later.

### 0a. VMM security remediation (2026-12-30 audit)

Tracked remediation of the 32 findings from the 2026-12-30 in-process VMM
security audit (the audit document itself lives outside the repo). Wave 1 is
shipped and unit-tested on host; waves 2–4 remain. Wave 1 is explicitly a
stopgap short of the per-VM helper process in §0 above.

- [x] **1 (CRITICAL, wave 1)** — virtio-fs: root dirfd + `openat2(RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS)` confinement, parent `*at` ops, fd-based setattr, stored dirfd readdir; symlink/magic-link escapes rejected.
- [x] **2 (CRITICAL, wave 1)** — 9p: confinement test confirmed host truncate + xattr through symlink fid on p9 v0.4.1's `localfs`; replaced with confined fd/`*at` backend, symlink-fid setattr/xattr rejected.
- [x] **3 (HIGH, wave 1 stopgap)** — panic containment: recover per vCPU/device goroutine converts to per-VM `requestStop`, plus reconciler and gRPC recovery interceptors.
- [x] **4 (HIGH, wave 3)** — full transport/queue lock discipline: per-Queue mutex covers config+indices, device mutex > queue lock > transport lock ordering documented (queue.go header), config writes refused while a queue is Ready or the device is DRIVER_OK, reset bumps a queue generation so in-flight drains' chains can't be completed into a re-initialised used ring; `-race` hammer across blk/net/vsock/9p/virtiofs (`TestQueueConcurrentConfigWrites`, `TestDeviceConcurrentMMIOAndNotify`).
- [x] **5 (HIGH, wave 1)** — avail-index delta validation marks malformed ring broken; per-doorbell drain budget ≤ queue size in every device `Notify`.
- [x] **6 (HIGH, wave 1)** — blk 4 MiB request cap + `VIRTIO_BLK_F_SIZE_MAX`, pre-allocation bounds, chunked streaming reads, no `uint32` truncation.
- [x] **7 (HIGH, wave 2)** — vsock guest→host receive buffer credit enforced in `handleGuestPacketLocked` (over-credit RW dropped + RST/connection failed); `rxBuf` hard byte backstop and released when drained.
- [x] **8 (HIGH, wave 2)** — vsock `pendingRx` capped by packets (256) and bytes (1 MiB); CreditUpdates coalesce to one per connection, other stateless replies (RST) drop on full; `flushTxLocked` backpressures through `txPending`.
- [x] **9 (HIGH, wave 2)** — 9p device enforces negotiated msize (from Rversion) / hard 4 MiB before copying, rejects oversized chains with Rlerror EMSGSIZE, and bounds queued request bytes (8 MiB, Rlerror EAGAIN on full; never drops accepted requests).
- [x] **10 (HIGH, wave 1)** — p9 `umask(0)` leak eliminated by replacing `localfs` with the confined backend (never touches process umask); regression test asserts umask preserved across Tattach.
- [x] **11 (HIGH, wave 2)** — virtio-fs per-device open-handle cap (1024, EMFILE beyond) and Reset closes old server handles (regression test asserts no fd leak across resets).
- [x] **12 (HIGH, wave 2)** — UART serial sink capped at latest 8 MiB (`uart.CappedWriter`), async bounded drop-on-full queue off `pioMu`, TX IRQ pulsed only on false→true edge, serial log perms 0600.
- [ ] **13 (HIGH, wave 1 partial / wave 4 remaining)** — guest-RAM `MADV_DONTFORK|MADV_DONTDUMP`, capsuled `PR_SET_DUMPABLE=0` + `oom_score_adj=-500` shipped; **wave 4: host-aware admission control shipped** (`vmm/admission.go`): per-VM vCPUs ≤ host logical CPUs and `KVM_CAP_NR_VCPUS`, RAM ≤ host MemAvailable/MemTotal (`/proc/meminfo`), package-wide aggregate tracker caps the sum of live VM reservations at 75% of host RAM (overridable via `vmm.SetAggregateMemoryLimitMiB`), wired into `Driver.EnsureRunning` so rejection surfaces as a workload error; reservation held for the machine's lifetime, released on Remove/failure. **Remaining: cgroup enforcement (memory.max/cpu.max) — lands with the per-VM helper process.**
- [x] **14 (HIGH, wave 4)** — share disk/inode quotas and honest statfs: `Share.MaxBytes`/`MaxInodes` (defaults 8 GiB / 100k inodes) enforced in both confined backends — charged on write/truncate-extend/create/mkdir/symlink/link, refunded on unlink/rmdir and on failed ops; ENOSPC beyond the byte cap, ENFILE beyond the inode cap. FUSE STATFS now reports the real backing-dir statfs intersected with the caps (capped shares report the cap as total size with accounted free blocks). 9P STATFS stays ENOSYS (the p9 protocol surface for it remains unexposed). Accounting starts at share-attach time; pre-existing content is uncharged (documented). Tests: `quota_test.go`, `ninep_quota_test.go` (ENOSPC/ENFILE/refunds/capped statfs numbers).
- [x] **15 (MEDIUM, wave 3)** — net TX MTU+header cap/runt drop and vsock TX header-first size cap before `ReadAll` shipped (wave 1); `Memory.Validate(addr, len)` added and consulted before any allocation in the chain read/write helpers, so a huge-Len/invalid-Addr descriptor fails without allocating (`TestValidateBeforeAllocation`).
- [x] **16 (MEDIUM, wave 2)** — vsock credit forgery closed: guest `buf_alloc` clamped to 1 MiB, `fwd_cnt` ahead of `txSent` is a protocol error (RST + failed conn), `pendingRx` bounds backpressure `Write`; credit math modulo-2³², batched replies append, reserved CIDs rejected.
- [x] **17 (MEDIUM, wave 3)** — TAP `WriteFrame` bounded wait (2×100 ms) then deliberate drop; POLLERR/POLLHUP honoured instead of spinning; polls run outside the TAP rwlock so `Close` never queues behind a full TAP queue; net TX releases the device mutex across the backend write (`TestNetTXWriteDoesNotBlockDeviceMutex`; TAP itself is linux-only).
- [x] **18 (MEDIUM, wave 4)** — bridge L2 egress filtering: per-VM rules generated deterministically and installed idempotently with nftables (bridge family, covering both guest→host input and guest→lateral forward) with an ebtables fallback and a logged warning when neither exists (defense-in-depth, never boot-critical). Pins the VM's source MAC and IP (172.20.254.X, IPv4 + ARP sender IP), drops STP/pause/LLDP destinations, VLAN + 802.1ad frames, and rogue DHCP-server replies (UDP sport 67). Plus the in-engine half: virtio-net TX drops frames whose source MAC is not the device's configured MAC (`net.go` extractTxFrameLocked). Rule generation is unit-tested for exact argv everywhere (`l2filter_test.go`); **live application of the rules is live-verify-later** — this dev host cannot run nft/ebtables, and the `arp saddr ip` match inside the bridge family needs confirmation on the target kernel.
- [x] **19 (MEDIUM, wave 3)** — FUSE node table: FORGET/BATCH_FORGET with lookup refcounts (evict at zero), 65536-node cap returning ENFILE when the guest forgets nothing (unreferenced readdir internings evicted first), unlink/rename-overwrite eagerly invalidate the victim node and subtree so a stale nodeid cannot alias a different file, and READDIR verifies the dirfd's inode before interning stale paths. O_PATH-fd-per-node remains wave-4-adjacent.
- [x] **20 (MEDIUM, wave 3)** — FUSE permission model: attribute replies report the real host uid/gid/mode, ACCESS requires node existence and defers to the guest kernel, setuid/setgid stripped from create/setattr modes, OPEN/CREATE honour the guest access mode (O_RDONLY is no longer upgraded to a writable fd). Kernel-side enforcement is `default_permissions` — a virtiofs mount option, not an INIT protocol flag — so capsule-guest now mounts with `-o default_permissions`. **Live-boot verification still pending.**
- [x] **21 (MEDIUM, wave 3)** — FUSE: `fuseServer.mu` no longer held across host filesystem I/O (snapshot under lock, I/O outside, brief re-lock for table updates); READDIR streams from the OPENDIR dirfd with byte-budget pagination and read-ahead buffering (O(page), not O(n²)); per-notify work stays bounded by the wave-1 chain cap.
- [x] **22 (MEDIUM, wave 2)** — confined 9p backend caps live fids (4096, ENFILE) and concurrently open files (1024, EMFILE) per connection.
- [x] **23 (MEDIUM, wave 2)** — moot: confined 9p backend rejects all xattr ops with EOPNOTSUPP, so txattrcreate cannot buffer guest data.
- [x] **24 (MEDIUM, wave 3)** — 9p wedges: Tlock implemented with POSIX shared/exclusive/unlock semantics (non-blocking → LockStatus-blocked, blocking bounded by a 5 s timeout); Tflush answered locally with Rflush at device level, never forwarded (no flush-of-self/in-flight deadlock); server/parser death marks the device dead, completes all pending chains with Rlerror EIO and fails further requests instead of a silent lifetime wedge; `Close` waits at most 5 s then force-closes every pipe end. Tests in `ninep_wave3_test.go`.
- [x] **25 (MEDIUM, wave 3)** — 9p readdir/tread counts: `Treaddir` count is a byte budget in the confined backend (4096-entry cap retained) and the device clamps `Tread`/`Treaddir` counts to the negotiated msize before the server sees them, so replies always fit the connection and no pool-buffer slice-out-of-range path exists.
- [x] **26 (MEDIUM, wave 3)** — net RX: frames the guest can never deliver (>MTU+Ethernet, no MRG_RXBUF) dropped at readLoop instead of head-of-line blocking; `pending` capped by frames (256) and bytes (1 MiB); `Reset` clears pending; backend read death is logged, sets a device-level RX-stopped state and stops the VM through the panic-handler path (normal close does not). Tests in `net_wave3_test.go`.
- [x] **27 (MEDIUM, wave 3)** — virtio state machine: status writes monotonic (0 = full reset), FEATURES_OK requires ACK|DRIVER, DRIVER_OK requires FEATURES_OK and activates once, queue config/ready rejected after DRIVER_OK and while Ready, Notify requires DRIVER_OK + queue Ready, reset re-initialises every queue and calls the device Reset. Matches the Linux virtio-mmio/virtio-core boot sequence (`Transport.handleStatus` comment). Tests in `mmio_state_test.go`. **Live-boot verification on real hardware still pending.**
- [x] **vsock protocol-error teardown residuals (wave 3)** — srcCID/dstCID validation, source-port == the connection's guest port for RW, RW after SHUTDOWN(Send) rejected with connection teardown (Read unblocks with the error, conn removed from `d.conns`), dial timeout/cancellation sends RST, EOF sticky after a guest half-close. Tests in `vsock_wave3_test.go`.
- [x] **9p getattr on a planted symlink is lstat-only (follow-up review residual)** — the reviewer reported the stat path following a guest-planted final symlink (`Fstatat` with flags 0) and leaking the host target's stat (existence/size/mode/uid/gid/mtime) through Tgetattr. At HEAD the getattr/walk/setattr paths already resolved via `lstatRel`; the follow-up removed the remaining follow-capable stat helpers outright (`statRel(rel, follow)` deleted, `statAt` is lstat-only), so the share's stat surface is structurally symlink-follow-free in both backends. Verified independently that every `statAt`/`lstatRel` call site (9p + FUSE) passes no-follow semantics. Regression test `TestNinePGetattrSymlinkIsLstatOnly` (drives Tgetattr over the raw 9p client): with a follow-mutant it returns the host target's stat (mode `100600`, size `0`, mtime leaked) and fails; fixed it reports the link's own stat (symlink bit, target-string length, link mtime) and passes. Walk stops AT a symlink (symlink QID type, guest kernel follows via Treadlink); walking *through* a link component is rejected (Rlerror) rather than traversed.
- [x] **9p undecodable requests no longer wedge a tag forever (fuzz-found)** — the p9 dependency answers a message it cannot decode (truncated body, string length past the message) with Rlerror carrying NOTAG (0xFFFF) instead of the request's tag, so the device left the hostile chain pending forever (silent-wedge class of finding 24; a pending NOTAG collision could even complete an honest in-flight NOTAG request with the wrong error). The device now treats an unmatched-tag reply as a server protocol anomaly and marks the device dead, completing all pending chains with Rlerror EIO (finding 24c machinery). Regression test `TestNinePUndecodableRequestDoesNotWedge`.
- [x] **Hostile-input fuzz targets (wave 3 follow-up)** — `FuzzVirtioQueue` (avail rings + descriptor chains through `PopChain`/`PushUsed`/`ReadAllCapped`/`ReadOutCapped`/`WriteWritableAt` over fake memory), `FuzzFuseDispatch` (raw FUSE request soup through `fuseServer.handle` over a confined temp share), `FuzzNinepRequests` (raw messages through the 9p device request path, framing/tag parsing, queue-cap rejectors and the confined backend over the pipe harness, plus a no-wedge follow-up check) and `FuzzVsockPacket` (header decode/encode + device TX/RX/event entry against a live established connection). Hermetic: fake memory, temp shares, shrunk 9p lock/Close timeouts; no KVM/TAP/network. Seed corpora run as ordinary unit tests in CI (`go test` mode), so coverage counts without continuous fuzzing; 30 s per-target local fuzzing found no crashes (exec counts in the wave report), and fuzzing is what surfaced the undecodable-request wedge above (cause fixed, not recovered).

- [x] **KVM HLT/INTR exit spin backoff (wave 3, low-sev)** — consecutive idle exits back off (yield after 4096 rounds, 50 µs sleep after 65536), reset on the first real exit (`vmm/backoff.go`, `TestVCPUIdleBackoff`).
- [ ] **28 (MEDIUM, wave 4)** — crash-loop backoff and async guest-ready off the reconcile loop.
- [x] **29 (MEDIUM, wave 4)** — teardown orphan prevention: the driver keeps the VM tracked until the engine confirms death (`shutdownUntilDead`: bounded Shutdown, escalating to a second Stop, ×3), surfaces "removal stuck" through `Status.Message`, and skips destructive cleanup (state dir, payload dir, snapshot release) while the VM may still run. **SIGKILL escalation of a stuck VM lands with the per-VM helper process (Phase B).**
- [x] **30 (MEDIUM, wave 4)** — `Machine.Start` lifecycle state machine (`vmm/lifecycle.go`, unit-tested on any host): full idle→starting→running→stopping→stopped/failed phases under a mutex; concurrent Start rejected with a clear error; Shutdown/Wait during setup honored (stop signal aborts setup at checkpointed steps and teardown runs; Wait blocks until terminal); failed setup is terminal — the Machine cannot be restarted, callers create a new one (`vmm.ErrMachineTerminal`).
- [x] **31 (MEDIUM, wave 4)** — teardown races: `pulseIRQ` reads the VM fd through an atomic pointer nil'd before close with a stop-signal short-circuit; `kvm.VM` fd access is RWMutex-guarded so `Close` never nils the file under an in-flight ioctl (IRQ callback races); `closeResources` quiesces guest-memory writers in a documented order — vsock device closed FIRST (wakes every blocked host writer; all guest-memory writes through it are serialized on the device mutex), then the net RX goroutine (Close waits for rxDone), then the remaining devices — and only then unmaps guest RAM.
- [x] **32 (MEDIUM, wave 4)** — CPUID masking: the installed view never advertises VMX (leaf 1 ECX.5), SVM (leaf 0x80000001 ECX.2), the AMD perf-counter-extension bits, or the architectural PMU leaf (0xA) — even when the host kernel has nested virt or PMU enabled. Everything else stays truthful (masking is about not advertising capabilities the engine cannot provide, not host-model hiding). Logic on a portable entry type, unit-tested on any host (`cpuid_mask_test.go`). **Live-verify on a nested-virt-enabled host still pending.**

### 0b. Per-VM helper process (2027-01, wave-B keystone)

The jailer replacement: each VM's device models and vCPU loops run in a
dedicated unprivileged child process (`vmm/helper` + engine handoff
plumbing), so a guest-triggered panic, wedge or OOM kills one VM instead of
capsuled (PID 1). Privileged setup stays in capsuled: open /dev/kvm,
KVM_CREATE_VM + vCPU fds, guest RAM as a **memfd** (MAP_SHARED, both
processes map it; kernel/initrd/boot tables loaded by the parent), TAP fd,
block-device fds, the serial log fd, a per-VM unix listener for the vsock
bridge, and a control socketpair. The child re-executes capsuled's own
binary via /proc/self/exe (`os/exec`, fd 3 = control socketpair; the child
never inherits capsuled's address space) and receives every other
descriptor over SCM_RIGHTS, verifying each by kind-specific probes.

Child privilege ladder, applied before any guest code runs:
`PR_SET_NO_NEW_PRIVS` → capability bounding set dropped bit-by-bit +
`capset` empty → `setgroups([])`/`setgid`/`setuid` to the `capsule-vm`
user when resolvable (root-with-zero-caps fallback, logged) → **Landlock**
(only the serial log write + the share dirs rw; non-fatal on kernels
without it) → **seccomp** (hand-built classic BPF allowlist, ioctl
fd-restricted to the handed-off fds, default KILL; `CAPSULE_VMM_SECCOMP_DEBUG=1`
switches the default to `SECCOMP_RET_LOG` for the live tuning capture).
Per-VM **cgroup v2** (`capsule-vm.<name>`: memory.max = RAM+256 MiB,
cpu.max = vCPUs×100000/100000, pids.max) is applied by the parent, best-effort.
Control protocol: length-prefixed JSON frames `ready` → `run` → `stop` /
`exit` over the socketpair. vsock: the child owns the virtio-vsock device
and serves `CONNECT <port>` framing on the per-VM unix socket;
`DialVsock` in helper mode connects there. The serial CappedWriter/
AsyncWriter wrapping moved from the driver into engine setup so both
modes get identical console-flood caps. Finding 29's completion: `Remove`
escalates a stuck shutdown to **SIGKILL of the child pid**, after which
destructive cleanup proceeds — orphans are impossible in helper mode.

Status: the tree compiles for linux/amd64 + arm64 and host, all engine
and helper unit tests pass (`-race` included). **Helper mode is
off-by-default** (`CAPSULE_VMM_EXEC_MODE=helper` opts in; in-process stays
the verified default) because the handoff path and seccomp allowlist have
never executed against a real kernel — the local dev host has no KVM.
Live session must: (1) boot a VM with `CAPSULE_VMM_EXEC_MODE=helper
CAPSULE_VMM_SECCOMP_DEBUG=1`, capture the syscall set (`ausearch -sc
seccomp` / dmesg), tighten `childSyscallAllowlist`; (2) verify SCM_RIGHTS
of KVM fds works on the target kernel; (3) verify cgroup writes under the
real /sys/fs/cgroup; (4) confirm the `arp saddr ip` match inside the
nftables bridge family; (5) re-check serial/share ownership after the
privilege drop; (6) then flip the default in `ExecMode()`.

- [x] Engine `Config.ExecMode` (`inproc` | `helper`), parent setup/handoff/control (`vmm/helper_parent_linux_amd64.go`), child run loop (`vmm/helper_child_linux_amd64.go`), `capsuled` re-exec entry (`cmd/capsuled/main.go`).
- [x] `vmm/helper`: protocol framing (tested), seccomp BPF builder + simulator tests, Landlock ruleset, SCM_RIGHTS send/receive/verify, privilege drop, cgroup writers (tested against a fake cgroupfs).
- [x] Per-VM cgroup wiring in the spawn path; SIGKILL escalation in `Driver.Remove`.
- [x] Serial cap moved to engine setup (both modes).

### 1. Resource limits on MicroVMs

Expose `resources: { cpuMillis, memoryMib, pidsMax }` in `MicroVMSpec`. Translate to `linux.resources` in the OCI config `capsule-guest` writes. runc already enforces. Kubernetes-style limits without the indirection.

### 2. Unify VM payload disks with the LVM thin pool

**Natural follow-up to the LVM thin migration** — the user-volume half landed and was verified end-to-end on the VPS; the VM-payload half was explicitly deferred because of a containerd/LVM ownership clash documented below. Pick this up when you're next in the storage code; ~2 days of work on top of the groundwork already in place.

Today user volumes live in the capsule VG's thin pool, but VM payloads are still flattened directories exported as the VM rootfs over virtio-fs (default) or virtio-9p (legacy mode also has an ext4 fallback for old kernels); there is no block-level CoW between identical VMs. The right architecture (fly.io pattern) is to put VM payloads in the same thin pool via containerd's devmapper snapshotter so 10 identical VMs share image blocks until they write.

Blocker: containerd's devmapper snapshotter wants to own a thin pool's device-id allocation. LVM-managed pools don't expose the internal `-tpool` dm device usefully, and the LVM-visible pool LV rejects the thin-pool messages containerd sends. Fix is to create the thin pool via `dmsetup` directly (data + metadata LVs backing it, still LVM-managed, but the pool target itself is dmsetup-constructed). Then `pool_name` in containerd config matches a dm device containerd fully owns.

Scope: rework `boot/boot_linux.go:initializeCapsuleVG` to create raw `thinmeta`/`thindata` LVs and then `dmsetup create capsule-thinpool` over them. Re-enable devmapper as default snapshotter in `image/etc/containerd-config.toml`. Rework `runtime/microvm/vmm/image.go:preparePayload` to use the snapshot-prepare path (git history has an earlier snapshot-based implementation that was reverted). Re-verify end-to-end on the VPS with two identical alpine VMs: the second should boot under 5 s and `lvs` should show the thin pool dedup'ing extents.

### 3. Volume data lifecycle (builds on LVM thin)

Now that `/perm` is an LVM thin pool and every volume is a thin LV, snapshot/backup/migration is mostly plumbing over existing LVM primitives. Rough order:

- **Phase B — Local snapshots.** `capsulectl volume snapshot <vol> [--name v1]` → `lvcreate -s` (instant, thin, shares extents with source). `capsulectl volume snapshots list <vol>` and `volume restore <vol> <snap>` (creates a new LV from the snapshot). Retention rotation as a scheduled job. Same semantics as fly.io's default daily snapshots + 5-day retention.
- **Phase C — Offline export/import.** `capsulectl volume export <vol> [--snapshot]` → snapshot then stream `dd | zstd` to stdout or an image file. Matching `volume import <name> <file>`. Covers the 90% "back this up somewhere" case — no new daemons, just shell-out pipelines.
- **Phase D — Cross-capsule live migration (dm-clone + iSCSI).** Source exports the snapshot as an iSCSI LUN; destination stacks `dm-clone` over an empty LV with the iSCSI export as the remote source. VM boots immediately on the destination; blocks hydrate in the background. DISCARD pass-through on the guest short-circuits empty space. This is fly.io's machine-migration mechanism. ~2-3 weeks of real work, wait until there's actually a second capsule to migrate between.

Adjacent, scoped-out as separate proposals: **at-rest encryption** ([docs/encrypted-volumes.md](docs/encrypted-volumes.md)) layers LUKS2 per-volume with a TPM-sealed node master, and **multi-disk pools** ([docs/external-disks.md](docs/external-disks.md)) makes the second/external disk a first-class operator concept. Both are independent from this lifecycle work — read the proposals before designing snapshot/export wire formats so the same keys carry through.

### 4. Low-priority cleanup

Accumulated lint/dead code spotted in passing. Batch into a single cleanup PR when someone's in the area:
- `runtime/container/driver.go` — unused `errNotFound` sentinel near EOF; unused `_ = strings.ToLower` import-suppression hack above it.
- `boot/boot_linux.go:38` — `initPlatform(ctx)` takes a `context.Context` that's no longer used; either use it or drop it.
- `boot/boot_linux.go:279` — switch `strings.Split` → `strings.SplitSeq` per analyzer (Go 1.25+ perf nit).

### 5. CLI polish

- `capsulectl workload list` should show declared port mappings (today they're only in `workload get`).
- `capsulectl workload get` could print a human-friendly summary on top of the JSON.
- `capsulectl volume mount <name> <path>` — mount a volume LV on the capsule shell for inspection without a workload.
- `--wait` flag on `apply` / `start` / `restart` — block until phase=Running.

### 6. Fleet / multi-capsule CLI

`capsulectl --capsule a.example.com,b.example.com workload list` — sequential fan-out, tabled output. The named-capsules half of this already shipped with the auth work (`~/.config/capsule/config.yaml` with named contexts; `--capsule` resolves "name | host:port | $CAPSULE_HOST | current context"). What's missing is **fan-out** across multiple targets in one command, and the cross-capsule workload reachability story.

The reachability piece is its own proposal: [docs/fabric.md](docs/fabric.md) — a WireGuard mesh between capsules with declarative per-workload allow-list policy. And the natural follow-up, [docs/edge.md](docs/edge.md), exposes fabric workloads to the public internet via a Caddy-on-Capsule edge. Fleet fan-out at the CLI layer and the fabric at the network layer are independent work — either can ship first — but they meet at `capsulectl fabric enroll <a> <b>`, which is the first CLI verb that takes two capsules.

### 7. MicroVM device passthrough / alternate backends

`VMMBackend` reserves a slot for an alternate backend, while the built-in in-process VMM remains the default. Extending the in-process engine with **virtio-gpu** or **PCI/VFIO passthrough** (or adding an alternate backend) unlocks GPU/NIC workloads inside microVMs. The motivating use case and the operator-facing shape are designed in [docs/pci-devices.md](docs/pci-devices.md) — v1 of that proposal is containers-only because the current VMM exposes only virtio-mmio devices and no PCI bus.

### 8. Prebuilt capsule-debug image

`capsulectl capsule debug` currently uses `alpine:3.20` and tells the operator to `apk add lvm2 e2fsprogs iptables iproute2` once they're inside. That works (lvm2 etc. happily talk to the host's LVM via the bind-mounted /dev + /sys + /perm) but adds 5–10 seconds to the first session and needs network access to dl-cdn.alpinelinux.org. Replace with a small purpose-built image we publish to a registry — `ghcr.io/<org>/capsule-debug:<version>` — with the toolchain baked in: `lvm2`, `e2fsprogs`, `iptables`, `iproute2`, `util-linux`, `blkid`, `strace`, `tcpdump`, `lsof`, plus host bin compatibility (the bind-mounted host /sbin/lvs etc. work directly when the image's libdir matches Alpine's). Make the default image override-able with `--image` so operators can use their own. Keep the alpine fallback documented for air-gapped environments.

## Gotchas to clean up

Things that currently work but are brittle, hacky, or "good enough for now."

### Networking

- **VM IP allocation** is hash-of-workload-name → `172.20.254.X`, X = `(hash % 252) + 2`. Collisions possible above ~20 VMs. Swap for a real IPAM that tracks allocations in sqlite.
- **MASQUERADE is a blanket rule** on all traffic leaving the capsule. Fine for homelab; needs narrowing if Capsule ever lives on a shared L2.
- **Port mapping doesn't consider conflicts.** Two VMs both declaring `hostPort: 8080` will both install DNAT rules; whichever got there first wins. Validate at Apply time.
- **No cross-capsule reachability for workloads.** Each capsule's `br0` is a private island. The design for fixing this lives in [docs/fabric.md](docs/fabric.md) (WireGuard mesh + per-workload policy) and the public-exposure half in [docs/edge.md](docs/edge.md). Both are still proposals, not implementation.

### MicroVM lifecycle

- **In-process VMs die with capsuled.** VMs are goroutines inside capsuled, so a capsuled restart drops every running VM (there is no zombie-VM reconnection problem); the reconciler recreates them from desired state on the next tick. `Stop()` tears down vCPU threads and closes the TAP fd before `teardownTAP`, and `setupTAP` retains its nuke-and-retry path for stale busy TAPs.
- **Payload directory on `/perm` must be cleaned up.** The flattened OCI payload directory lives at `/perm/capsule/vms/<name>/payload` for the VM's lifetime (in legacy mode also `payload.ext4` when the kernel lacks 9p); the per-VM initramfs lives under the `/run` state dir. `Remove` deletes both; a capsuled crash before Remove can leave stale payload artifacts that the next apply overwrites/cleans.
- **Custom kernel build + ACPICA patch.** The bundled `build/vmlinux` is Linux 6.1.128 from `kernel/config`, with built-in 9p, virtio-fs/FUSE and CGROUP_BPF. Because the Firecracker-derived config has `CONFIG_PCI=n`, `kernel/patches/acpi-skip-pci-config-space.patch` makes ACPICA skip installing its default PCI config-space handler; without it `acpi_ev_install_region_handlers` returns `AE_BAD_PARAMETER` and the kernel refuses to load any ACPI tables (hiding the LNRO0005 virtio-mmio devices). `make image` builds/stages `build/vmlinux` automatically; `VMLINUX=/path` overrides.
- **Exec -t over vsock has no window-resize** — we get the ExecResize message from the client but the exec backend has no way to forward it mid-session. Needs a console-socket protocol. Low priority — most interactive use is `-t` for a short command; real sessions via `capsulectl exec` work with 80x24. In image-rootfs mode the payload runs as PID 1 of its own PID/mount namespace while `exec` commands run in the agent's mount namespace/root (same image + mounted volumes); in legacy mode exec still runs under runc in the payload namespace.
- **Guest ready timeout is 60s**, generous to cover contended cloud VMs. Could be smarter (e.g., adapt based on kernel boot time).
- **Volume-flush on Stop relies on the guest agent.** `agent.Stop` unmounts every user volume before returning so ext4 commits its journal before the VM is torn down; the driver sends Stop over the in-memory `guestConn` before `Machine.Shutdown`. Because VMs do not survive a capsuled restart, there is no zombie VM whose guest unmount can be skipped; a host crash still relies on ext4 journal replay. If the in-memory VM entry is gone, `Remove` simply tears down deterministic resources (TAP, port rules, payload dir).

### MicroVM rootfs transport benchmark (2026-12-28, VPS nested KVM, alpine:3.20, 1 vCPU/512 MiB)

Identical workloads over the flattened OCI rootfs directory. Lower is better for tree-walk; higher is better for throughput.

| Metric | virtio-fs (default) | 9p |
|---|---|---|
| apply → Running | 23606 ms | 23745 ms |
| kernel boot (first serial → Run /init) | 16.37 s | 16.46 s |
| dd write 200 MB `conv=fsync` | **47.6 MB/s** | 45.9 MB/s |
| dd read 200 MB (guest caches dropped) | 62.8 MB/s | **98.7 MB/s** |
| create 500 files/20 dirs | **13.4 s** | 17.5 s |
| walk 500 files/20 dirs (`find -type f`) | **1.62 s** | 4.45 s |
| 2nd VM boot while first runs | **23447 ms** | 24102 ms |
| 2 VMs concurrent dd write (per-VM) | 20.4 / 24.0 MB/s | **26.5 / 25.6 MB/s** |

Recommendation: **virtio-fs as the default rootfs transport.** Boot time is
equal, metadata-heavy operations (tree walk 2.7× faster, file creation 1.3×
faster) matter most for a root filesystem (exec/loader/library lookups), and
single-VM write throughput is slightly higher. 9p remains selectable
(`rootfsTransport: 9p` / `CAPSULE_VM_ROOTFS_TRANSPORT=9p`) and is better for
large sequential reads and aggregate parallel-write throughput on this
single-request-queue synchronous FUSE server; making the FUSE server dispatch
requests off the vCPU thread / multiple request queues is the next optimization
to close that gap.

### Volumes

- **No concurrent-mount protection beyond what the kernel gives you.** `volume list` shows `MOUNTED_BY` but nothing prevents a user from declaring the same volume on two containers; the second mount fails at runtime (ext4 refuses). Enforce at Apply time.
- **`volume delete` after a crashed workload** may leave `/run/capsule/mounts/<workload>/` dirs. `unmountContainerVolumes` best-effort cleans these.
- **Thin pool exhaustion is fatal.** Overcommitted volumes + a guest that fills one → pool ENOSPC → writes to *every* thin LV in the pool start failing. Need to configure `thin_pool_autoextend_threshold` / `thin_pool_autoextend_percent` in `/etc/lvm/lvm.conf` and expose pool fill % as a capsule metric. Capsule doesn't yet.
- **Volume resize is grow-only.** `resize2fs` can shrink ext4 but requires `e2fsck -f` first and is dangerous; not exposed. Must be detached — the `refsTo` check enforces this.
- **Volumes are unencrypted at rest.** A stolen disk reveals everything. The fix is designed in [docs/encrypted-volumes.md](docs/encrypted-volumes.md) (LUKS2 + TPM-sealed node master + per-volume + master recovery codes); the secondary-disk story builds on top in [docs/external-disks.md](docs/external-disks.md). Both still proposals.

### Build / dev loop

- **Buildkit + `mknod`** — overlayfs doesn't allow character-device mknod in Docker RUN, so `vm-shared.ext4` dev nodes are injected via `debugfs` after `mkfs.ext4 -d`. Requires `e2fsprogs-extra` in the rootfs. Works but unusual enough to be surprising.
- **SCP with `-C` (compression) corrupts 2.7 GB disk.raw uploads** on at least one macOS→Linux path we hit. Use `scp` (no -C) for disk.raw. Needs investigation — may be an ssh client bug.
- **pack.sh preserves /perm across rebuilds** by extracting the existing disk.raw's partition 3 before repacking. If someone runs `make clean` they wipe all capsule state. Make sure that's intended before ripping it out.
- **VMM engine is pure Go.** `vmm/` imports only the standard library and `golang.org/x/sys` (plus `github.com/hugelgupf/p9` for the 9p server); the virtio-fs FUSE server is plain structs over the virtqueue with no new dependencies. It must never gain cgo/libc dependencies or import other Capsule packages, so it stays extractable.
- **Bundled VM kernel 6.1.128** is required for `CONFIG_CGROUP_BPF=y` (runc 1.2+ legacy path). The old 4.14 quickstart kernel doesn't have BPF cgroup support and `runc run` fails with `bpf_prog_query(BPF_CGROUP_DEVICE): invalid argument`. Don't swap back. Source config and build live in `kernel/`.

### Daemon / reconciler

- **Reconciler is serial** — one Tick runs `reconcileOne` for every workload sequentially. A slow EnsureRunning (15-20s for a VM that cold-starts) blocks the rest. Acceptable at homelab scale; doesn't scale to 50+ workloads. Parallelize with a worker pool + per-workload mutex eventually.
- **`boot.ExecMu` is a coarse mutex** for *all* exec.Command calls vs the reap loop. Correct but pessimistic. Long-running `runc exec` sessions (interactive shells) hold it the whole time, so orphans pile up until the exec returns. PR-level fix: waitid(WNOWAIT) peek + skip tracked PIDs.
- **Go's `exec.Cmd.Wait` vs Wait4(-1)** race was the original source of pain. The mutex is the right fix at our scale. Revisit if/when we do a PID-tracking reaper.

### Observability

- **No metrics.** No Prometheus endpoint, no `capsulectl capsule stats`. Worth adding once the fleet CLI exists.
- **`capsulectl workload events`** — the reconciler could write a rolling event log (`applied → pulling → starting → running`) visible to operators.

### Security

- **mTLS + EdDSA JWT shipped** — see the "What's working today" entry. Trust boundary is now the operator's pubkey + the pinned server fingerprint. Keys live at `/perm/tls/server.{crt,key}`; authorized operator pubkeys live in SQLite.
- **PCI/GPU passthrough for containers** is designed in [docs/pci-devices.md](docs/pci-devices.md) but not yet implemented. Today there is no way to give a workload host hardware beyond standard `/dev` nodes.
- **Workloads run as root inside the container by default.** User namespaces are doable via runc config but not wired. Acceptable for homelab; revisit if multi-tenant.
- **`capsulectl capsule debug` deploys a privileged container with host PID + host mount + bind-mounted `/dev` + `/sys` + `/perm`** — anyone with operator credentials can compromise the host. mTLS + the authorized-keys table is the only gate; treat operator JWT loss as full-host compromise.

## Anti-goals

Things people ask for that are intentionally out of scope for Capsule:

- **Kubernetes compatibility.** Capsule is a smaller shape on purpose. If you want k8s, run k3s inside a capsule.
- **Autoscaling.** That's the future orchestrator's job, not the capsule's.
- **Web UI.** Capsule is CLI / API first; a UI on top is welcome as a separate project.
- **Cluster gossip / auto-discovery.** Capsules never advertise themselves to a discovery bus, never auto-join a cluster, never elect leaders. The fabric proposal ([docs/fabric.md](docs/fabric.md)) adds operator-driven peering between capsules (encrypted, point-to-point WireGuard) but is explicit about *not* doing gossip — peers are added by `capsulectl fabric enroll`, not by broadcasting. The CLI fans out to the fleet; nothing on the network does.

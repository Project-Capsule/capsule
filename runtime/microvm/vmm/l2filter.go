//go:build linux && amd64

package vmm

import (
	"fmt"
	"log/slog"
	"os/exec"
	"strings"

	"github.com/geekgonecrazy/capsule/boot"
)

// L2 filter appliers (audit finding 18). See l2filter_rules.go for the rule
// model; this file runs the generated commands.
//
// Behavior contract: filtering is defense-in-depth, not boot-critical. If
// neither nftables nor ebtables exists, or rule application fails outright,
// the callers log a warning and continue — a VM must boot on a host without
// any firewall tooling, exactly as it does today without these rules. All
// execs hold boot.ExecMu like every other shell-out from capsuled.

// l2Tool preferences, resolved once per call via PATH lookup.
var (
	l2NftPath      = "/usr/sbin/nft"
	l2EbtablesPath = "/usr/sbin/ebtables"
)

// applyL2Filter installs the egress rules for one VM's TAP. Prefers
// nftables (bridge family), falls back to ebtables, and degrades to a
// logged warning when neither is available. Never fails the boot.
func applyL2Filter(workload, tap, mac, ip string) error {
	chain := l2ChainID(workload)
	if _, err := exec.LookPath(l2NftPath); err == nil {
		err := runL2Commands(l2NftPath, l2NftInstallCommands(tap, mac, ip, chain), l2NftExistsOK)
		if err == nil {
			return nil
		}
		// nftables exists but the rules could not be applied (old kernel
		// without bridge-family ARP support, permissions, ...). Fall
		// through to ebtables rather than silently running unfiltered.
		slog.Warn("nftables L2 filter install failed", "workload", workload, "err", err)
	}
	if _, err := exec.LookPath(l2EbtablesPath); err == nil {
		if err := runL2Commands(l2EbtablesPath, l2EbtablesInstallCommands(tap, mac, ip, chain), l2EbtablesExistsOK); err == nil {
			// Jumps in INPUT/FORWARD are not idempotent with -A; only
			// append them if the listing does not already contain one
			// for this TAP. (Checked after the main install; a repeat
			// call converges.)
			l2EnsureEbtablesJumps(tap, chain)
			return nil
		} else {
			slog.Warn("ebtables L2 filter install failed", "workload", workload, "err", err)
		}
	}
	slog.Warn("no L2 filtering tool available; VM egress is UNFILTERED on the bridge (defense-in-depth only, VM still runs)",
		"workload", workload, "tap", tap)
	return nil
}

// removeL2Filter tears down one VM's rules. Best-effort and idempotent;
// failures are logged, never propagated.
func removeL2Filter(workload, tap string) {
	chain := l2ChainID(workload)
	if _, err := exec.LookPath(l2NftPath); err == nil {
		_ = runL2Commands(l2NftPath, l2NftRemoveCommands(tap, chain), l2NftGoneOK)
	}
	if _, err := exec.LookPath(l2EbtablesPath); err == nil {
		_ = runL2Commands(l2EbtablesPath, l2EbtablesRemoveCommands(tap, chain), l2EbtablesGoneOK)
	}
}

// runL2Commands executes each argv command; okFn decides whether an error
// is an acceptable "already in the desired state" outcome.
func runL2Commands(bin string, cmds [][]string, okFn func(string, string) bool) error {
	boot.ExecMu.Lock()
	defer boot.ExecMu.Unlock()
	for _, args := range cmds {
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err != nil && !okFn(err.Error(), strings.TrimSpace(string(out))) {
			return fmt.Errorf("%s %s: %w: %s", bin, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// l2NftExistsOK treats "table/chain exists" and "no such" errors as
// success, making the install sequence idempotent and the teardown
// sequence tolerant.
func l2NftExistsOK(errText, out string) bool {
	combined := errText + " " + out
	return strings.Contains(combined, "File exists") ||
		strings.Contains(combined, "exists") ||
		strings.Contains(combined, "No such file or directory")
}

func l2NftGoneOK(errText, out string) bool {
	combined := errText + " " + out
	return strings.Contains(combined, "No such file or directory") ||
		strings.Contains(combined, "does not exist") ||
		strings.Contains(combined, "File exists")
}

// l2EbtablesExistsOK/-GoneOK mirror the nft tolerances ("chain already
// exists", "Object does not exist").
func l2EbtablesExistsOK(errText, out string) bool {
	combined := errText + " " + out
	return strings.Contains(combined, "already exists") ||
		strings.Contains(combined, "exists")
}

func l2EbtablesGoneOK(errText, out string) bool {
	combined := errText + " " + out
	return strings.Contains(combined, "does not exist") ||
		strings.Contains(combined, "No such")
}

// l2EnsureEbtablesJumps re-adds the INPUT/FORWARD jumps for this TAP only
// if the listing does not already show them (ebtables -A is not idempotent
// and duplicates accumulate otherwise). Best-effort.
func l2EnsureEbtablesJumps(tap, chain string) {
	boot.ExecMu.Lock()
	defer boot.ExecMu.Unlock()
	out, err := exec.Command(l2EbtablesPath, "-L").CombinedOutput()
	if err != nil {
		return
	}
	needle := "-i " + tap
	for _, c := range []string{"INPUT", "FORWARD"} {
		if !l2ListingHasJump(string(out), c, needle, chain) {
			_ = exec.Command(l2EbtablesPath, "-A", c, "-i", tap, "-j", chain).Run()
		}
	}
}


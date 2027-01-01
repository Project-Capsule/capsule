package vmm

// Bridge L2 egress filtering (audit finding 18).
//
// A VM's TAP is a bridge port on the shared br0, and the guest controls
// every byte of what it transmits. Without filtering, a malicious guest can
// spoof other workloads' MACs and IPs, ARP-spoof the host gateway and the
// containers on br0, answer DHCP faster than the real server, or send STP
// BPDUs / LLDP / pause frames that confuse the bridge. This is lateral
// movement between guests and into host services.
//
// The fix mirrors what the portmap work does: deterministic rules generated
// per-VM, installed idempotently, tagged with the workload identity so
// teardown can find them, applied preferentially with nftables (bridge
// family — it sees all L2 traffic on bridge ports, including ARP) with an
// ebtables fallback, degrading to a logged warning when neither tool
// exists. The filters are defense-in-depth, not boot-critical: a missing
// tool MUST NOT fail the VM.
//
// The generated rules pin each VM's egress identity:
//   - source MAC must be the VM's configured (deterministic) MAC;
//   - IPv4 source address must be the VM's bridge IP (172.20.254.X);
//   - ARP sender IP must match the same address;
//   - STP (01:80:c2:00:00:00), MAC-pause (01:80:c2:00:00:01) and LLDP
//     (01:80:c2:00:00:0e) destination frames are dropped;
//   - VLAN-tagged frames (0x8100 and 802.1ad 0x88a8) are dropped — a guest
//     must not reach another bridge VLAN;
//   - egress UDP source port 67 (DHCP server replies) is dropped — the VM
//     is never a DHCP server.
//
// Rule generation is in this build-tag-free file so the exact argv is unit
// testable everywhere; the appliers live in l2filter.go (linux).

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// bridge-family table and chain naming for the nftables implementation.
const (
	l2NftTable = "capsule_vm"
)

// l2Rule is one filter rule as executable argv tokens (each token is one
// argv element). Generated identically for nftables and ebtables.
type l2Rule struct {
	nft      []string // arguments after "nft add rule bridge <table> <chain>"
	ebtables []string // arguments after "ebtables -A <chain>"
}

// l2ChainID derives a safe nftables/ebtables chain identifier from the
// workload name: names are operator input, and nft identifiers only accept
// alphanumerics plus underscore. A short hash suffix keeps distinct names
// distinct after sanitization.
func l2ChainID(workload string) string {
	sum := sha256.Sum256([]byte(workload))
	id := make([]byte, 0, 16)
	for _, c := range []byte(workload) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
			if len(id) < 8 {
				id = append(id, c)
			}
		} else if len(id) < 8 {
			id = append(id, '_')
		}
	}
	return string(id) + "_" + hex.EncodeToString(sum[:2]) // <= 13 chars
}

// l2EgressRules generates the per-VM egress drop rules. The nft rules are
// expressed in the bridge family (they run inside every base chain the VM's
// traffic traverses: bridge input AND bridge forward, i.e. guest→host and
// guest→guest/lateral); ebtables rules are per-chain bodies for INPUT and
// FORWARD.
func l2EgressRules(mac, ip string) []l2Rule {
	rules := []l2Rule{
		{
			// Pin the source MAC: the guest rewrites its NIC MAC via
			// WriteConfig and can otherwise impersonate every other
			// workload on the bridge.
			nft:      []string{"ether", "saddr", "!=", mac, "counter", "drop"},
			ebtables: []string{"-s", "!" + mac, "-j", "DROP"},
		},
		{
			// STP BPDUs: a guest must not participate in (or disrupt)
			// the bridge's spanning tree.
			nft:      []string{"ether", "daddr", "01:80:c2:00:00:00", "counter", "drop"},
			ebtables: []string{"-d", "01:80:c2:00:00:00", "-j", "DROP"},
		},
		{
			// MAC control pause frames: could stall other ports' TX.
			nft:      []string{"ether", "daddr", "01:80:c2:00:00:01", "counter", "drop"},
			ebtables: []string{"-d", "01:80:c2:00:00:01", "-j", "DROP"},
		},
		{
			// LLDP: topology discovery frames must not leak VM topology
			// or lie to listeners on the bridge.
			nft:      []string{"ether", "daddr", "01:80:c2:00:00:0e", "counter", "drop"},
			ebtables: []string{"-d", "01:80:c2:00:00:0e", "-j", "DROP"},
		},
		{
			// VLAN-tagged frames: the guest has no VLAN policy.
			nft:      []string{"ether", "type", "0x8100", "counter", "drop"},
			ebtables: []string{"-p", "0x8100", "-j", "DROP"},
		},
		{
			// 802.1ad (Q-in-Q) outer tags.
			nft:      []string{"ether", "type", "0x88a8", "counter", "drop"},
			ebtables: []string{"-p", "0x88a8", "-j", "DROP"},
		},
		{
			// IPv4 source pin: only the VM's own bridge IP egresses with
			// its MAC (rule 1 already pairs them).
			nft:      []string{"ip", "saddr", "!=", ip, "counter", "drop"},
			ebtables: []string{"-p", "IPv4", "--ip-source", "!" + ip, "-j", "DROP"},
		},
		{
			// ARP sender-IP pin: an ARP announcement claiming another
			// workload's IP (poisoning their caches) is dropped.
			nft:      []string{"arp", "saddr", "ip", "!=", ip, "counter", "drop"},
			ebtables: []string{"-p", "ARP", "--arp-ip-src", "!" + ip, "-j", "DROP"},
		},
		{
			// DHCP server replies: a guest is never a DHCP server; this
			// kills rogue-DHCP races against the real server.
			nft:      []string{"meta", "l4proto", "udp", "udp", "sport", "67", "counter", "drop"},
			ebtables: []string{"-p", "IPv4", "--ip-protocol", "udp", "--ip-source-port", "67", "-j", "DROP"},
		},
	}
	return rules
}

// l2NftInstallCommands returns the full nftables command sequence for one
// VM: table, the two base chains (bridge input/forward hooks so guest→host
// and guest→lateral traffic are both covered), the per-VM filter chain, and
// the jump + drop rules. Every command is argv (each element one token).
// The applier treats "already exists" errors as success so the sequence is
// idempotent, and flushes the per-VM chain before re-adding rules so
// re-install after a MAC/IP change converges to exactly one rule set.
func l2NftInstallCommands(tap, mac, ip, chain string) [][]string {
	var cmds [][]string
	add := func(args ...string) { cmds = append(cmds, args) }

	add("add", "table", "bridge", l2NftTable)
	// Base chains hooking the two places a guest frame can go after
	// entering the bridge on its TAP: to the host itself (input) or on to
	// another port (forward). Priority 0 = before the standard filter
	// chains; policy accept (the per-VM chain carries only drops).
	add("add", "chain", "bridge", l2NftTable, chain+"_in",
		"{", "type", "filter", "hook", "input", "priority", "0", ";", "policy", "accept", ";", "}")
	add("add", "chain", "bridge", l2NftTable, chain+"_fwd",
		"{", "type", "filter", "hook", "forward", "priority", "0", ";", "policy", "accept", ";", "}")
	// Idempotent re-install: flush the per-VM chains before re-adding.
	add("flush", "chain", "bridge", l2NftTable, chain+"_in")
	add("flush", "chain", "bridge", l2NftTable, chain+"_fwd")
	// Jump from the base chains only for this VM's TAP, tagged with the
	// chain id for teardown discovery.
	add("add", "rule", "bridge", l2NftTable, chain+"_in",
		"iifname", "\""+tap+"\"", "jump", chain+"_r", "comment", "\"capsule-vm:"+chain+"\"")
	add("add", "rule", "bridge", l2NftTable, chain+"_fwd",
		"iifname", "\""+tap+"\"", "jump", chain+"_r", "comment", "\"capsule-vm:"+chain+"\"")
	add("add", "chain", "bridge", l2NftTable, chain+"_r")
	for _, r := range l2EgressRules(mac, ip) {
		args := append([]string{"add", "rule", "bridge", l2NftTable, chain + "_r"}, r.nft...)
		add(args...)
	}
	return cmds
}

// l2NftRemoveCommands returns the teardown sequence for one VM: remove the
// jump rules by their comment, then delete the chains. Idempotent — the
// applier ignores "no such chain/rule" errors.
func l2NftRemoveCommands(tap, chain string) [][]string {
	var cmds [][]string
	add := func(args ...string) { cmds = append(cmds, args) }
	add("delete", "rule", "bridge", l2NftTable, chain+"_in",
		"iifname", "\""+tap+"\"", "jump", chain+"_r", "comment", "\"capsule-vm:"+chain+"\"")
	add("delete", "rule", "bridge", l2NftTable, chain+"_fwd",
		"iifname", "\""+tap+"\"", "jump", chain+"_r", "comment", "\"capsule-vm:"+chain+"\"")
	add("delete", "chain", "bridge", l2NftTable, chain+"_r")
	add("delete", "chain", "bridge", l2NftTable, chain+"_in")
	add("delete", "chain", "bridge", l2NftTable, chain+"_fwd")
	return cmds
}

// l2EbtablesInstallCommands returns the ebtables fallback sequence: a
// per-VM user chain, flush, jumps in INPUT and FORWARD, then the drop
// rules. Idempotency for the jumps (which -A would duplicate) is the
// applier's job: it only adds a jump if the chain listing does not already
// show one for this TAP.
func l2EbtablesInstallCommands(tap, mac, ip, chain string) [][]string {
	var cmds [][]string
	add := func(args ...string) { cmds = append(cmds, args) }
	add("-N", chain)
	add("-F", chain)
	for _, c := range []string{"INPUT", "FORWARD"} {
		add("-A", c, "-i", tap, "-j", chain)
	}
	for _, r := range l2EgressRules(mac, ip) {
		args := append([]string{"-A", chain}, r.ebtables...)
		add(args...)
	}
	return cmds
}

// l2EbtablesRemoveCommands returns the ebtables teardown: exact-match
// deletes of the jump rules (the specs are deterministic from the tap and
// chain names) and chain deletion.
func l2EbtablesRemoveCommands(tap, chain string) [][]string {
	var cmds [][]string
	add := func(args ...string) { cmds = append(cmds, args) }
	add("-D", "INPUT", "-i", tap, "-j", chain)
	add("-D", "FORWARD", "-i", tap, "-j", chain)
	add("-X", chain)
	return cmds
}

// l2ListingHasJump scans an `ebtables -L` listing for a jump rule into our
// per-VM chain from our TAP. Real output looks like:
//
//	Bridge table: ebtables
//
//	Bridge chain: INPUT, entries: 2, policy: ACCEPT
//	-i kv-0123abcd -j capsule_x_abcd
//	-p IPv4 -j ACCEPT
//
// Portable so the parsing is unit testable.
func l2ListingHasJump(listing, tableChain, ifaceNeedle, chain string) bool {
	inSection := false
	for _, line := range strings.Split(listing, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Bridge chain: ") {
			name := strings.TrimPrefix(trimmed, "Bridge chain: ")
			name = strings.SplitN(name, ",", 2)[0]
			inSection = name == tableChain
			continue
		}
		if strings.HasPrefix(trimmed, "Bridge table:") {
			inSection = false
			continue
		}
		if inSection && strings.Contains(line, ifaceNeedle) && strings.Contains(line, "-j "+chain) {
			return true
		}
	}
	return false
}

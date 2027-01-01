package vmm

import (
	"reflect"
	"testing"
)

// Bridge L2 filtering rule-generation tests (audit finding 18). These assert
// the EXACT argv handed to nftables/ebtables so a change in the wire-down
// rules cannot go unnoticed; the live application of the rules is
// live-verify-later (flagged in PLAN.md) since this host cannot run nft/ebtables.

func TestL2ChainIDIsSafeAndStable(t *testing.T) {
	cases := []string{
		"nginx", "nginx-2", "my VM (prod)", "a/b", "weird.name*with*chars", "ümlaut",
	}
	seen := map[string]string{}
	for _, name := range cases {
		id := l2ChainID(name)
		if len(id) > 20 {
			t.Fatalf("chain id %q too long", id)
		}
		for _, c := range id {
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
			if !ok {
				t.Fatalf("chain id %q contains unsafe char %q", id, c)
			}
		}
		if prev, dup := seen[id]; dup && prev != name {
			t.Fatalf("chain id collision between %q and %q", prev, name)
		}
		seen[id] = name
	}
	if l2ChainID("nginx") != l2ChainID("nginx") {
		t.Fatal("chain id not stable")
	}
}

func TestL2EgressRulesCoverTheAuditList(t *testing.T) {
	rules := l2EgressRules("AA:BB:CC:DD:EE:FF", "172.20.254.7")
	// MAC pin, STP, pause, LLDP, VLAN, 802.1ad, IPv4 src, ARP src, DHCP — 9.
	if len(rules) != 9 {
		t.Fatalf("got %d rules, want 9", len(rules))
	}
	wantNft := [][]string{
		{"ether", "saddr", "!=", "AA:BB:CC:DD:EE:FF", "counter", "drop"},
		{"ether", "daddr", "01:80:c2:00:00:00", "counter", "drop"},
		{"ether", "daddr", "01:80:c2:00:00:01", "counter", "drop"},
		{"ether", "daddr", "01:80:c2:00:00:0e", "counter", "drop"},
		{"ether", "type", "0x8100", "counter", "drop"},
		{"ether", "type", "0x88a8", "counter", "drop"},
		{"ip", "saddr", "!=", "172.20.254.7", "counter", "drop"},
		{"arp", "saddr", "ip", "!=", "172.20.254.7", "counter", "drop"},
		{"meta", "l4proto", "udp", "udp", "sport", "67", "counter", "drop"},
	}
	for i, r := range rules {
		if !reflect.DeepEqual(r.nft, wantNft[i]) {
			t.Fatalf("rule %d nft argv = %v, want %v", i, r.nft, wantNft[i])
		}
	}
}

func TestL2NftInstallCommandsExactArgv(t *testing.T) {
	const tap = "kv-0123abcd"
	const mac = "02:11:22:33:44:55"
	const ip = "172.20.254.7"
	chain := l2ChainID("testvm")
	got := l2NftInstallCommands(tap, mac, ip, chain)
	want := [][]string{
		{"add", "table", "bridge", "capsule_vm"},
		{"add", "chain", "bridge", "capsule_vm", chain + "_in", "{", "type", "filter", "hook", "input", "priority", "0", ";", "policy", "accept", ";", "}"},
		{"add", "chain", "bridge", "capsule_vm", chain + "_fwd", "{", "type", "filter", "hook", "forward", "priority", "0", ";", "policy", "accept", ";", "}"},
		{"flush", "chain", "bridge", "capsule_vm", chain + "_in"},
		{"flush", "chain", "bridge", "capsule_vm", chain + "_fwd"},
		{"add", "rule", "bridge", "capsule_vm", chain + "_in", "iifname", "\"kv-0123abcd\"", "jump", chain + "_r", "comment", "\"capsule-vm:" + chain + "\""},
		{"add", "rule", "bridge", "capsule_vm", chain + "_fwd", "iifname", "\"kv-0123abcd\"", "jump", chain + "_r", "comment", "\"capsule-vm:" + chain + "\""},
		{"add", "chain", "bridge", "capsule_vm", chain + "_r"},
		{"add", "rule", "bridge", "capsule_vm", chain + "_r", "ether", "saddr", "!=", mac, "counter", "drop"},
		{"add", "rule", "bridge", "capsule_vm", chain + "_r", "ether", "daddr", "01:80:c2:00:00:00", "counter", "drop"},
		{"add", "rule", "bridge", "capsule_vm", chain + "_r", "ether", "daddr", "01:80:c2:00:00:01", "counter", "drop"},
		{"add", "rule", "bridge", "capsule_vm", chain + "_r", "ether", "daddr", "01:80:c2:00:00:0e", "counter", "drop"},
		{"add", "rule", "bridge", "capsule_vm", chain + "_r", "ether", "type", "0x8100", "counter", "drop"},
		{"add", "rule", "bridge", "capsule_vm", chain + "_r", "ether", "type", "0x88a8", "counter", "drop"},
		{"add", "rule", "bridge", "capsule_vm", chain + "_r", "ip", "saddr", "!=", ip, "counter", "drop"},
		{"add", "rule", "bridge", "capsule_vm", chain + "_r", "arp", "saddr", "ip", "!=", ip, "counter", "drop"},
		{"add", "rule", "bridge", "capsule_vm", chain + "_r", "meta", "l4proto", "udp", "udp", "sport", "67", "counter", "drop"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("nft install argv mismatch:\ngot  %v\nwant %v", got, want)
	}
}

func TestL2NftRemoveCommandsExactArgv(t *testing.T) {
	const tap = "kv-0123abcd"
	chain := l2ChainID("testvm")
	got := l2NftRemoveCommands(tap, chain)
	if len(got) != 5 {
		t.Fatalf("got %d remove commands, want 5", len(got))
	}
	for i, c := range got[:2] {
		if c[0] != "delete" || c[1] != "rule" || c[2] != "bridge" {
			t.Fatalf("remove cmd %d not a rule delete: %v", i, c)
		}
		if !contains(c, "\""+tap+"\"") {
			t.Fatalf("remove cmd %d missing tap match: %v", i, c)
		}
	}
}

func TestL2EbtablesCommandsExactArgv(t *testing.T) {
	const tap = "kv-0123abcd"
	const mac = "02:11:22:33:44:55"
	const ip = "172.20.254.7"
	chain := l2ChainID("testvm")
	inst := l2EbtablesInstallCommands(tap, mac, ip, chain)
	want := [][]string{
		{"-N", chain},
		{"-F", chain},
		{"-A", "INPUT", "-i", tap, "-j", chain},
		{"-A", "FORWARD", "-i", tap, "-j", chain},
		{"-A", chain, "-s", "!" + mac, "-j", "DROP"},
		{"-A", chain, "-d", "01:80:c2:00:00:00", "-j", "DROP"},
		{"-A", chain, "-d", "01:80:c2:00:00:01", "-j", "DROP"},
		{"-A", chain, "-d", "01:80:c2:00:00:0e", "-j", "DROP"},
		{"-A", chain, "-p", "0x8100", "-j", "DROP"},
		{"-A", chain, "-p", "0x88a8", "-j", "DROP"},
		{"-A", chain, "-p", "IPv4", "--ip-source", "!" + ip, "-j", "DROP"},
		{"-A", chain, "-p", "ARP", "--arp-ip-src", "!" + ip, "-j", "DROP"},
		{"-A", chain, "-p", "IPv4", "--ip-protocol", "udp", "--ip-source-port", "67", "-j", "DROP"},
	}
	if !reflect.DeepEqual(inst, want) {
		t.Fatalf("ebtables install argv mismatch:\ngot  %v\nwant %v", inst, want)
	}
	rm := l2EbtablesRemoveCommands(tap, chain)
	wantRm := [][]string{
		{"-D", "INPUT", "-i", tap, "-j", chain},
		{"-D", "FORWARD", "-i", tap, "-j", chain},
		{"-X", chain},
	}
	if !reflect.DeepEqual(rm, wantRm) {
		t.Fatalf("ebtables remove argv mismatch: %v", rm)
	}
}

func TestL2ListingHasJump(t *testing.T) {
	listing := "Bridge table: ebtables\n" +
		"\n" +
		"Bridge chain: INPUT, entries: 2, policy: ACCEPT\n" +
		"-i kv-0123abcd -j capsule_testvm_abcd\n" +
		"-p IPv4 -j ACCEPT\n" +
		"\n" +
		"Bridge chain: FORWARD, entries: 0, policy: ACCEPT\n"
	if !l2ListingHasJump(listing, "INPUT", "-i kv-0123abcd", "capsule_testvm_abcd") {
		t.Fatal("existing jump not detected")
	}
	if l2ListingHasJump(listing, "FORWARD", "-i kv-0123abcd", "capsule_testvm_abcd") {
		t.Fatal("FORWARD jump wrongly detected")
	}
}

func contains(s []string, want string) bool {
	for _, v := range s {
		if v == want {
			return true
		}
	}
	return false
}

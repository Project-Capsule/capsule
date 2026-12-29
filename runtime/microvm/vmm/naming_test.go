package vmm

import (
	"net"
	"strings"
	"testing"

	capsulev1 "github.com/geekgonecrazy/capsule/models/capsule/v1"
)

func TestTapNameAndMACForWorkload(t *testing.T) {
	if got := tapName("alpine-vm"); got != tapName("alpine-vm") || len(got) > 15 || !strings.HasPrefix(got, "kv-") {
		t.Fatalf("tapName = %q", got)
	}
	mac := macForName("alpine-vm")
	if _, err := net.ParseMAC(mac); err != nil {
		t.Fatalf("macForName = %q (%v)", mac, err)
	}
	if macForName("alpine-vm") != mac {
		t.Fatalf("macForName not deterministic")
	}
	ip := guestIPFor("alpine-vm")
	if !strings.HasPrefix(ip, "172.20.254.") {
		t.Fatalf("guestIPFor = %q", ip)
	}
	if guestIPFor("alpine-vm") != ip {
		t.Fatalf("guestIPFor not deterministic")
	}
	wantArg := "ip=" + ip + "::172.20.0.1:255.255.0.0::eth0:off"
	if got := kernelIPArg(ip); got != wantArg {
		t.Fatalf("kernelIPArg = %q, want %q", got, wantArg)
	}
}

func TestResolveRootfsTransport(t *testing.T) {
	t.Setenv(RootfsTransportEnv, "")
	cases := []struct {
		spec string
		want string
	}{
		{"", defaultRootfsTransport},
		{"9p", "9p"},
		{"virtiofs", "virtiofs"},
		{"LEGACY", "legacy"},
	}
	for _, c := range cases {
		got, err := resolveRootfsTransport(&capsulev1.MicroVMSpec{RootfsTransport: c.spec})
		if err != nil || got != c.want {
			t.Fatalf("resolve(%q) = %q, %v; want %q", c.spec, got, err, c.want)
		}
	}
	t.Setenv(RootfsTransportEnv, "virtiofs")
	if got, err := resolveRootfsTransport(&capsulev1.MicroVMSpec{}); err != nil || got != "virtiofs" {
		t.Fatalf("env override = %q, %v", got, err)
	}
	if got, err := resolveRootfsTransport(&capsulev1.MicroVMSpec{RootfsTransport: "9p"}); err != nil || got != "9p" {
		t.Fatalf("spec override = %q, %v", got, err)
	}
	if _, err := resolveRootfsTransport(&capsulev1.MicroVMSpec{RootfsTransport: "nfs"}); err == nil {
		t.Fatalf("expected invalid transport error")
	}
}

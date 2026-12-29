package vmm

import (
	"strings"
	"testing"
)

func validConfig() Config {
	return Config{
		VCPUs:      1,
		MemoryMiB:  256,
		KernelPath: "/boot/vmlinux",
		Cmdline:    "console=ttyS0",
		BlockDevices: []BlockDevice{
			{Path: "/rootfs.ext4", ReadOnly: true},
		},
		TapName: "kv-1234",
		MAC:     "02:11:22:33:44:55",
		Shares:  []Share{{Tag: "capsule-payload", Path: "/perm/capsule/vms/x/payload"}},
	}
}

func TestConfigValidateValid(t *testing.T) {
	if err := validConfig().Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	c := validConfig()
	c.TapName = ""
	c.MAC = ""
	c.VsockGuestCID = 3
	if err := c.Validate(); err != nil {
		t.Fatalf("valid no-net config rejected: %v", err)
	}
}

func TestConfigValidateRejectsBadValues(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Config)
		want string
	}{
		{"zero vcpus", func(c *Config) { c.VCPUs = 0 }, "vcpus"},
		{"too many vcpus", func(c *Config) { c.VCPUs = MaxVCPUs + 1 }, "vcpus"},
		{"small memory", func(c *Config) { c.MemoryMiB = 32 }, "memory_mib"},
		{"huge memory", func(c *Config) { c.MemoryMiB = 1 << 21 }, "memory_mib"},
		{"missing kernel", func(c *Config) { c.KernelPath = "" }, "kernel"},
		{"long cmdline", func(c *Config) { c.Cmdline = strings.Repeat("a", MaxCmdlineLen) }, "cmdline"},
		{"empty block path", func(c *Config) { c.BlockDevices = []BlockDevice{{}} }, "block device"},
		{"long tap", func(c *Config) { c.TapName = "abcdefghijklmnop" }, "tap"},
		{"tap without mac", func(c *Config) { c.MAC = "" }, "mac"},
		{"bad mac", func(c *Config) { c.MAC = "not-a-mac" }, "MAC"},
		{"reserved cid", func(c *Config) { c.VsockGuestCID = 2 }, "reserved"},
		{"empty share tag", func(c *Config) { c.Shares = []Share{{Path: "/x"}} }, "tag"},
		{"empty share path", func(c *Config) { c.Shares = []Share{{Tag: "t"}} }, "path"},
		{"dup share tag", func(c *Config) {
			c.Shares = []Share{{Tag: "t", Path: "/a"}, {Tag: "t", Path: "/b"}}
		}, "duplicate"},
		{"too many devices", func(c *Config) {
			c.BlockDevices = nil
			for i := 0; i < MaxDevices; i++ {
				c.BlockDevices = append(c.BlockDevices, BlockDevice{Path: "/x"})
			}
		}, "too many"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			tc.mut(&c)
			err := c.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

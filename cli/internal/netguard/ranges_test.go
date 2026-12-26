package netguard

import (
	"errors"
	"net/netip"
	"testing"
)

// Without listed ranges CheckAddr refuses every address that is no public internet host, itself or through the
// IPv4 address it embeds (NAT64, 6to4, IPv4-compatible or -translated). Public IPv6 addresses stay reachable.
func TestCheckAddr_ranges(t *testing.T) {
	t.Parallel()
	local, private := ErrLocalAddress, ErrPrivateAddress
	tests := []struct {
		ip   string
		want error
	}{
		{ip: "8.8.8.8"},
		{ip: "2606:4700::1111"},
		{ip: "2001:4860:4860::8888"},
		{ip: "10.1.2.3", want: private},
		{ip: "100.64.0.1", want: private},
		{ip: "172.16.0.1", want: private},
		{ip: "192.168.1.1", want: private},
		{ip: "fd00::1", want: private},
		{ip: "127.0.0.1", want: local},
		{ip: "0.0.0.0", want: local},
		{ip: "169.254.169.254", want: local},
		{ip: "224.0.0.1", want: local},
		{ip: "255.255.255.255", want: local},
		{ip: "::", want: local},
		{ip: "::1", want: local},
		{ip: "fe80::1", want: local},
		{ip: "fe80::1%eth0", want: local},
		{ip: "ff02::1", want: local},
		{ip: "::ffff:127.0.0.1", want: local},
		{ip: "::ffff:10.0.0.1", want: private},
		{ip: "192.88.99.1", want: local},
		{ip: "198.18.0.1", want: local},
		{ip: "192.0.0.8", want: local},
		// NAT64 (RFC 6052): the embedded IPv4 address decides.
		{ip: "64:ff9b::a9fe:a9fe", want: local}, // 169.254.169.254
		{ip: "64:ff9b::7f00:1", want: local},    // 127.0.0.1
		{ip: "64:ff9b::a00:1", want: private},   // 10.0.0.1
		{ip: "64:ff9b::808:808"},                // 8.8.8.8
		{ip: "64:ff9b:1::1", want: local},       // local-use NAT64
		// 6to4: bits 16 to 48.
		{ip: "2002:a9fe:a9fe::1", want: local},  // 169.254.169.254
		{ip: "2002:c0a8:101::1", want: private}, // 192.168.1.1
		{ip: "2002:808:808::1"},                 // 8.8.8.8
		// IPv4-compatible and IPv4-translated.
		{ip: "::a9fe:a9fe", want: local},
		{ip: "::7f00:1", want: local},
		{ip: "::ffff:0:a9fe:a9fe", want: local},
		{ip: "::ffff:0:808:808"},
		// Teredo and the discard prefix.
		{ip: "2001:0:4136:e378:8000:63bf:3fff:fdd2", want: local},
		{ip: "100::1", want: local},
	}
	a, err := ParseAllowlist([]string{"staging.example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.ip, func(t *testing.T) {
			t.Parallel()
			if got := a.CheckAddr(netip.MustParseAddr(tt.ip), nil); !errors.Is(got, tt.want) || (tt.want == nil) != (got == nil) {
				t.Errorf("CheckAddr(%s) = %v, want %v", tt.ip, got, tt.want)
			}
		})
	}
	if err := a.CheckAddr(netip.Addr{}, nil); !errors.Is(err, ErrLocalAddress) {
		t.Errorf("an invalid address must count as local: %v", err)
	}
}

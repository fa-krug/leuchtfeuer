package netguard

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestParseAllowlist(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		hosts, ranges []string
		wantErr       bool
	}{
		{name: "names and ranges", hosts: []string{"staging.example.com", "*.Example.org"}, ranges: []string{"10.20.0.0/16", "fd00::/8"}},
		{name: "empty", hosts: nil, ranges: nil},
		{name: "IPv4-mapped range", ranges: []string{"::ffff:10.0.0.0/104"}},
		{name: "star alone", hosts: []string{"*"}, wantErr: true},
		{name: "star dot", hosts: []string{"*."}, wantErr: true},
		{name: "inner star", hosts: []string{"a.*.example.com"}, wantErr: true},
		{name: "double star", hosts: []string{"*.*.example.com"}, wantErr: true},
		{name: "scheme", hosts: []string{"https://example.com"}, wantErr: true},
		{name: "port", hosts: []string{"example.com:443"}, wantErr: true},
		{name: "IP as host", hosts: []string{"10.0.0.1"}, wantErr: true},
		{name: "bad range", ranges: []string{"10.0.0.0/33"}, wantErr: true},
		{name: "range without bits", ranges: []string{"10.0.0.1"}, wantErr: true},
		{name: "zoned range", ranges: []string{"fe80::%eth0/64"}, wantErr: true},
		{name: "too many hosts", hosts: strings.Split(strings.Repeat("a.b,", 201), ",")[:201], wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseAllowlist(tt.hosts, tt.ranges)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseAllowlist(%v, %v) error = %v, want error %v", tt.hosts, tt.ranges, err, tt.wantErr)
			}
		})
	}
}

func TestAllowlist_AllowsHost(t *testing.T) {
	t.Parallel()
	a, err := ParseAllowlist([]string{"staging.example.com", "*.example.org"}, []string{"10.20.0.0/16", "203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		host string
		want bool
	}{
		{host: "staging.example.com", want: true},
		{host: "www.staging.example.com"},
		{host: "example.com"},
		{host: "app.example.org", want: true},
		{host: "a.b.example.org", want: true},
		{host: "example.org"},
		{host: "evilexample.org"},
		{host: "10.20.1.2", want: true},
		{host: "10.21.0.1"},
		{host: "203.0.113.7", want: true},
		{host: "8.8.8.8"},
		{host: "STAGING.example.com"}, // callers pass lower-case names (SplitTarget)
		{host: ""},
	}
	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			t.Parallel()
			if got := a.AllowsHost(tt.host); got != tt.want {
				t.Fatalf("AllowsHost(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}
	var none *Allowlist
	if none.AllowsHost("staging.example.com") || none.InRanges(netip.MustParseAddr("10.20.0.1")) {
		t.Fatal("a nil allowlist allows nothing")
	}
}

func TestAllowlist_CheckAddr(t *testing.T) {
	t.Parallel()
	a, err := ParseAllowlist([]string{"*.example.com"}, []string{"10.20.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "198.18.0.0/15"})
	if err != nil {
		t.Fatal(err)
	}
	denied := []netip.Addr{netip.MustParseAddr("10.20.0.9"), netip.MustParseAddr("::ffff:10.20.0.10")}
	tests := []struct {
		ip   string
		want error
	}{
		{ip: "203.0.113.5"},
		{ip: "2606:4700::1111"},
		{ip: "10.20.0.5"},
		{ip: "::ffff:10.20.0.5"},
		{ip: "64:ff9b::a14:5"}, // NAT64 of 10.20.0.5, inside the range
		{ip: "10.21.0.5", want: ErrPrivateAddress},
		{ip: "192.168.1.1", want: ErrPrivateAddress},
		{ip: "fd00::1", want: ErrPrivateAddress},
		{ip: "64:ff9b::a15:5", want: ErrPrivateAddress}, // NAT64 of 10.21.0.5
		// Listed ranges never open local, reserved or denied addresses.
		{ip: "127.0.0.1", want: ErrLocalAddress},
		{ip: "::1", want: ErrLocalAddress},
		{ip: "169.254.169.254", want: ErrLocalAddress},
		{ip: "64:ff9b::a9fe:a9fe", want: ErrLocalAddress},
		{ip: "0.0.0.0", want: ErrLocalAddress},
		{ip: "198.18.0.1", want: ErrLocalAddress},
		{ip: "2001:0:4136:e378:8000:63bf:3fff:fdd2", want: ErrLocalAddress},
		{ip: "10.20.0.9", want: ErrDeniedAddress},
		{ip: "::ffff:10.20.0.9", want: ErrDeniedAddress},
		{ip: "64:ff9b::a14:9", want: ErrDeniedAddress},
		{ip: "10.20.0.10", want: ErrDeniedAddress},
	}
	for _, tt := range tests {
		t.Run(tt.ip, func(t *testing.T) {
			t.Parallel()
			if got := a.CheckAddr(netip.MustParseAddr(tt.ip), denied); !errors.Is(got, tt.want) {
				t.Fatalf("CheckAddr(%s) = %v, want %v", tt.ip, got, tt.want)
			}
		})
	}
	if err := a.CheckAddr(netip.Addr{}, nil); !errors.Is(err, ErrLocalAddress) {
		t.Fatalf("an invalid address must be refused, got %v", err)
	}
	var none *Allowlist
	if err := none.CheckAddr(netip.MustParseAddr("10.20.0.5"), nil); !errors.Is(err, ErrPrivateAddress) {
		t.Fatalf("a nil allowlist has no ranges, got %v", err)
	}
}

func TestReserved(t *testing.T) {
	t.Parallel()
	for _, ip := range []string{"127.0.0.1", "169.254.169.254", "192.0.0.8", "100::1", "::ffff:127.0.0.1"} {
		if !Reserved(netip.MustParseAddr(ip)) {
			t.Errorf("%s must be reserved", ip)
		}
	}
	for _, ip := range []string{"10.0.0.1", "192.168.0.1", "8.8.8.8", "fd00::1"} {
		if Reserved(netip.MustParseAddr(ip)) {
			t.Errorf("%s must not be reserved", ip)
		}
	}
}

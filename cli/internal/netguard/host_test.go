package netguard

import (
	"strings"
	"testing"
)

func TestValidHostname(t *testing.T) {
	t.Parallel()
	for _, h := range []string{"npm.company.com", "a", "10.0.0.5", "x_y.example"} {
		if !ValidHostname(h) {
			t.Errorf("%q must be valid", h)
		}
	}
	for _, h := range []string{"", "-x-.com", "UPPER.example", "a..b", "a b", strings.Repeat("a.", 127) + "aa"} {
		if ValidHostname(h) {
			t.Errorf("%q must be invalid", h)
		}
	}
}

func TestSplitTarget(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, in, port, want string
		wantErr              bool
	}{
		{name: "host", in: "npm.company.com", port: "443", want: "npm.company.com:443"},
		{name: "host and port", in: "Git.Company.com:8443", port: "443", want: "git.company.com:8443"},
		{name: "ipv4", in: "10.0.0.5", port: "80", want: "10.0.0.5:80"},
		{name: "ipv6 bracketed", in: "[::1]", port: "443", want: "[::1]:443"},
		{name: "ipv6 with port", in: "[fd00::1]:8443", port: "443", want: "[fd00::1]:8443"},
		{name: "ipv4-mapped ipv6", in: "[::ffff:10.0.0.5]:443", port: "443", want: "10.0.0.5:443"},
		{name: "scheme", in: "http://x", port: "443", wantErr: true},
		{name: "path", in: "x/y", port: "443", wantErr: true},
		{name: "wildcard", in: "*.x", port: "443", wantErr: true},
		{name: "user", in: "me@x", port: "443", wantErr: true},
		{name: "bad port", in: "x:abc", port: "443", wantErr: true},
		{name: "empty port", in: "x:", port: "443", wantErr: true},
		{name: "port zero", in: "x:0", port: "443", wantErr: true},
		{name: "port too big", in: "x:65536", port: "443", wantErr: true},
		{name: "port with sign", in: "x:+443", port: "443", wantErr: true},
		{name: "port with leading zero", in: "x:0443", port: "443", wantErr: true},
		{name: "bad name", in: "-x-.com", port: "443", wantErr: true},
		{name: "zone", in: "[fe80::1%25eth0]:443", port: "443", wantErr: true},
		{name: "empty", in: " ", port: "443", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, _, _, err := SplitTarget(tt.in, tt.port)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Fatalf("SplitTarget(%q) = %q, %v", tt.in, got, err)
			}
		})
	}
}

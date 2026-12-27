package selfupdate

import (
	"errors"
	"testing"
)

func TestCompare(t *testing.T) {
	tests := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"0.4.1", "0.4.1", 0, true},
		{"v0.4.1", "0.4.1", 0, true},
		{"0.4.1", "0.5.0", -1, true},
		{"0.10.0", "0.9.9", 1, true},
		{"1.0.0", "0.99.99", 1, true},
		{"1.0.0-rc.1", "1.0.0", -1, true},
		{"1.0.0-rc.2", "1.0.0-rc.10", -1, true},
		{"1.0.0-alpha", "1.0.0-1", 1, true},
		{"1.0.0-rc.1", "1.0.0-rc.1.1", -1, true},
		{"1.0.0+build.5", "1.0.0", 0, true},
		{"main", "0.4.1", 0, false},
		{"0.4", "0.4.1", 0, false},
		{"01.4.1", "1.4.1", 0, false},
		{"1.4.1-", "1.4.1", 0, false},
		{"", "1.4.1", 0, false},
	}
	for _, tt := range tests {
		got, ok := Compare(tt.a, tt.b)
		if got != tt.want || ok != tt.ok {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d, %v", tt.a, tt.b, got, ok, tt.want, tt.ok)
		}
	}
}

func TestNewer(t *testing.T) {
	tests := []struct {
		current, latest string
		want            bool
	}{
		{"0.4.1", "0.5.0", true},
		{"0.5.0", "0.5.0", false},
		{"0.6.0", "0.5.0", false},
		{DevVersion, "0.5.0", false}, // a development build is never behind
		{"0.4.1", "main", false},
		{"0.4.1", DevVersion, false},
		{"0.4.1", "", false},
	}
	for _, tt := range tests {
		if got := Newer(tt.current, tt.latest); got != tt.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", tt.current, tt.latest, got, tt.want)
		}
	}
}

func TestBehind(t *testing.T) {
	const a, b = "3ef7d684f5240000000000000000000000000000", "505152cc74fee48fcf2033e54617039a097c302f"
	tests := []struct {
		name        string
		cli, server Build
		want        bool
	}{
		{"same name, other commit", Build{"main", a}, Build{"main", b}, true},
		{"same name, same commit", Build{"main", b}, Build{"main", b}, false},
		{"abbreviated commit", Build{"main", b[:12]}, Build{"main", b}, false},
		{"other name, same commit", Build{"main", b}, Build{"edge", b}, false},
		{"CLI commit unknown", Build{"main", ""}, Build{"main", b}, false},
		{"server commit unknown", Build{"main", a}, Build{"main", "unknown"}, false},
		{"releases compare by version", Build{"0.4.1", a}, Build{"0.5.0", b}, true},
		{"an older server changes nothing", Build{"0.6.0", a}, Build{"0.5.0", b}, false},
		{"one release built twice", Build{"0.5.0", a}, Build{"0.5.0", b}, false},
		{"release CLI, server follows a branch", Build{"0.5.0", a}, Build{"main", b}, true},
		{"branch CLI, release server", Build{"main", a}, Build{"0.5.0", b}, true},
		{"go build", Build{DevVersion, a}, Build{"main", b}, false},
		{"git describe: commit", Build{"3ef7d68", a}, Build{"main", b}, false},
		{"git describe: after a tag", Build{"v0.5.0-3-g3ef7d68", a}, Build{"0.6.0", b}, false},
		{"git describe: uncommitted changes", Build{"v0.5.0-dirty", a}, Build{"0.6.0", b}, false},
	}
	for _, tt := range tests {
		if got := Behind(tt.cli, tt.server); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestPlatform(t *testing.T) {
	if p, err := Platform("darwin", "arm64"); err != nil || p != "darwin-arm64" {
		t.Fatalf("Platform(darwin, arm64) = %q, %v", p, err)
	}
	for _, c := range [][2]string{{"windows", "amd64"}, {"linux", "386"}} {
		if _, err := Platform(c[0], c[1]); !errors.Is(err, ErrUnsupportedPlatform) {
			t.Errorf("Platform(%s, %s) = %v, want ErrUnsupportedPlatform", c[0], c[1], err)
		}
	}
}

func TestChecksum(t *testing.T) {
	sum := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	sums := []byte("0000000000000000000000000000000000000000000000000000000000000000  darwin-arm64/leuchtfeuer\n" +
		sum + " *linux-amd64/leuchtfeuer\n")
	if got, err := Checksum(sums, "linux-amd64/leuchtfeuer"); err != nil || got != sum {
		t.Fatalf("Checksum = %q, %v", got, err)
	}
	if _, err := Checksum(sums, "linux-arm64/leuchtfeuer"); err == nil {
		t.Error("an entry that is not listed must fail")
	}
	if _, err := Checksum([]byte("abc  linux-amd64/leuchtfeuer\n"), "linux-amd64/leuchtfeuer"); err == nil {
		t.Error("a checksum that is no SHA-256 must fail")
	}
}

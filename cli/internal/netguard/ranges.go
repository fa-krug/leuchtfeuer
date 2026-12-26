package netguard

import "net/netip"

// privatePrefixes are the private ranges: a target there is reachable only inside one of the allowlist's
// ranges.
var privatePrefixes = mustPrefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")

// localRanges never hold a remote service: "this network", loopback, link-local (cloud metadata at
// 169.254.169.254), multicast and the reserved and broadcast range.
var localRanges = mustPrefixes(
	"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "fe80::/10", "ff00::/8",
)

// otherBlocked are refused besides the private and local ranges: IETF protocol assignments, the
// deprecated 6to4 relay anycast, benchmarking, NAT64 for local use (its embedding varies), Teredo (the
// tunnelled address is obfuscated) and the discard prefix.
var otherBlocked = mustPrefixes(
	"192.0.0.0/24", "192.88.99.0/24", "198.18.0.0/15",
	"64:ff9b:1::/48", "2001::/32", "100::/64",
)

// IPv6 formats that carry an IPv4 address, which is checked in their place.
var (
	nat64         = netip.MustParsePrefix("64:ff9b::/96")    // RFC 6052: the last 32 bits
	ipv4Compat    = netip.MustParsePrefix("::/96")           // deprecated IPv4-compatible: the last 32 bits
	ipv4Translate = netip.MustParsePrefix("::ffff:0:0:0/96") // SIIT IPv4-translated: the last 32 bits
	sixToFour     = netip.MustParsePrefix("2002::/16")       // RFC 3056: bits 16 to 48
)

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

func matches(ip netip.Addr, ranges []netip.Prefix) bool {
	ip = normalize(ip)
	if !ip.IsValid() {
		return true
	}
	if contains(ranges, ip) {
		return true
	}
	if v4, ok := embeddedIPv4(ip); ok {
		return contains(ranges, v4)
	}
	return false
}

func contains(ranges []netip.Prefix, ip netip.Addr) bool {
	for _, p := range ranges {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// normalize drops a zone (a zoned address matches no prefix) and unmaps IPv4-mapped IPv6 addresses.
func normalize(ip netip.Addr) netip.Addr { return ip.WithZone("").Unmap() }

// embeddedIPv4 returns the IPv4 address an IPv6 address of a translation or tunnel format carries.
func embeddedIPv4(ip netip.Addr) (netip.Addr, bool) {
	if !ip.Is6() {
		return netip.Addr{}, false
	}
	b := ip.As16()
	switch {
	case nat64.Contains(ip), ipv4Compat.Contains(ip), ipv4Translate.Contains(ip):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixToFour.Contains(ip):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	default:
		return netip.Addr{}, false
	}
}

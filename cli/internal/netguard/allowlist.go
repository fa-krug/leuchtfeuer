package netguard

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Errors of Allowlist.CheckAddr: why a run does not connect to an address.
var (
	ErrLocalAddress   = errors.New("the address is loopback, link-local (cloud metadata), multicast or reserved")
	ErrDeniedAddress  = errors.New("the address belongs to a denied host")
	ErrPrivateAddress = errors.New("the address is private and outside the allowlist's ranges")
)

// maxAllowlistEntries bounds the host patterns and the ranges of an allowlist each.
const maxAllowlistEntries = 200

// Allowlist is the set of targets a run may reach: host name patterns and address
// ranges. A name matches an exact pattern ("staging.example.com") or a wildcard pattern ("*.example.com",
// one or more labels in place of the star); an IP literal target must lie in one of the ranges. At connect
// time CheckAddr decides each resolved address: private ranges only inside a listed range, loopback,
// link-local, metadata, reserved and denied addresses never.
type Allowlist struct {
	exact    map[string]bool
	suffixes []string // ".example.com" for "*.example.com"
	ranges   []netip.Prefix
}

// ParseAllowlist validates host patterns and CIDR ranges. Host patterns are names (lower-cased), never IP
// addresses: addresses belong in ranges.
func ParseAllowlist(hosts, ranges []string) (*Allowlist, error) {
	if len(hosts) > maxAllowlistEntries || len(ranges) > maxAllowlistEntries {
		return nil, fmt.Errorf("an allowlist holds at most %d host patterns and %d ranges", maxAllowlistEntries, maxAllowlistEntries)
	}
	a := &Allowlist{exact: map[string]bool{}}
	for _, raw := range hosts {
		h := strings.ToLower(strings.TrimSpace(raw))
		suffix, wildcard := strings.CutPrefix(h, "*.")
		name := h
		if wildcard {
			name = suffix
		}
		if !ValidHostname(name) || strings.Contains(name, "*") {
			return nil, fmt.Errorf("host pattern %q must be a name or *.name", clip(raw, 100))
		}
		if _, err := netip.ParseAddr(name); err == nil {
			return nil, fmt.Errorf("host pattern %q is an address: list addresses as ranges", clip(raw, 100))
		}
		if wildcard {
			a.suffixes = append(a.suffixes, "."+suffix)
		} else {
			a.exact[name] = true
		}
	}
	for _, raw := range ranges {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || p.Addr().Zone() != "" {
			return nil, fmt.Errorf("range %q must be a CIDR range such as 10.20.0.0/16", clip(raw, 100))
		}
		if p.Addr().Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 {
				return nil, fmt.Errorf("range %q is wider than the IPv4-mapped space", clip(raw, 100))
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), bits)
		}
		a.ranges = append(a.ranges, p.Masked())
	}
	return a, nil
}

// AllowsHost reports whether a target host (a lower-case name or an IP literal, as SplitTarget returns it)
// may be scanned: a name must match a pattern, an IP literal must lie in a range.
func (a *Allowlist) AllowsHost(host string) bool {
	if a == nil {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return a.InRanges(ip)
	}
	if !ValidHostname(host) {
		return false
	}
	if a.exact[host] {
		return true
	}
	for _, s := range a.suffixes {
		if len(host) > len(s) && strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

// InRanges reports whether ip, or the IPv4 address it embeds, lies in one of the allowlist's ranges.
func (a *Allowlist) InRanges(ip netip.Addr) bool {
	if a == nil {
		return false
	}
	ip = normalize(ip)
	if !ip.IsValid() {
		return false
	}
	if contains(a.ranges, ip) {
		return true
	}
	if v4, ok := embeddedIPv4(ip); ok {
		return contains(a.ranges, v4)
	}
	return false
}

// CheckAddr returns why a target of the allowlist may not be reached at ip, or nil:
//   - always refused: local addresses (loopback, link-local with cloud metadata, multicast, reserved), the
//     other ranges that are no host on any network (Reserved), and denied addresses, even inside a listed
//     range;
//   - private addresses only inside a listed range;
//   - public addresses are fine: the target's name matched a pattern (AllowsHost).
//
// Each rule applies to the address itself and to an IPv4 address it embeds (NAT64, 6to4, IPv4-compatible or
// -translated).
func (a *Allowlist) CheckAddr(ip netip.Addr, denied []netip.Addr) error {
	ip = normalize(ip)
	if !ip.IsValid() {
		return ErrLocalAddress
	}
	if isDenied(ip, denied) {
		return ErrDeniedAddress
	}
	if Reserved(ip) {
		return ErrLocalAddress
	}
	if matches(ip, privatePrefixes) && !a.InRanges(ip) {
		return ErrPrivateAddress
	}
	return nil
}

// Reserved reports whether ip, or the IPv4 address it embeds, is local (unspecified, loopback, link-local,
// multicast, broadcast) or in another range that is no host on any network a target can live in (protocol
// assignments, benchmarking, local NAT64, Teredo, the discard prefix). It leaves the private ranges out.
func Reserved(ip netip.Addr) bool { return matches(ip, localRanges) || matches(ip, otherBlocked) }

func isDenied(ip netip.Addr, denied []netip.Addr) bool {
	v4, embeds := embeddedIPv4(ip)
	for _, d := range denied {
		d = normalize(d)
		if d == ip || (embeds && d == v4) {
			return true
		}
	}
	return false
}

// clip returns at most n bytes of s as valid UTF-8 (for error messages that quote input).
func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ToValidUTF8(s, "")
}

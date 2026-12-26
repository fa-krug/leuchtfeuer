// Package netguard holds the network rules of the dynamic tests (internal/dast): how a host looks, which
// targets a run may reach (Allowlist) and which address ranges it never reaches, and how a proxy splices two
// connections.
package netguard

import (
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var hostnamePattern = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

// ValidHostname reports whether h is a lower-case DNS name (labels of letters, digits, - and _).
func ValidHostname(h string) bool { return len(h) <= 253 && hostnamePattern.MatchString(h) }

// SplitTarget validates a host or host:port (no scheme, path, user or wildcard; a port in 1..65535) and
// returns host:port, the host alone and the port (defaultPort when none is given). Names are lower-cased,
// IP addresses returned in canonical form.
func SplitTarget(raw, defaultPort string) (authority, hostname, port string, err error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return "", "", "", errors.New("the host is empty")
	}
	if strings.Contains(h, "://") || strings.ContainsAny(h, "/\\@?#*% \t") {
		return "", "", "", errors.New("a host must be a name or name:port, without scheme, path or wildcard")
	}
	hostname, port = h, defaultPort
	switch {
	case strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]"):
		hostname = h[1 : len(h)-1]
	case strings.HasPrefix(h, "[") || strings.Count(h, ":") == 1:
		if hostname, port, err = net.SplitHostPort(h); err != nil {
			return "", "", "", errors.New("invalid host:port")
		}
	}
	if !ValidPort(port) {
		return "", "", "", errors.New("invalid port")
	}
	if ip, err := netip.ParseAddr(hostname); err == nil {
		if ip.Zone() != "" {
			return "", "", "", errors.New("an IP address must not carry a zone")
		}
		hostname = ip.Unmap().String()
	} else if !ValidHostname(hostname) {
		return "", "", "", errors.New("invalid host name")
	}
	return net.JoinHostPort(hostname, port), hostname, port, nil
}

// ValidPort reports whether port is a decimal port number in 1..65535.
func ValidPort(port string) bool {
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == port
}

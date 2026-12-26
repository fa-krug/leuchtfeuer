package dast

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/bmatcuk/doublestar/v4"
)

// errRefused is a connection the engine does not make: another host than the target, or only refused
// addresses.
var errRefused = errors.New("refused by the DAST network rules")

// lookup returns the addresses of host (an IP literal is its own address).
func (s *Engine) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	ips, err := s.cfg.Resolver(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("resolve %s: no addresses", host)
	}
	return ips, nil
}

// deniedAddrs resolves the denied hosts now, so an address that changed is still refused. A name that does
// not resolve has no address to refuse.
func (s *Engine) deniedAddrs(ctx context.Context) []netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, denyLookupTimeout)
	defer cancel()
	var (
		mu  sync.Mutex
		out []netip.Addr
		wg  sync.WaitGroup
	)
	for _, h := range s.cfg.DenyHosts {
		wg.Go(func() {
			ips, err := s.lookup(ctx, h)
			if err != nil {
				return
			}
			mu.Lock()
			out = append(out, ips...)
			mu.Unlock()
		})
	}
	wg.Wait()
	return out
}

// checkTargetAddr says why a run's target may not be reached at ip, or nil.
func (s *Engine) checkTargetAddr(t *Run, ip netip.Addr, denied []netip.Addr) error {
	if s.exempt != nil && s.exempt(ip) {
		return nil
	}
	return t.allow.CheckAddr(ip, denied)
}

// targetAddrs resolves the target and returns its addresses that pass the check, refusing the connection
// when none does.
func (s *Engine) targetAddrs(ctx context.Context, t *Run) ([]netip.Addr, error) {
	ips, err := s.lookup(ctx, t.hostname)
	if err != nil {
		return nil, err
	}
	denied := s.deniedAddrs(ctx)
	var (
		allowed []netip.Addr
		why     error
	)
	for _, ip := range ips {
		if err := s.checkTargetAddr(t, ip, denied); err != nil {
			why = err
			continue
		}
		allowed = append(allowed, ip.WithZone("").Unmap())
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("%w: %s resolves only to refused addresses (%v)", errRefused, t.hostname, why)
	}
	return allowed, nil
}

// dialTarget connects to the run's target at addr (which must be the target's host:port). It resolves the
// host, checks every address and dials only the checked addresses themselves: a second DNS answer cannot
// swap them (DNS rebinding).
func (s *Engine) dialTarget(ctx context.Context, t *Run, network, addr string) (net.Conn, error) {
	if addr != t.authority {
		return nil, fmt.Errorf("%w: only the target %s may be reached", errRefused, t.display)
	}
	ips, err := s.targetAddrs(ctx, t)
	if err != nil {
		return nil, err
	}
	return s.dialAddrs(ctx, network, ips, t.port)
}

// dialOther connects to a host that is not the target: the identity provider of a browser login or of the
// authentication checks. Any public address is fine; private addresses only inside the allowlist's ranges;
// local, reserved and denied addresses never (netguard.Allowlist.CheckAddr). It dials only checked addresses.
func (s *Engine) dialOther(ctx context.Context, t *Run, network, host, port string) (net.Conn, error) {
	ips, err := s.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	denied := s.deniedAddrs(ctx)
	var (
		allowed []netip.Addr
		why     error
	)
	for _, ip := range ips {
		if err := t.allow.CheckAddr(ip, denied); err != nil {
			why = err
			continue
		}
		allowed = append(allowed, ip.WithZone("").Unmap())
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("%w: %s resolves only to refused addresses (%v)", errRefused, host, why)
	}
	return s.dialAddrs(ctx, network, allowed, port)
}

// dialAny connects to the target under the target rule and to every other host under dialOther's rule.
func (s *Engine) dialAny(ctx context.Context, t *Run, network, addr string) (net.Conn, error) {
	if addr == t.authority {
		return s.dialTarget(ctx, t, network, addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	return s.dialOther(ctx, t, network, host, port)
}

// newIdPClient is the authentication checks' client for the identity provider: the target and other hosts
// under dialAny's rules, TLS verified, no redirects followed, the run's rate limit, every request logged.
func (s *Engine) newIdPClient(t *Run) *http.Client {
	base := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return s.dialAny(ctx, t, network, addr)
		},
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       &tls.Config{RootCAs: s.cfg.RootCAs, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: responseTimeout,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{Transport: idpTransport{t: t, base: base}, CheckRedirect: noRedirects}
}

// idpTransport rate-limits and logs the requests to the identity provider.
type idpTransport struct {
	t    *Run
	base *http.Transport
}

func (it idpTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t := it.t
	if err := t.limiter.wait(req.Context()); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	resp, err := it.base.RoundTrip(req)
	entry := LogEntry{Method: req.Method, Path: t.masker.String(req.URL.RequestURI()), Note: "identity provider " + clip(req.URL.Host, 100)}
	if err != nil {
		entry.Note += ": " + t.masker.String(describe(err))
	} else {
		entry.Status = resp.StatusCode
	}
	t.record(entry)
	return resp, err
}

func (s *Engine) dialAddrs(ctx context.Context, network string, ips []netip.Addr, port string) (net.Conn, error) {
	var last error
	for _, ip := range ips {
		conn, err := s.dial(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

// newTransport is the run's way to its target: every connection through dialTarget, never through an
// environment proxy, TLS verified unless the run allows a self-signed staging certificate.
func (s *Engine) newTransport(t *Run) *http.Transport {
	return &http.Transport{
		Proxy: nil, // never HTTPS_PROXY: the address check must be the engine's own
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return s.dialTarget(ctx, t, network, addr)
		},
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			RootCAs:            s.cfg.RootCAs,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: t.insecureTLS, //nolint:gosec // per run, for staging with self-signed certificates
		},
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: responseTimeout,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   8,
	}
}

// targetTransport is the RoundTripper of the run's guarded client: requests go only to the target's
// origin, wait for the run's rate limit and are recorded in the run's log (path masked).
type targetTransport struct {
	t    *Run
	base http.RoundTripper
}

type identityKey struct{}

// withIdentity marks the requests of ctx as made for an identity (for the request log).
func withIdentity(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, identityKey{}, name)
}

func (tt targetTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t := tt.t
	if !t.isTarget(req.URL) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		t.record(LogEntry{Method: req.Method, Path: t.masker.String(req.URL.Path), Status: http.StatusForbidden, Note: "another host refused"})
		return nil, fmt.Errorf("%w: only the target %s may be reached", errRefused, t.display)
	}
	if err := t.limiter.wait(req.Context()); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	identity, _ := req.Context().Value(identityKey{}).(string)
	resp, err := tt.base.RoundTrip(req)
	entry := LogEntry{Method: req.Method, Path: t.masker.String(req.URL.RequestURI()), Identity: identity}
	if err != nil {
		entry.Note = t.masker.String(describe(err))
	} else {
		entry.Status = resp.StatusCode
	}
	t.record(entry)
	return resp, err
}

// noRedirects is the guarded client's redirect policy: it never follows one; callers decide.
func noRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// describe is an error's text without the request URL (whose query may carry anything).
func describe(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return clip(err.Error(), 300)
}

// --- rate limit -------------------------------------------------------------------------------------

// bucket is a token bucket: rate requests per second with a burst of max(1, rate).
type bucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newBucket(rate float64) *bucket {
	b := &bucket{rate: rate, burst: max(1, rate)}
	b.tokens = b.burst
	b.last = time.Now()
	return b
}

// wait takes a token, waiting until one is free or ctx ends.
func (b *bucket) wait(ctx context.Context) error {
	b.mu.Lock()
	now := time.Now()
	b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
	b.tokens--
	var delay time.Duration
	if b.tokens < 0 {
		delay = time.Duration(-b.tokens / b.rate * float64(time.Second))
	}
	b.mu.Unlock()
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// --- path scope -------------------------------------------------------------------------------------

// pathScope holds a run's include and exclude rules: path prefixes or globs (* within a segment, **
// across) relative to the target's base path.
type pathScope struct {
	include, exclude []string
}

const maxPathRules = 100

func parseScope(include, exclude []string) (pathScope, error) {
	if len(include) > maxPathRules || len(exclude) > maxPathRules {
		return pathScope{}, refuse("at most %d include and %d exclude paths", maxPathRules, maxPathRules)
	}
	check := func(kind string, list []string) ([]string, error) {
		out := make([]string, 0, len(list))
		for _, p := range list {
			p = strings.TrimSpace(p)
			if !strings.HasPrefix(p, "/") || len(p) > 512 || strings.ContainsAny(p, "?#\x00\r\n\t ") || !doublestar.ValidatePattern(p) {
				return nil, refuse("%s path %q must start with / and be a path prefix or glob", kind, clip(p, 100))
			}
			out = append(out, p)
		}
		return out, nil
	}
	in, err := check("include", include)
	if err != nil {
		return pathScope{}, err
	}
	ex, err := check("exclude", exclude)
	if err != nil {
		return pathScope{}, err
	}
	return pathScope{include: in, exclude: ex}, nil
}

// allows reports whether a path relative to the base path is in scope, else why not. Excludes compare
// without case (a server may ignore it), includes exactly.
func (p pathScope) allows(rel string) (bool, string) {
	for _, e := range p.exclude {
		if matchPath(strings.ToLower(e), strings.ToLower(rel)) {
			return false, "the path is excluded (" + e + ")"
		}
	}
	if len(p.include) == 0 {
		return true, ""
	}
	for _, i := range p.include {
		if matchPath(i, rel) {
			return true, ""
		}
	}
	return false, "the path is outside the included paths"
}

// matchPath matches a glob (with *) or a path prefix that ends at a segment boundary.
func matchPath(pattern, p string) bool {
	if strings.Contains(pattern, "*") {
		ok, err := doublestar.Match(pattern, p)
		return err == nil && ok
	}
	if strings.HasSuffix(pattern, "/") && strings.HasPrefix(p, pattern) {
		return true
	}
	prefix := strings.TrimSuffix(pattern, "/")
	return prefix == "" || p == prefix || strings.HasPrefix(p, prefix+"/")
}

// cleanPath is a URL's decoded path with dot segments resolved: what the scope rules judge (an encoded or
// dotted path cannot slip past an exclude).
func cleanPath(u *url.URL) string {
	p := u.Path
	if p == "" {
		return "/"
	}
	trailing := strings.HasSuffix(p, "/")
	p = path.Clean("/" + p)
	if trailing && p != "/" {
		p += "/"
	}
	return p
}

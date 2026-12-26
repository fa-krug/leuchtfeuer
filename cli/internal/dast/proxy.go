package dast

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/netguard"
)

// localProxyConns limits the connections of a scanner's or a browser's local proxy at a time.
const localProxyConns = 32

// proxyKind says whose proxy a connection came through, which decides where it may go.
type proxyKind int

const (
	// proxyScanner is ZAP's and Nuclei's local proxy: CONNECT to the target, plain HTTP to an http:// target,
	// never credentials.
	proxyScanner proxyKind = iota
	// proxyBrowser is a browser login's local proxy: the target under the target rule and any public host (the
	// identity provider) under dialOther's rule, never a refused address.
	proxyBrowser
)

func (k proxyKind) String() string {
	if k == proxyScanner {
		return "scanner"
	}
	return "browser"
}

// forward serves one proxy request of kind for run t: a CONNECT tunnel or a plain HTTP request. Tunnels end
// with ctx. plain is the transport of plain HTTP requests (nil: the run's own, target only).
func (s *Engine) forward(ctx context.Context, w http.ResponseWriter, r *http.Request, t *Run, kind proxyKind, plain http.RoundTripper) {
	switch {
	case r.Method == http.MethodConnect:
		s.tunnel(ctx, w, r, t, kind)
	case r.URL.IsAbs():
		s.plainHTTP(w, r, t, kind, plain)
	default:
		textError(w, http.StatusBadRequest, "Leuchtfeuer's DAST proxy takes CONNECT or an absolute http:// URL")
	}
}

// refusal records and answers a proxy request that does not go out.
func (s *Engine) refuseProxy(w http.ResponseWriter, t *Run, kind proxyKind, method, display, msg string) {
	t.record(LogEntry{Method: method, Path: t.masker.String(display), Status: http.StatusForbidden, Note: kind.String() + " proxy: " + msg})
	s.cfg.Logger.Info("proxy request refused", "run", t.id, "proxy", kind.String(), "method", clip(method, 20), "host", clip(display, 100))
	textError(w, http.StatusForbidden, "Leuchtfeuer's DAST proxy refuses "+clip(display, 100)+": "+msg)
}

func (s *Engine) tunnel(ctx context.Context, w http.ResponseWriter, r *http.Request, t *Run, kind proxyKind) {
	authority, hostname, port, err := netguard.SplitTarget(r.Host, "443")
	if err != nil {
		textError(w, http.StatusBadRequest, "invalid CONNECT target: "+err.Error())
		return
	}
	var upstream net.Conn
	switch {
	case authority == t.authority:
		upstream, err = s.dialTarget(r.Context(), t, "tcp", authority)
	case kind == proxyBrowser:
		upstream, err = s.dialOther(r.Context(), t, "tcp", hostname, port)
	default:
		s.refuseProxy(w, t, kind, http.MethodConnect, authority, "only the target "+t.display+" may be reached")
		return
	}
	if err != nil {
		if errors.Is(err, errRefused) {
			s.refuseProxy(w, t, kind, http.MethodConnect, authority, describe(err))
			return
		}
		textError(w, http.StatusBadGateway, "Leuchtfeuer's DAST proxy cannot reach "+clip(authority, 100)+": "+describe(err))
		return
	}
	conn, err := hijack(w)
	if err != nil {
		_ = upstream.Close()
		return
	}
	if kind != proxyBrowser || authority == t.authority {
		t.record(LogEntry{Method: http.MethodConnect, Path: authority, Status: http.StatusOK, Note: kind.String() + " tunnel"})
	}
	netguard.Splice(ctx, conn, upstream, idleTimeout)
}

// hijack takes over the client connection and answers the CONNECT with 200.
func hijack(w http.ResponseWriter) (net.Conn, error) {
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return netguard.WithBuffered(conn, brw.Reader), nil
}

// plainHTTP forwards an absolute-URI plain HTTP request without adding any credential: for the scanners only
// to an http:// target (in scope), for a browser login also to
// public hosts.
func (s *Engine) plainHTTP(w http.ResponseWriter, r *http.Request, t *Run, kind proxyKind, plain http.RoundTripper) {
	if r.URL.Scheme != "http" {
		textError(w, http.StatusBadRequest, "send https:// requests with CONNECT")
		return
	}
	authority, _, _, err := netguard.SplitTarget(r.URL.Host, "80")
	if err != nil {
		textError(w, http.StatusBadRequest, "invalid host: "+err.Error())
		return
	}
	toTarget := authority == t.authority && t.target.Scheme == "http"
	if !toTarget && kind != proxyBrowser {
		s.refuseProxy(w, t, kind, r.Method, authority, "only the target "+t.origin+" may be reached")
		return
	}
	transport := plain
	if transport == nil {
		transport = t.transport
	}
	u := *r.URL
	if toTarget {
		rel, ok := t.relative(&u)
		if ok {
			ok, _ = t.scope.allows(rel)
		}
		if !ok {
			s.refuseProxy(w, t, kind, r.Method, t.masker.String(u.Path), "the path is out of scope")
			return
		}
	}
	var body io.Reader
	if r.ContentLength != 0 {
		body = r.Body
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), body)
	if err != nil {
		textError(w, http.StatusBadRequest, "invalid request")
		return
	}
	out.Host = r.Host
	out.ContentLength = r.ContentLength
	copyHeader(out.Header, r.Header)
	resp, err := transport.RoundTrip(out)
	entry := LogEntry{Method: r.Method, Path: t.masker.String(u.RequestURI()), Note: kind.String() + " proxy"}
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, errRefused) {
			status = http.StatusForbidden
		}
		entry.Status, entry.Note = status, entry.Note+": "+t.masker.String(describe(err))
		if toTarget {
			t.record(entry)
		}
		textError(w, status, "Leuchtfeuer's DAST proxy could not reach "+clip(authority, 100)+": "+describe(err))
		return
	}
	defer resp.Body.Close()
	if toTarget {
		entry.Status = resp.StatusCode
		t.record(entry)
	}
	writeResponse(w, r, resp)
}

// writeResponse streams an upstream response back to the client.
func writeResponse(w http.ResponseWriter, r *http.Request, resp *http.Response) {
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead {
		return
	}
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if err != nil {
			return
		}
	}
}

// hopByHop are the headers of one connection, never forwarded.
var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// copyHeader copies src to dst without hop-by-hop headers (including those named in Connection).
func copyHeader(dst, src http.Header) {
	skip := map[string]bool{}
	for _, h := range hopByHop {
		skip[h] = true
	}
	for _, v := range src.Values("Connection") {
		for name := range strings.SplitSeq(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				skip[http.CanonicalHeaderKey(name)] = true
			}
		}
	}
	for k, vs := range src {
		if skip[http.CanonicalHeaderKey(k)] {
			continue
		}
		dst[k] = append([]string(nil), vs...)
	}
}

func textError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, msg+"\n")
}

// --- local proxies ----------------------------------------------------------------------------------

// localProxy is a proxy on 127.0.0.1 for one run's scanners (ZAP, Nuclei) or one browser login. It needs
// no credentials: it enforces the run's rule for every connection.
type localProxy struct {
	ln     net.Listener
	srv    *http.Server
	cancel context.CancelFunc
	once   sync.Once
}

// startLocalProxy starts a local proxy of kind for t that lives until parent ends or close is called.
func (s *Engine) startLocalProxy(parent context.Context, t *Run, kind proxyKind) (*localProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	var plain http.RoundTripper
	if kind == proxyBrowser {
		plain = s.browserTransport(t)
	}
	p := &localProxy{ln: &limitListener{Listener: ln, sem: make(chan struct{}, localProxyConns)}, cancel: cancel}
	p.srv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Header.Del("Proxy-Authorization")
			s.forward(ctx, w, r, t, kind, plain)
		}),
		ReadHeaderTimeout: headerTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(s.cfg.Logger.Handler(), slog.LevelDebug),
	}
	go func() { _ = p.srv.Serve(p.ln) }()
	context.AfterFunc(ctx, func() { _ = p.srv.Close() })
	return p, nil
}

// browserTransport sends a browser login's plain HTTP requests: to the target under the target rule, to other
// hosts under dialOther's rule.
func (s *Engine) browserTransport(t *Run) http.RoundTripper {
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return s.dialAny(ctx, t, network, addr)
		},
		ResponseHeaderTimeout: responseTimeout,
		IdleConnTimeout:       30 * time.Second,
	}
}

func (p *localProxy) port() int { return p.ln.Addr().(*net.TCPAddr).Port }

func (p *localProxy) url() string { return "http://127.0.0.1:" + strconv.Itoa(p.port()) }

// close stops the proxy and ends its tunnels.
func (p *localProxy) close() {
	p.once.Do(func() {
		p.cancel()
		_ = p.srv.Close()
	})
}

// limitListener accepts at most cap(sem) connections at a time; a connection's slot is freed when it is
// closed (also after a hijack).
type limitListener struct {
	net.Listener
	sem chan struct{}
}

func (l *limitListener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

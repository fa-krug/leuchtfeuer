package dast

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// proxyRequest sends one request head to a proxy and returns the answer and the connection (for a tunnel).
func proxyRequest(t *testing.T, addr, head string) (*http.Response, *bufio.Reader, net.Conn) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, head); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	method := strings.SplitN(head, " ", 2)[0]
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		t.Fatalf("%q: %v", head, err)
	}
	return resp, br, conn
}

// throughTunnel sends a GET through an open tunnel and returns the body.
func throughTunnel(t *testing.T, br *bufio.Reader, conn net.Conn, path string) string {
	t.Helper()
	if _, err := io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: app.staging.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return string(body)
}

func TestLocalProxy_scanner(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tk, _ := f.open(t, f.request())
	p, err := f.srv.scannerProxy(tk)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := f.srv.scannerProxy(tk); again != p {
		t.Fatal("a run has one scanner proxy")
	}
	addr := strings.TrimPrefix(p.url(), "http://")
	target := "app.staging.test:" + f.port
	r, br, conn := proxyRequest(t, addr, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	if r.StatusCode != http.StatusOK || throughTunnel(t, br, conn, "/app/home") != "home" {
		t.Fatalf("scanner CONNECT to the target: %d", r.StatusCode)
	}
	for _, other := range []string{"evil.example:443", "app.staging.test:1", "127.0.0.1:" + f.port, "db:5432"} {
		if r, _, _ := proxyRequest(t, addr, "CONNECT "+other+" HTTP/1.1\r\n\r\n"); r.StatusCode != http.StatusForbidden {
			t.Fatalf("scanner CONNECT %s: %d, want 403", other, r.StatusCode)
		}
	}
	if last := f.target.headers(); last[len(last)-1].Get("Authorization") != "" || last[len(last)-1].Get("Cookie") != "" {
		t.Fatalf("the proxy added credentials: %v", last[len(last)-1])
	}

	// Plain HTTP to the http:// target only, in scope.
	r, _, _ = proxyRequest(t, addr, "GET http://"+target+"/app/home HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	body, _ := io.ReadAll(r.Body)
	if r.StatusCode != http.StatusOK || string(body) != "home" {
		t.Fatalf("plain HTTP to the target: %d %q", r.StatusCode, body)
	}
	for _, u := range []string{"http://evil.example/", "http://" + target + "/app/admin/x", "http://" + target + "/elsewhere"} {
		host := strings.SplitN(strings.TrimPrefix(u, "http://"), "/", 2)[0]
		if r, _, _ := proxyRequest(t, addr, "GET "+u+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n"); r.StatusCode != http.StatusForbidden {
			t.Fatalf("plain HTTP %s: %d, want 403", u, r.StatusCode)
		}
	}

	// Closing the run ends its tunnels and its proxy.
	tk.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("a tunnel of a closed run is still open")
	}
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		_ = c.Close()
		t.Fatal("the scanner proxy outlived its run")
	}
}

// A browser login may reach the identity provider at public addresses (and private ones in listed ranges),
// never local, metadata or denied addresses.
func TestLocalProxy_browser(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	rec := &dialRecorder{connect: map[string]string{"127.0.0.1:" + f.port: f.target.srv.Listener.Addr().String()}}
	f.srv.dial = rec.dial
	f.res.set("idp.example", "203.0.113.7")
	f.res.set("local-idp.example", "127.0.0.1")
	f.res.set("meta-idp.example", "169.254.169.254")
	f.res.set("private-idp.example", "10.50.0.3")
	f.res.set("listed-idp.example", "10.20.0.3")
	f.res.set("db", "203.0.113.99")
	f.res.set("db-idp.example", "203.0.113.99")
	req := f.request()
	req.Allowlist.Ranges = []string{"10.20.0.0/16"}
	tk, _ := f.open(t, req)
	p, err := f.srv.startLocalProxy(context.Background(), tk, proxyBrowser)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	addr := strings.TrimPrefix(p.url(), "http://")
	target := "app.staging.test:" + f.port
	if r, _, _ := proxyRequest(t, addr, "CONNECT "+target+" HTTP/1.1\r\n\r\n"); r.StatusCode != http.StatusOK {
		t.Fatalf("browser CONNECT to the target: %d", r.StatusCode)
	}
	for _, refused := range []string{"local-idp.example:443", "meta-idp.example:443", "private-idp.example:443", "db-idp.example:443", "127.0.0.1:443"} {
		if r, _, _ := proxyRequest(t, addr, "CONNECT "+refused+" HTTP/1.1\r\n\r\n"); r.StatusCode != http.StatusForbidden {
			t.Fatalf("browser CONNECT %s: %d, want 403", refused, r.StatusCode)
		}
	}
	for _, allowed := range []string{"idp.example:443", "listed-idp.example:443"} {
		if r, _, _ := proxyRequest(t, addr, "CONNECT "+allowed+" HTTP/1.1\r\n\r\n"); r.StatusCode != http.StatusBadGateway {
			t.Fatalf("browser CONNECT %s must be dialed (and fail in tests): %d", allowed, r.StatusCode)
		}
	}
	got := strings.Join(rec.list(), ",")
	if !strings.Contains(got, "203.0.113.7:443") || !strings.Contains(got, "10.20.0.3:443") || strings.Contains(got, "169.254") ||
		strings.Contains(got, "10.50.") || strings.Contains(got, "203.0.113.99") {
		t.Fatalf("dialed %s", got)
	}
}

func TestEngine_newIdPClient(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.res.set("login.idp.example", "203.0.113.8")
	f.res.set("meta.idp.example", "169.254.169.254")
	tk, _ := f.open(t, f.request())
	rec := &dialRecorder{}
	f.srv.dial = rec.dial
	client := f.srv.newIdPClient(tk)
	r, _ := http.NewRequest(http.MethodGet, "http://meta.idp.example/authorize", nil)
	if _, err := client.Do(r); !errors.Is(err, errRefused) {
		t.Fatalf("metadata address: %v", err)
	}
	r, _ = http.NewRequest(http.MethodGet, "http://login.idp.example/authorize?code=x", nil)
	if _, err := client.Do(r); err == nil || errors.Is(err, errRefused) {
		t.Fatalf("public identity provider must be dialed: %v", err)
	}
	if got := rec.external(); len(got) != 1 || got[0] != "203.0.113.8:80" {
		t.Fatalf("dialed %v", got)
	}
	if client.CheckRedirect == nil {
		t.Fatal("the identity provider client must not follow redirects")
	}
}

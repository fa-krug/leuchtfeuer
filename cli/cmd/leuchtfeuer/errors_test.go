package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
	"github.com/fa-krug/leuchtfeuer/cli/internal/ci"
	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

// runCLI runs the CLI like main: the error goes through reportError; it returns the exit code.
func runCLI(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, errb bytes.Buffer
	g := &globalOpts{stdout: &out, stderr: &errb}
	cmd := newRootCmd(g)
	cmd.SetArgs(args)
	ran, err := cmd.ExecuteContextC(context.Background())
	code = reportError(&errb, err, ran, g.urlSource)
	return out.String(), errb.String(), code
}

// closedURL is the URL of a loopback port nothing listens on.
func closedURL(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := "http://" + ln.Addr().String()
	_ = ln.Close()
	return u
}

func TestExitCodeMapping(t *testing.T) {
	tests := []struct {
		name string
		err  error
		exit int
		code string
	}{
		{"nil", nil, ExitOK, ""},
		{"gate failed", exitWith(ExitGateFailed, nil), ExitGateFailed, codeCheckFailed},
		{"generic", exitWith(ExitError, errors.New("boom")), ExitError, codeError},
		{"plain", errors.New("boom"), ExitError, codeError},
		{"usage", usageErrorf("bad"), ExitUsage, codeUsage},
		{"cobra flag", errors.New("unknown flag: --bogus"), ExitUsage, codeUsage},
		{"401", exitWith(ExitError, fmt.Errorf("x: %w", &upload.APIError{Status: 401, Code: "invalid_token"})), ExitAuth, codeUnauthenticated},
		{"403", exitWith(ExitError, &upload.APIError{Status: 403, Code: "insufficient_scope"}), ExitAuth, codeForbidden},
		{"no token", authErrorf("no token"), ExitAuth, codeUnauthenticated},
		{"404", exitWith(ExitError, &upload.APIError{Status: 404}), ExitNotFound, codeNotFound},
		{"unknown id", exitWith(ExitError, &api.NotFoundIDError{Kind: "event", Prefix: "abcdef"}), ExitNotFound, codeNotFound},
		{"not found", notFoundErrorf("no project %q", "x"), ExitNotFound, codeNotFound},
		{"unreachable", exitWith(ExitError, &upload.UnreachableError{URL: "http://x", Cause: "connection refused"}), ExitUnreachable, codeUnreachable},
		{"timeout", exitWith(ExitError, &upload.UnreachableError{URL: "http://x", Cause: "no answer", Timeout: true}), ExitUnreachable, codeTimeout},
		{"explicit wins", exitWith(ExitGateFailed, &upload.APIError{Status: 404}), ExitGateFailed, codeNotFound},
		{"server error", exitWith(ExitError, &upload.APIError{Status: 500}), ExitError, codeError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := describeError(tt.err, nil, "")
			if info.exit != tt.exit || info.code != tt.code || exitCodeFor(tt.err) != tt.exit {
				t.Fatalf("exit %d code %q, want %d %q", info.exit, info.code, tt.exit, tt.code)
			}
		})
	}
}

func TestUnreachableServerFailsFast(t *testing.T) {
	clearCI(t)
	u := closedURL(t)
	t.Setenv("LEUCHTFEUER_URL", u)
	t.Setenv("LEUCHTFEUER_TOKEN", "lfp_test")
	start := time.Now()
	_, stderr, code := runCLI(t, "status")
	if code != ExitUnreachable || time.Since(start) > 3*time.Second {
		t.Fatalf("exit %d after %s: %s", code, time.Since(start), stderr)
	}
	prefix := "leuchtfeuer: list projects: cannot reach " + u + " (connection refused): dial tcp "
	suffix := ": connect: connection refused — check LEUCHTFEUER_URL or run leuchtfeuer doctor\n"
	if !strings.HasPrefix(stderr, prefix) || !strings.HasSuffix(stderr, suffix) {
		t.Fatalf("stderr %q, want %q…%q", stderr, prefix, suffix)
	}

	// --json: one JSON line on stderr.
	_, stderr, code = runCLI(t, "status", "--json")
	var line struct {
		Error struct{ Code, Message, Hint string } `json:"error"`
	}
	if err := json.Unmarshal([]byte(stderr), &line); err != nil || code != ExitUnreachable || strings.Count(stderr, "\n") != 1 {
		t.Fatalf("exit %d, %v: %q", code, err, stderr)
	}
	if line.Error.Code != codeUnreachable || !strings.Contains(line.Error.Message, "cannot reach "+u+" (connection refused): dial tcp ") ||
		line.Error.Hint != "check LEUCHTFEUER_URL or run leuchtfeuer doctor" {
		t.Fatalf("%+v", line.Error)
	}
}

// failingTransport fails every request with err, before any connection.
type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// Copied from backend/app/services/pipeline_check.py (_CONNECTION and the pattern of "dast_server"),
// which diagnoses failed CI jobs by matching these in their logs (case-insensitive). Keep in sync.
const pipelineCheckConnection = `connection refused|no such host|i/o timeout|network is unreachable|connection reset by peer|` +
	`TLS handshake|x509: |certificate signed by unknown authority|Could not resolve host|bad address`

var (
	// "server_unreachable" (roles upload and report).
	serverUnreachableRe = regexp.MustCompile(`(?im)` + pipelineCheckConnection)
	// "dast_server" (role dast): the upload of the DAST results, before "dast_unreachable" (the target).
	dastServerRe = regexp.MustCompile(`(?im)upload: .*(?:` + pipelineCheckConnection + `)`)
)

func TestUnreachableMessagesMatchPipelineCheck(t *testing.T) {
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	tests := []struct {
		name string
		err  error
		code string
	}{
		{"unknown host", &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "lf.example.test", IsNotFound: true}}, codeUnreachable},
		{"refused", &net.OpError{Op: "dial", Net: "tcp", Addr: addr, Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}, codeUnreachable},
		{"unknown authority", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, codeUnreachable},
		{"wrong host", &tls.CertificateVerificationError{Err: x509.HostnameError{Certificate: &x509.Certificate{}, Host: "lf.example.test"}}, codeUnreachable},
		{"dial timeout", &net.OpError{Op: "dial", Net: "tcp", Addr: addr, Err: os.ErrDeadlineExceeded}, codeTimeout},
		{"reset", &net.OpError{Op: "read", Net: "tcp", Addr: addr, Err: os.NewSyscallError("read", syscall.ECONNRESET)}, codeUnreachable},
	}
	meta := &ci.Metadata{CommitSHA: strings.Repeat("a", 40), Branch: "main"}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := upload.New("https://lf.example.test", "lfci_test")
			c.HTTP = &http.Client{Transport: failingTransport{tt.err}}
			c.MaxRetries, c.FailFast = 0, true
			c.Sleep = func(context.Context, time.Duration) error { return nil }

			// leuchtfeuer run (job role "upload").
			_, err := c.WhoAmI(context.Background())
			var out bytes.Buffer
			code := reportError(&out, exitWith(ExitError, fmt.Errorf("upload failed: %w", err)), nil, "")
			info := describeError(err, nil, "")
			if code != ExitUnreachable || info.code != tt.code || !serverUnreachableRe.MatchString(out.String()) {
				t.Fatalf("exit %d code %q: %q does not match server_unreachable", code, info.code, out.String())
			}
			if !strings.Contains(out.String(), "cannot reach https://lf.example.test (") || !strings.Contains(out.String(), " — ") {
				t.Fatalf("%q", out.String())
			}

			// leuchtfeuer dast run (job role "dast"): the "upload: " prefix tells the server from the target.
			_, err = uploadDAST(context.Background(), c, &config.DAST{Target: "https://staging.example.test"}, meta, nil)
			out.Reset()
			reportError(&out, err, nil, "")
			if !dastServerRe.MatchString(out.String()) || !strings.HasPrefix(out.String(), "leuchtfeuer: upload: cannot reach ") {
				t.Fatalf("%q does not match dast_server", out.String())
			}
		})
	}
}

func TestJSONErrorForAPIErrors(t *testing.T) {
	clearCI(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"detail":"The token is unknown, expired or revoked.","code":"invalid_token"}`))
	}))
	defer srv.Close()
	t.Setenv("LEUCHTFEUER_URL", srv.URL)
	t.Setenv("LEUCHTFEUER_TOKEN", "lfp_wrong")
	_, stderr, code := runCLI(t, "whoami", "--json")
	if code != ExitAuth || !strings.HasPrefix(stderr, `{"error":{"code":"unauthenticated","message":"whoami at `) {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	// Without --json: text.
	if _, stderr, code = runCLI(t, "whoami"); code != ExitAuth || !strings.HasPrefix(stderr, "leuchtfeuer: whoami at") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestTimeoutFlagAndEnv(t *testing.T) {
	clearCI(t)
	var calls atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	t.Setenv("LEUCHTFEUER_URL", srv.URL)
	t.Setenv("LEUCHTFEUER_TOKEN", "lfp_test")

	start := time.Now()
	_, stderr, code := runCLI(t, "--timeout", "100ms", "whoami")
	if code != ExitUnreachable || !strings.Contains(stderr, "(no answer within 100ms)") || !strings.Contains(stderr, "raise --timeout") ||
		time.Since(start) > 5*time.Second {
		t.Fatalf("exit %d after %s: %s", code, time.Since(start), stderr)
	}

	t.Setenv("LEUCHTFEUER_TIMEOUT", "150ms")
	if _, stderr, code = runCLI(t, "whoami"); code != ExitUnreachable || !strings.Contains(stderr, "no answer within 150ms") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	t.Setenv("LEUCHTFEUER_TIMEOUT", "soon")
	if _, stderr, code = runCLI(t, "whoami"); code != ExitUsage || !strings.Contains(stderr, `LEUCHTFEUER_TIMEOUT="soon"`) {
		t.Fatalf("exit %d: %s", code, stderr)
	}

	g := &globalOpts{}
	t.Setenv("LEUCHTFEUER_TIMEOUT", "45")
	if d, set, err := g.requestTimeout(); d != 45*time.Second || !set || err != nil {
		t.Fatalf("%s %v %v", d, set, err)
	}
	t.Setenv("LEUCHTFEUER_TIMEOUT", "")
	if d, err := g.interactiveTimeout(); d != defaultTimeout || err != nil {
		t.Fatalf("%s %v", d, err)
	}
	// CI uploads keep their long default unless set.
	c, err := g.ciClient(srv.URL, "lfci_x")
	if err != nil || c.HTTP.Timeout != 5*time.Minute {
		t.Fatalf("%v %v", c.HTTP.Timeout, err)
	}
	// LEUCHTFEUER_TIMEOUT (meant for people commands) does not shorten them: only --timeout does.
	t.Setenv("LEUCHTFEUER_TIMEOUT", "1s")
	if c, err = g.ciClient(srv.URL, "lfci_x"); err != nil || c.HTTP.Timeout != 5*time.Minute {
		t.Fatalf("%v %v", c.HTTP.Timeout, err)
	}
	g.timeout = 2 * time.Second
	if c, _ = g.ciClient(srv.URL, "lfci_x"); c.HTTP.Timeout != 2*time.Second {
		t.Fatalf("%v", c.HTTP.Timeout)
	}
}

func TestUsageErrors(t *testing.T) {
	clearCI(t)
	_, stderr, code := runCLI(t, "status", "--bogus")
	if code != ExitUsage || stderr != "leuchtfeuer: unknown flag: --bogus\nsee 'leuchtfeuer status --help'\n" {
		t.Fatalf("exit %d: %q", code, stderr)
	}
	_, stderr, code = runCLI(t, "stauts")
	if code != ExitUsage || !strings.Contains(stderr, "Did you mean this?") || !strings.Contains(stderr, "status") {
		t.Fatalf("exit %d: %q", code, stderr)
	}
	_, stderr, code = runCLI(t, "whoami", "extra")
	if code != ExitUsage || !strings.Contains(stderr, "see 'leuchtfeuer whoami --help'") {
		t.Fatalf("exit %d: %q", code, stderr)
	}
	_, stderr, code = runCLI(t, "doctor", "--bogus", "--json")
	if code != ExitUsage || !strings.Contains(stderr, "unknown flag: --bogus") {
		t.Fatalf("exit %d: %q", code, stderr)
	}
}

func TestInvalidServerURLNamesItsSource(t *testing.T) {
	clearCI(t)
	t.Setenv("LEUCHTFEUER_URL", "ftp://lf.example")
	t.Setenv("LEUCHTFEUER_TOKEN", "lfp_test")
	_, stderr, code := runCLI(t, "status")
	if code != ExitUsage || !strings.Contains(stderr, "want http or https (from LEUCHTFEUER_URL)") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	// Without a scheme the URL is normalized like login does: localhost gets http://.
	u := closedURL(t)
	t.Setenv("LEUCHTFEUER_URL", strings.TrimPrefix(u, "http://"))
	if _, stderr, code = runCLI(t, "status"); code != ExitUnreachable || !strings.Contains(stderr, "cannot reach "+u+" (connection refused)") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

// tokenServer records the Authorization headers it gets and answers whoami.
func tokenServer(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{"name":"cli@host","kind":"personal","scopes":["read"],"actor":null,"expires_at":null,"user":null}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &auth
}

func TestSavedTokenStaysWithItsServer(t *testing.T) {
	clearCI(t)
	other, auth := tokenServer(t)
	cfg := filepath.Join(t.TempDir(), "config.toml")
	t.Setenv("LEUCHTFEUER_CONFIG", cfg)
	if err := os.WriteFile(cfg, []byte("url = \"https://saved.example\"\ntoken = \"lfp_saved\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEUCHTFEUER_URL", other.URL)
	_, stderr, code := runCLI(t, "whoami")
	if code != ExitAuth || len(*auth) != 0 || !strings.Contains(stderr, "was saved for https://saved.example, not for "+other.URL) {
		t.Fatalf("exit %d, sent %q: %s", code, *auth, stderr)
	}

	// A token without a url in the file goes out with one warning.
	if err := os.WriteFile(cfg, []byte("token = \"lfp_saved\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code = runCLI(t, "whoami")
	if code != ExitOK || len(*auth) != 1 || strings.Count(stderr, "the token from "+cfg+" is sent to "+other.URL) != 1 {
		t.Fatalf("exit %d, sent %q: %s", code, *auth, stderr)
	}
}

func TestLoginChecksTheServerFirst(t *testing.T) {
	clearCI(t)
	t.Setenv("LEUCHTFEUER_CONFIG", filepath.Join(t.TempDir(), "config.toml"))
	opened := false
	useLoginSystem(t, func(context.Context, string) error { opened = true; return nil }, nil)

	// Not Leuchtfeuer: fails at once, opens no browser.
	notLF := httptest.NewServer(http.NotFoundHandler())
	defer notLF.Close()
	_, stderr, code := runCLI(t, "login", "--url", notLF.URL)
	if code != ExitError || opened || !strings.Contains(stderr, notLF.URL+" is not a Leuchtfeuer server (its health check answered HTTP 404)") {
		t.Fatalf("exit %d, opened %v: %s", code, opened, stderr)
	}
	html := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html></html>")) }))
	defer html.Close()
	if _, stderr, code = runCLI(t, "login", "--url", html.URL); code != ExitError || opened || !strings.Contains(stderr, "is not a Leuchtfeuer server (its health check answered no JSON)") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	// Unreachable: exit 5, no browser.
	u := closedURL(t)
	if _, stderr, code = runCLI(t, "login", "--url", u, "--device"); code != ExitUnreachable || !strings.Contains(stderr, "cannot reach "+u) {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	// An old Leuchtfeuer without the browser login.
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			_, _ = w.Write([]byte(`{"status":"ok","version":"0.1.0"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"detail":"Not Found"}`))
	}))
	defer old.Close()
	if _, stderr, code = runCLI(t, "login", "--url", old.URL, "--device"); !strings.Contains(stderr, "too old for the browser login: update it, or use --with-password") || code != ExitError {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestLoginSuggestsWhatNext(t *testing.T) {
	f, _ := loginAPI(t)
	stdout, stderr, err := execCLIIn(t, "lfp_test\n", "login", "--url", f.srv.URL, "--token-stdin")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if !strings.Contains(stdout, "ask an admin to add you to one, or run\n`leuchtfeuer init` in a clone") {
		t.Fatalf("no projects: %s", stdout)
	}
	if s := whatNext(&api.WhoAmI{User: &api.WhoAmIUser{Memberships: []api.Membership{{ProjectName: "shop"}}}}); !strings.Contains(s, "leuchtfeuer status") || !strings.Contains(s, "leuchtfeuer inbox") {
		t.Fatalf("%s", s)
	}
	// whoami failed after the login: the stand-in knows no memberships, so no membership hint.
	tok := &api.Token{Name: "laptop", Kind: "personal", Scopes: []string{"write"}}
	who := whoAmIAfterLogin(context.Background(), &globalOpts{stderr: io.Discard}, closedURL(t), tok, "jane")
	if s := whatNext(who); !who.StandIn || strings.Contains(s, "no member") || !strings.Contains(s, "leuchtfeuer status") {
		t.Fatalf("%+v: %s", who, s)
	}
}

func TestDoctorScannersOutsideAndInCI(t *testing.T) {
	clearCI(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.py"), []byte("print(1)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir()) // no scanner installed
	t.Setenv("CI", "")

	stdout, stderr, code := runCLI(t, "doctor", "--offline", "--dir", dir, "--json")
	var rep doctorReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("%v: %s %s", err, stdout, stderr)
	}
	missing := 0
	for _, c := range rep.Checks {
		if strings.HasPrefix(c.Name, "scanners/") && strings.Contains(c.Detail, "not installed here") {
			missing++
			if c.Status != checkInfo {
				t.Errorf("outside CI a missing scanner is info: %+v", c)
			}
		}
	}
	if code != ExitOK || rep.CI || rep.Failed != 0 || missing == 0 {
		t.Fatalf("exit %d, missing %d: %+v", code, missing, rep)
	}

	t.Setenv("CI", "true")
	stdout, _, code = runCLI(t, "doctor", "--offline", "--dir", dir)
	if code != ExitGateFailed || !strings.Contains(stdout, "✗ ") || !strings.Contains(stdout, "missing, pinned") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
}

func TestASCIISymbols(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	tests := []struct {
		env   map[string]string
		ascii bool
	}{
		{map[string]string{}, false},
		{map[string]string{"LANG": "de_DE.UTF-8"}, false},
		{map[string]string{"LC_ALL": "C.utf8", "LANG": "C"}, false},
		{map[string]string{"LANG": "C"}, true},
		{map[string]string{"LC_ALL": "POSIX", "LANG": "en_US.UTF-8"}, true},
		{map[string]string{"LANG": "en_US.UTF-8", "TERM": "dumb"}, true},
	}
	for _, tt := range tests {
		if got := asciiOutput(env(tt.env)); got != tt.ascii {
			t.Errorf("%v: %v, want %v", tt.env, got, tt.ascii)
		}
	}
	t.Setenv("TERM", "dumb")
	if sym("✓") != "+" || sym("✗") != "x" || sym("ℹ") != "i" || sym("▶") != ">" || sym("?") != "?" {
		t.Fatal("ASCII stand-ins")
	}
}

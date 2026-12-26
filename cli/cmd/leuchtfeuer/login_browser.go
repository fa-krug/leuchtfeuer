package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

const (
	// browserLoginTimeout bounds the wait for the browser's answer.
	browserLoginTimeout = 5 * time.Minute
	// openerGrace is how long login waits for the opener to fail; one still running then (some
	// stay with the browser) counts as opened.
	openerGrace = 3 * time.Second
	// deviceSlowDown is what slow_down and rate_limited add to the device poll interval.
	deviceSlowDown = 5 * time.Second
	// deviceDefaultExpiry and deviceDefaultInterval apply when the server leaves them out.
	deviceDefaultExpiry   = 10 * time.Minute
	deviceDefaultInterval = 5 * time.Second
	// devicePollFailures is how many polls in a row may fail without an answer of the server.
	devicePollFailures = 3
	// callbackPath is the loopback address's path the browser comes back to.
	callbackPath = "/callback"
)

// loginSystem is what the browser and device logins need from the machine; tests replace it.
type loginSystem struct {
	// openBrowser opens a URL in the user's browser.
	openBrowser func(ctx context.Context, u string) error
	// getenv and goos decide whether a browser can be opened here at all.
	getenv func(string) string
	goos   string
	// browserTimeout bounds the wait for the browser's answer.
	browserTimeout time.Duration
	// sleep waits between device polls (an error when ctx ends first).
	sleep func(ctx context.Context, d time.Duration) error
}

func defaultLoginSystem() loginSystem {
	return loginSystem{openBrowser: openBrowser, getenv: os.Getenv, goos: runtime.GOOS,
		browserTimeout: browserLoginTimeout, sleep: sleepCtx}
}

// loginSys is the machine the logins run on.
var loginSys = defaultLoginSystem()

var (
	// errNoBrowser: no browser can be opened here; the login falls back to a device code.
	errNoBrowser = errors.New("no browser can be opened here")
	// errLoginCancelled: Ctrl-C (or SIGTERM) ended the login.
	errLoginCancelled = errors.New("login cancelled")
)

// browserUnavailable says why no browser can be opened on this machine ("": one may be).
func browserUnavailable(getenv func(string) string, goos string) string {
	if getenv("SSH_CONNECTION") != "" || getenv("SSH_TTY") != "" {
		return "this is an SSH session"
	}
	switch goos {
	case "darwin", "windows":
		return ""
	}
	if getenv("DISPLAY") == "" && getenv("WAYLAND_DISPLAY") == "" {
		return "no display (DISPLAY and WAYLAND_DISPLAY are unset)"
	}
	return ""
}

// openerCommand is the platform's program that opens a URL in the default browser.
func openerCommand(goos, u string) (string, []string) {
	switch goos {
	case "darwin":
		return "open", []string{u}
	case "windows":
		return "rundll32", []string{"url.dll,FileProtocolHandler", u}
	default:
		return "xdg-open", []string{u}
	}
}

// openBrowser opens u with the platform's opener: a fixed program with the URL as its one
// argument, never through a shell. An opener that fails within openerGrace is an error.
func openBrowser(ctx context.Context, u string) error {
	name, args := openerCommand(runtime.GOOS, u)
	path, err := exec.LookPath(name)
	if err != nil {
		return fmt.Errorf("%w: %s not found", errNoBrowser, name)
	}
	// security: a fixed program; u is the normalized http(s) server URL plus encoded parameters,
	// passed as one argument without a shell, so it cannot start an option or another command.
	cmd := exec.Command(path, args...) // #nosec G204
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%w: start %s: %v", errNoBrowser, name, err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }() // ends with the opener; done is buffered
	t := time.NewTimer(openerGrace)
	defer t.Stop()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("%w: %s: %v", errNoBrowser, name, err)
		}
		return nil
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// loginInBrowser gets a personal token through the browser: with the browser login, or a device
// code when --device asks for it or no browser can be opened here.
func loginInBrowser(ctx context.Context, g *globalOpts, u string, device bool) (*api.Token, error) {
	name := machineTokenName()
	warnPlainHTTP(g, u, "the token travels")
	if !device {
		if reason := browserUnavailable(loginSys.getenv, loginSys.goos); reason != "" {
			g.logf("No browser here (%s): logging in with a device code.", reason)
		} else {
			tok, err := loginWithBrowser(ctx, g, u, name)
			if !errors.Is(err, errNoBrowser) {
				return tok, err
			}
			g.logf("! %v: logging in with a device code instead.", err)
		}
	}
	return loginWithDevice(ctx, g, u, name)
}

// pkce is a PKCE pair (RFC 7636, S256) plus the state of one browser login.
type pkce struct {
	verifier, challenge, state string
}

func newPKCE() (pkce, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return pkce{}, fmt.Errorf("random verifier: %w", err)
	}
	verifier := base64.RawURLEncoding.EncodeToString(b[:])
	sum := sha256.Sum256([]byte(verifier))
	var s [16]byte
	if _, err := rand.Read(s[:]); err != nil {
		return pkce{}, fmt.Errorf("random state: %w", err)
	}
	return pkce{verifier: verifier, challenge: base64.RawURLEncoding.EncodeToString(sum[:]),
		state: base64.RawURLEncoding.EncodeToString(s[:])}, nil
}

// listenLoopback listens on a free port of 127.0.0.1, else of [::1].
func listenLoopback() (net.Listener, error) {
	ln, err4 := net.Listen("tcp", "127.0.0.1:0")
	if err4 == nil {
		return ln, nil
	}
	ln, err6 := net.Listen("tcp", "[::1]:0")
	if err6 == nil {
		return ln, nil
	}
	return nil, fmt.Errorf("%w: listen on a loopback address: %v; %v", errNoBrowser, err4, err6)
}

// callbackResult is what the browser brought to the loopback address.
type callbackResult struct {
	code string
	err  error
}

// loginWithBrowser opens <server>/cli/login in the browser, waits for the browser at the
// loopback address and exchanges its one-time code for the token.
func loginWithBrowser(ctx context.Context, g *globalOpts, u, name string) (*api.Token, error) {
	p, err := newPKCE()
	if err != nil {
		return nil, exitWith(ExitError, err)
	}
	ln, err := listenLoopback()
	if err != nil {
		return nil, err
	}
	redirectURI := "http://" + ln.Addr().String() + callbackPath
	results := make(chan callbackResult, 1)
	srv := &http.Server{Handler: callbackHandler(p.state, results), ReadHeaderTimeout: 10 * time.Second}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.Serve(ln) // ErrServerClosed after Shutdown
	}()
	defer func() {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx) // lets the browser's page finish
		<-served
	}()

	loginURL := u + "/cli/login?" + url.Values{
		"redirect_uri":          {redirectURI},
		"state":                 {p.state},
		"code_challenge":        {p.challenge},
		"code_challenge_method": {"S256"},
		"name":                  {name},
	}.Encode()
	if err := loginSys.openBrowser(ctx, loginURL); err != nil {
		if ctx.Err() != nil {
			return nil, exitWith(ExitError, errLoginCancelled)
		}
		if !errors.Is(err, errNoBrowser) {
			err = fmt.Errorf("%w: %v", errNoBrowser, err)
		}
		return nil, err
	}
	// The URL is needed even with --quiet.
	fmt.Fprintf(g.stderr, "Opened the login page of %s in your browser: log in there and allow the CLI.\n", u)
	fmt.Fprintf(g.stderr, "If the browser didn't open, visit: %s\n", loginURL)
	fmt.Fprintf(g.stderr, "Waiting for the browser (Ctrl-C cancels)…\n")

	wctx, cancel := context.WithTimeout(ctx, loginSys.browserTimeout)
	defer cancel()
	var res callbackResult
	select {
	case res = <-results:
	case <-wctx.Done():
		if ctx.Err() != nil {
			return nil, exitWith(ExitError, errLoginCancelled)
		}
		return nil, exitWith(ExitError, fmt.Errorf("no answer from the browser within %s: run leuchtfeuer login again, or use --device",
			loginSys.browserTimeout.Round(time.Second)))
	}
	if res.err != nil {
		return nil, exitWith(ExitError, res.err)
	}
	tok, err := api.New(g.serverClient(u, "")).CliToken(ctx, &api.CliTokenIn{Code: res.code, CodeVerifier: p.verifier, RedirectURI: redirectURI})
	if err != nil {
		return nil, browserLoginErr("get the token at "+u, err)
	}
	if tok.Value == "" {
		return nil, exitWith(ExitError, fmt.Errorf("log in at %s: the server sent no token", u))
	}
	return tok, nil
}

// callbackHandler answers the browser at the loopback address and hands the first answer that
// carries this login's state to results.
func callbackHandler(state string, results chan<- callbackResult) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+callbackPath, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		var res callbackResult
		page, status := pageLoggedIn, http.StatusOK
		switch e := q.Get("error"); {
		case subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1:
			res.err = errors.New("the browser's answer does not belong to this login (state mismatch): run leuchtfeuer login again")
			page, status = pageInvalid, http.StatusBadRequest
		case e == "access_denied":
			res.err = errors.New("the login was denied in the browser")
			page = pageDenied
		case e != "":
			res.err = fmt.Errorf("the browser login failed: %q", truncateRunes(e, 100))
			page, status = pageInvalid, http.StatusBadRequest
		case q.Get("code") == "":
			res.err = errors.New("the browser sent no code: run leuchtfeuer login again")
			page, status = pageInvalid, http.StatusBadRequest
		default:
			res.code = q.Get("code")
		}
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(page))
		select {
		case results <- res: // the first answer decides
		default:
		}
	})
	return mux
}

// callbackPage is a self-contained page for the browser at the loopback address.
func callbackPage(title, text string) string {
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>` + title + ` · Leuchtfeuer</title>` +
		`<style>body{font-family:system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#222}` +
		`@media(prefers-color-scheme:dark){body{background:#111;color:#eee}}h1{font-size:1.4rem}</style></head>` +
		`<body><h1>` + title + `</h1><p>` + text + `</p></body></html>`
}

var (
	pageLoggedIn = callbackPage("Logged in", "The Leuchtfeuer CLI is logged in. You can close this tab.")
	pageDenied   = callbackPage("Login denied", "The Leuchtfeuer CLI gets no access. You can close this tab.")
	pageInvalid  = callbackPage("Login failed", "This answer does not belong to a waiting login. Run leuchtfeuer login again.")
)

// browserLoginErr explains a refused token exchange or device login.
func browserLoginErr(what string, err error) error {
	var ae *upload.APIError
	if !errors.As(err, &ae) {
		return exitWith(ExitError, fmt.Errorf("%s: %w", what, err))
	}
	hint := ""
	switch {
	case ae.Code == "invalid_grant":
		hint = " (the code expired or was used: run leuchtfeuer login again)"
	case ae.Code == "access_denied":
		hint = " (allow the login in the browser, or ask an admin whether your account is enabled)"
	case ae.Code == "expired_token":
		hint = " (the code is valid for 10 minutes: run leuchtfeuer login --device again)"
	case ae.Status == http.StatusTooManyRequests:
		hint = " (wait a minute)"
	case ae.Status == http.StatusNotFound:
		// login checked the health endpoint first: this is a Leuchtfeuer server, only an old one.
		return exitWith(ExitError, fmt.Errorf("%s: the server is too old for the browser login: update it, or use --with-password", what))
	}
	return exitWith(ExitError, fmt.Errorf("%s: %w%s", what, ae, hint))
}

// loginWithDevice starts a device login, shows its URL and user code and polls until the user
// allowed it in a browser on any device.
func loginWithDevice(ctx context.Context, g *globalOpts, u, name string) (*api.Token, error) {
	c := api.New(g.serverClient(u, ""))
	d, err := c.StartCliDevice(ctx, name)
	if err != nil {
		if ctx.Err() != nil {
			return nil, exitWith(ExitError, errLoginCancelled)
		}
		return nil, browserLoginErr("start a device login at "+u, err)
	}
	if d.DeviceCode == "" || d.UserCode == "" {
		return nil, exitWith(ExitError, fmt.Errorf("start a device login at %s: the server sent no code", u))
	}
	expiry := time.Duration(d.ExpiresIn) * time.Second
	if expiry <= 0 {
		expiry = deviceDefaultExpiry
	}
	interval := time.Duration(d.Interval) * time.Second
	if interval <= 0 {
		interval = deviceDefaultInterval
	}
	page := d.VerificationURIComplete
	if page == "" {
		page = d.VerificationURI
	}
	// Shown even with --quiet: the user needs it.
	fmt.Fprintf(g.stderr, "\nOpen this page in a browser on any device, log in and allow the CLI:\n\n    %s\n\n", page)
	fmt.Fprintf(g.stderr, "Check that the page shows the code   %s\n", d.UserCode)
	if d.VerificationURI != "" && d.VerificationURI != page {
		fmt.Fprintf(g.stderr, "(or enter the code at %s)\n", d.VerificationURI)
	}
	fmt.Fprintf(g.stderr, "\nWaiting for the login (the code expires in %s, Ctrl-C cancels)…\n", expiry.Round(time.Second))

	dctx, cancel := context.WithTimeout(ctx, expiry)
	defer cancel()
	wait, failures := interval, 0
	for {
		if err := loginSys.sleep(dctx, wait); err != nil {
			return nil, deviceStopped(ctx)
		}
		wait = interval
		tok, err := c.CliDeviceToken(dctx, d.DeviceCode)
		if err == nil {
			if tok.Value == "" {
				return nil, exitWith(ExitError, fmt.Errorf("log in at %s: the server sent no token", u))
			}
			return tok, nil
		}
		if dctx.Err() != nil {
			return nil, deviceStopped(ctx)
		}
		var ae *upload.APIError
		if errors.As(err, &ae) {
			failures = 0
			switch {
			case ae.Code == "authorization_pending":
				continue
			case ae.Code == "slow_down":
				interval += deviceSlowDown
				wait = interval
				g.debugf("the server asks to poll slower: every %s", interval)
				continue
			case ae.Status == http.StatusTooManyRequests:
				interval += deviceSlowDown
				wait = max(interval, ae.RetryAfter)
				g.debugf("rate limited: next poll in %s", wait)
				continue
			case ae.Code == "access_denied":
				return nil, exitWith(ExitError, errors.New("the login was denied in the browser"))
			case ae.Code == "expired_token":
				return nil, exitWith(ExitError, errors.New("the device code expired: run leuchtfeuer login --device again"))
			case ae.Status >= http.StatusInternalServerError:
				g.debugf("poll the device login: %v", ae)
				continue
			}
			return nil, browserLoginErr("get the token at "+u, err)
		}
		if failures++; failures >= devicePollFailures {
			return nil, exitWith(ExitError, fmt.Errorf("poll the device login at %s: %w", u, err))
		}
		g.debugf("poll the device login: %v", err)
	}
}

// deviceStopped is the error of a device login that ended waiting: cancelled, or expired.
func deviceStopped(ctx context.Context) error {
	if ctx.Err() != nil {
		return exitWith(ExitError, errLoginCancelled)
	}
	return exitWith(ExitError, errors.New("the device code expired: run leuchtfeuer login --device again"))
}

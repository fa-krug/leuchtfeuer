package dast

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

// Limits of a browser login.
const (
	maxBrowserSteps = 50
	maxStepSleep    = 10_000 // ms
	stepTimeout     = 30 * time.Second
)

var browserActions = map[string]bool{"navigate": true, "fill": true, "click": true, "wait": true, "wait_url": true, "sleep": true}

// checkSteps validates a browser login's steps.
func checkSteps(steps []BrowserStep) error {
	if len(steps) == 0 || len(steps) > maxBrowserSteps {
		return fmt.Errorf("a browser login needs 1 to %d steps", maxBrowserSteps)
	}
	for i, st := range steps {
		if !browserActions[st.Action] {
			return fmt.Errorf("step %d: unknown action %q (navigate, fill, click, wait, wait_url, sleep)", i+1, clip(st.Action, 40))
		}
		if len(st.Selector) > 500 || len(st.Value) > 4096 || !printable(st.Selector) || !printable(st.Value) {
			return fmt.Errorf("step %d: selector and value must be one printable line", i+1)
		}
		switch st.Action {
		case "fill", "click", "wait":
			if st.Selector == "" {
				return fmt.Errorf("step %d: %s needs a selector", i+1, st.Action)
			}
		case "navigate", "wait_url":
			if st.Value == "" {
				return fmt.Errorf("step %d: %s needs a value", i+1, st.Action)
			}
			if st.Action == "wait_url" && !doublestar.ValidatePattern(st.Value) {
				return fmt.Errorf("step %d: wait_url needs a URL glob", i+1)
			}
		case "sleep":
			ms, err := strconv.Atoi(st.Value)
			if err != nil || ms < 0 || ms > maxStepSleep {
				return fmt.Errorf("step %d: sleep needs milliseconds up to %d", i+1, maxStepSleep)
			}
		}
	}
	return nil
}

// fillPlaceholders replaces {username}, {password} and {totp} in a step's value.
func fillPlaceholders(value string, req BrowserLoginRequest, now time.Time) (string, error) {
	if strings.Contains(value, "{totp}") {
		if req.TOTPSeed == "" {
			return "", errors.New("{totp} needs a totp_seed")
		}
		key, err := parseTOTPSeed(req.TOTPSeed)
		if err != nil {
			return "", err
		}
		value = strings.ReplaceAll(value, "{totp}", totp(key, now))
	}
	return strings.NewReplacer("{username}", req.Username, "{password}", req.Password).Replace(value), nil
}

// sameOrigin reports whether raw is a URL of origin (scheme://host[:port]).
func sameOrigin(raw, origin string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme+"://"+u.Host == origin
}

// headerValue returns a CDP header map's value by name, ignoring case.
func headerValue(h network.Headers, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			s, _ := v.(string)
			return s
		}
	}
	return ""
}

// chromedpLogin runs a browser login in headless Chromium. The browser's only way out is the login's local
// proxy (loopback included, QUIC and non-proxied WebRTC off), its profile lives in a temporary directory that
// is removed afterwards. It keeps the target's cookies and any bearer token the browser sent to the target.
func chromedpLogin(ctx context.Context, req BrowserLoginRequest) (*BrowserLoginResult, error) {
	profile, err := os.MkdirTemp("", "leuchtfeuer-browser-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(profile)
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ProxyServer(req.ProxyURL),
		chromedp.Flag("proxy-bypass-list", "<-loopback>"),
		chromedp.Flag("disable-quic", true),
		chromedp.Flag("force-webrtc-ip-handling-policy", "disable_non_proxied_udp"),
		chromedp.Flag("disable-sync", true),
		chromedp.Flag("disable-dev-shm-usage", false), // the container's /dev/shm is large enough
		chromedp.UserDataDir(profile),
		chromedp.DisableGPU,
		// The DAST container isolates the browser: as a non-root user without user namespaces Chromium's
		// own process isolation cannot start.
		chromedp.NoSandbox,
	)
	if req.Chromium != "" {
		opts = append(opts, chromedp.ExecPath(req.Chromium))
	}
	if req.InsecureTLS {
		opts = append(opts, chromedp.IgnoreCertErrors)
	}
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, opts...)
	defer cancelAlloc()
	bctx, cancelBrowser := chromedp.NewContext(allocCtx)
	defer cancelBrowser()

	var (
		mu      sync.Mutex
		bearer  string
		idToken string
	)
	// Listen starts the browser; fn runs on the browser's reader goroutine and must stay fast.
	err = chromedp.Listen(bctx, func(ev any) {
		e, ok := ev.(*network.EventRequestWillBeSent)
		if !ok || e.Request == nil || !sameOrigin(e.Request.URL, req.TargetOrigin) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if v := headerValue(e.Request.Headers, "Authorization"); len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
			bearer = strings.TrimSpace(v[7:])
		}
		if frag := strings.TrimPrefix(e.Request.URLFragment, "#"); frag != "" {
			if q, err := url.ParseQuery(frag); err == nil {
				if v := q.Get("id_token"); v != "" {
					idToken = v
				}
				if v := q.Get("access_token"); v != "" && bearer == "" {
					bearer = v
				}
			}
		}
	})
	if err != nil {
		return nil, fmt.Errorf("start the browser: %w", err)
	}
	if err := runStep(bctx, chromedp.Navigate(req.StartURL)); err != nil {
		return nil, fmt.Errorf("open the login page: %w", err)
	}
	for i, st := range req.Steps {
		if err := doStep(bctx, req, st); err != nil {
			return nil, fmt.Errorf("step %d (%s): %w", i+1, st.Action, err)
		}
	}
	cookies, err := chromedp.Call(bctx, network.GetCookies, network.GetCookiesParams{URLs: []string{req.StartURL, req.TargetOrigin + "/"}})
	if err != nil {
		return nil, fmt.Errorf("read the cookies: %w", err)
	}
	res := &BrowserLoginResult{}
	seen := map[string]bool{}
	for _, c := range cookies.Cookies {
		if c == nil || seen[c.Name+"\x00"+c.Path] {
			continue
		}
		seen[c.Name+"\x00"+c.Path] = true
		hc := &http.Cookie{Name: c.Name, Value: c.Value, Path: c.Path, Domain: c.Domain, Secure: c.Secure, HttpOnly: c.HTTPOnly}
		switch c.SameSite {
		case network.CookieSameSiteStrict:
			hc.SameSite = http.SameSiteStrictMode
		case network.CookieSameSiteLax:
			hc.SameSite = http.SameSiteLaxMode
		case network.CookieSameSiteNone:
			hc.SameSite = http.SameSiteNoneMode
		default:
		}
		res.Cookies = append(res.Cookies, hc)
		res.LoginCookies = append(res.LoginCookies, hc.String())
	}
	mu.Lock()
	res.Bearer, res.IDToken = bearer, idToken
	mu.Unlock()
	return res, nil
}

// runStep runs browser actions with the step timeout.
func runStep(bctx context.Context, actions ...chromedp.Action[chromedp.Void]) error {
	ctx, cancel := context.WithTimeout(bctx, stepTimeout)
	defer cancel()
	return chromedp.Do(ctx, actions...)
}

func doStep(bctx context.Context, req BrowserLoginRequest, st BrowserStep) error {
	value, err := fillPlaceholders(st.Value, req, time.Now())
	if err != nil {
		return err
	}
	sel := chromedp.CSS(st.Selector)
	switch st.Action {
	case "navigate":
		target := value
		if strings.HasPrefix(target, "/") {
			target = req.TargetOrigin + target
		}
		return runStep(bctx, chromedp.Navigate(target))
	case "fill":
		return runStep(bctx, chromedp.WaitVisible(sel), chromedp.Clear(sel), chromedp.SendKeys(sel, value))
	case "click":
		return runStep(bctx, chromedp.WaitVisible(sel), chromedp.Click(sel))
	case "wait":
		return runStep(bctx, chromedp.WaitVisible(sel))
	case "wait_url":
		return waitURL(bctx, value)
	case "sleep":
		ms, _ := strconv.Atoi(value)
		return runStep(bctx, chromedp.Sleep(time.Duration(ms)*time.Millisecond))
	default:
		return fmt.Errorf("unknown action %q", st.Action)
	}
}

// waitURL waits until the page's location matches a URL glob.
func waitURL(bctx context.Context, glob string) error {
	ctx, cancel := context.WithTimeout(bctx, stepTimeout)
	defer cancel()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		loc, err := chromedp.Run(ctx, chromedp.Location())
		if err == nil {
			if ok, _ := doublestar.Match(glob, strings.SplitN(loc, "#", 2)[0]); ok {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("the page did not reach the expected URL")
		case <-tick.C:
		}
	}
}

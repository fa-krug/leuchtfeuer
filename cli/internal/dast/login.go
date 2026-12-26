package dast

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// An identity is a test user of a run: its login's outcome and the session the run attaches to the
// requests that name it. Nothing of it leaves the run unmasked.
type identity struct {
	name   string
	method string
	ok     bool
	err    string
	// header holds what authenticates a request: Authorization, a custom header or Cookie.
	header       http.Header
	accessToken  string
	idToken      string
	loginCookies []string
}

// apply attaches the identity's session to a request.
func (id *identity) apply(h http.Header) {
	for k, vs := range id.header {
		h[k] = append([]string(nil), vs...)
	}
}

// sessionValues are the identity's session secrets, masked wherever they appear.
func (id *identity) sessionValues() []string {
	out := []string{id.accessToken, id.idToken}
	for _, vs := range id.header {
		for _, v := range vs {
			out = append(out, v)
			if _, cred, ok := strings.Cut(v, " "); ok {
				out = append(out, cred)
			}
			for part := range strings.SplitSeq(v, ";") {
				if _, val, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
					out = append(out, val)
				}
			}
		}
	}
	for _, c := range id.loginCookies {
		if _, rest, ok := strings.Cut(c, "="); ok {
			val, _, _ := strings.Cut(rest, ";")
			out = append(out, val)
		}
	}
	return out
}

// url resolves a path relative to the target's base URL, or an absolute URL that must point at the target's
// own scheme, host and port.
func (t *Run) url(p string) (*url.URL, error) {
	var (
		u   *url.URL
		err error
	)
	if strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//") {
		if !validRelativePath(p) {
			return nil, refuse("the path must start with / and be a URL path")
		}
		u, err = url.Parse(t.origin + t.target.EscapedPath() + p)
	} else {
		if len(p) > 4096 || strings.ContainsAny(p, " \x00\r\n\t\\") {
			return nil, refuse("invalid URL")
		}
		u, err = url.Parse(p)
	}
	if err != nil {
		return nil, refuse("invalid URL")
	}
	if !t.isTarget(u) {
		return nil, refuse("only the target %s may be requested", t.display)
	}
	u.Fragment, u.RawFragment = "", ""
	return u, nil
}

// loginAll logs every identity in once (a failure is reported, not fatal) and adds their session values to
// the run's masker.
func (s *Engine) loginAll(ctx context.Context, t *Run, reqs []IdentitySpec) {
	results := make([]*identity, len(reqs))
	sem := make(chan struct{}, loginParallel)
	var wg sync.WaitGroup
	for i, req := range reqs {
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results[i] = &identity{name: req.Name, method: req.Login.Method, err: "the run ended before the login"}
				return
			}
			defer func() { <-sem }()
			results[i] = s.login(ctx, t, req)
		})
	}
	wg.Wait()
	for _, id := range results {
		t.identities[id.name] = id
		t.names = append(t.names, id.name)
		t.masker.addSecret(id.sessionValues()...)
		if id.ok {
			s.cfg.Logger.Info("identity logged in", "run", t.id, "identity", id.name, "method", id.method)
		} else {
			s.cfg.Logger.Warn("identity login failed", "run", t.id, "identity", id.name, "method", id.method,
				"error", t.masker.String(id.err))
		}
	}
}

// login runs one identity's login and checks its session.
func (s *Engine) login(ctx context.Context, t *Run, req IdentitySpec) *identity {
	l := req.Login
	id := &identity{name: req.Name, method: l.Method, header: http.Header{}}
	timeout := loginTimeout
	if l.Method == "browser" {
		timeout = browserTimeout
	}
	ctx, cancel := context.WithTimeout(withIdentity(ctx, req.Name), timeout)
	defer cancel()
	var (
		err      error
		verified bool // the login itself showed a session (form and browser logins without logged_in_path)
	)
	switch l.Method {
	case "bearer":
		id.header.Set("Authorization", "Bearer "+l.Token)
		id.accessToken = l.Token
		verified = true
	case "header":
		id.header.Set(l.Header, l.Value)
		verified = true
	case "basic":
		id.header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(l.Username+":"+l.Password)))
		verified = true
	case "form":
		verified, err = s.formLogin(ctx, t, id, l)
	case "browser":
		verified, err = s.browserLogin(ctx, t, id, l)
	default:
		err = fmt.Errorf("unknown login method %q", l.Method)
	}
	if err != nil {
		id.err = clip(err.Error(), 300)
		return id
	}
	if t.loggedInPath != "" {
		if err := s.verifySession(ctx, t, id); err != nil {
			id.err = clip(err.Error(), 300)
			return id
		}
		verified = true
	}
	if !verified {
		id.err = "the login set no session cookie"
		return id
	}
	id.ok = true
	return id
}

// verifySession checks that logged_in_path answers 2xx with the identity's session.
func (s *Engine) verifySession(ctx context.Context, t *Run, id *identity) error {
	u, err := t.url(t.loggedInPath)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return errors.New("invalid logged_in_path")
	}
	id.apply(req.Header)
	resp, err := t.client.Do(req)
	if err != nil {
		return fmt.Errorf("logged_in_path: %s", describe(err))
	}
	drain(resp)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("logged_in_path answered %d with the session", resp.StatusCode)
	}
	return nil
}

// drain reads a little of a response's body and closes it, so the connection can be reused.
func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 256<<10))
	_ = resp.Body.Close()
}

// cookieSet collects the cookies a target sets during a login, in the order they were first set.
type cookieSet struct {
	names  []string
	values map[string]string
	raw    []string
}

func (c *cookieSet) add(h http.Header) {
	if c.values == nil {
		c.values = map[string]string{}
	}
	c.raw = append(c.raw, h.Values("Set-Cookie")...)
	now := time.Now()
	for _, ck := range (&http.Response{Header: h}).Cookies() {
		gone := ck.Value == "" || ck.MaxAge < 0 || (!ck.Expires.IsZero() && ck.Expires.Before(now))
		if _, seen := c.values[ck.Name]; !seen && !gone {
			c.names = append(c.names, ck.Name)
		}
		if gone {
			delete(c.values, ck.Name)
			continue
		}
		c.values[ck.Name] = ck.Value
	}
}

// header is the Cookie header of the collected cookies ("" when none is left).
func (c *cookieSet) header() string {
	parts := make([]string, 0, len(c.names))
	for _, n := range c.names {
		if v, ok := c.values[n]; ok {
			parts = append(parts, n+"="+v)
		}
	}
	return strings.Join(parts, "; ")
}

// formLogin posts the login form and follows the target's redirects (same target only) to collect the
// cookies it sets. It reports whether the login itself shows a session: it answered 2xx or 3xx and set a
// cookie.
func (s *Engine) formLogin(ctx context.Context, t *Run, id *identity, l LoginSpec) (bool, error) {
	u, err := t.url(l.URL)
	if err != nil {
		return false, err
	}
	form := url.Values{}
	for k, v := range l.ExtraFields {
		form.Set(k, v)
	}
	form.Set(l.UsernameField, l.Username)
	form.Set(l.PasswordField, l.Password)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return false, errors.New("invalid login url")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := t.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("login: %s", describe(err))
	}
	drain(resp)
	status := resp.StatusCode
	var cookies cookieSet
	cookies.add(resp.Header)
	for hops := 0; resp.StatusCode >= 300 && resp.StatusCode < 400 && hops < maxLoginHops; hops++ {
		next, err := resp.Location()
		if err != nil || !t.isTarget(next) {
			break
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next.String(), nil)
		if err != nil {
			break
		}
		if h := cookies.header(); h != "" {
			req.Header.Set("Cookie", h)
		}
		if resp, err = t.client.Do(req); err != nil {
			break
		}
		drain(resp)
		cookies.add(resp.Header)
	}
	if h := cookies.header(); h != "" {
		id.header.Set("Cookie", h)
	}
	id.loginCookies = cookies.raw
	if status < 200 || status > 399 {
		return false, fmt.Errorf("login answered %d", status)
	}
	return len(cookies.values) > 0, nil
}

// browserLogin runs a recorded browser login through a local proxy that holds the browser to the target rule
// (and public hosts for the identity provider). It keeps the target's cookies and any bearer token the
// browser sent to the target.
func (s *Engine) browserLogin(ctx context.Context, t *Run, id *identity, l LoginSpec) (bool, error) {
	start := l.URL
	if start == "" {
		start = "/"
	}
	u, err := t.url(start)
	if err != nil {
		return false, err
	}
	proxy, err := s.startLocalProxy(ctx, t, proxyBrowser)
	if err != nil {
		return false, err
	}
	defer proxy.close()
	res, err := s.cfg.BrowserLogin(ctx, BrowserLoginRequest{
		StartURL:     u.String(),
		TargetOrigin: t.origin,
		Steps:        l.Steps,
		Username:     l.Username,
		Password:     l.Password,
		TOTPSeed:     l.TOTPSeed,
		ProxyURL:     proxy.url(),
		Chromium:     s.cfg.Chromium,
		InsecureTLS:  t.insecureTLS,
	})
	if err != nil {
		return false, fmt.Errorf("browser login: %w", err)
	}
	var cookies cookieSet
	cookies.values = map[string]string{}
	for _, c := range res.Cookies {
		if c == nil || c.Value == "" {
			continue
		}
		if _, seen := cookies.values[c.Name]; !seen {
			cookies.names = append(cookies.names, c.Name)
		}
		cookies.values[c.Name] = c.Value
	}
	if h := cookies.header(); h != "" {
		id.header.Set("Cookie", h)
	}
	if res.Bearer != "" && headerSafe(res.Bearer) {
		id.header.Set("Authorization", "Bearer "+res.Bearer)
		id.accessToken = res.Bearer
	}
	id.idToken = res.IDToken
	id.loginCookies = res.LoginCookies
	return len(cookies.values) > 0 || res.Bearer != "", nil
}

// loadOpenAPI reads the run's OpenAPI document (sent or fetched from the target) and its path templates.
func (s *Engine) loadOpenAPI(ctx context.Context, t *Run, req *OpenAPISpec) *OpenAPIStatus {
	spec := []byte(req.Content)
	if req.URL != "" {
		var err error
		if spec, err = s.fetchOpenAPI(ctx, t, req.URL); err != nil {
			return &OpenAPIStatus{Error: t.masker.String(clip(err.Error(), 300))}
		}
	}
	t.openapi = spec
	templates, err := s.cfg.OpenAPITemplates(spec, t.basePath)
	if err != nil {
		return &OpenAPIStatus{Error: t.masker.String(clip("the OpenAPI document: "+err.Error(), 300))}
	}
	t.templates = templates
	return &OpenAPIStatus{OK: true, Templates: len(templates)}
}

func (s *Engine) fetchOpenAPI(ctx context.Context, t *Run, raw string) ([]byte, error) {
	u, err := t.url(raw)
	if err != nil {
		return nil, fmt.Errorf("openapi url: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, openAPITimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("invalid openapi url")
	}
	req.Header.Set("Accept", "application/json, application/yaml;q=0.9, */*;q=0.5")
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch the OpenAPI document: %s", describe(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("the OpenAPI document answered %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxOpenAPI+1))
	if err != nil {
		return nil, fmt.Errorf("read the OpenAPI document: %s", describe(err))
	}
	if len(data) > maxOpenAPI {
		return nil, fmt.Errorf("the OpenAPI document is larger than %d bytes", maxOpenAPI)
	}
	return data, nil
}

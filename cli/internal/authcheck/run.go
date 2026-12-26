package authcheck

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/dynamic"
)

// ForeignHost is the unrelated host the open redirect checks ask for. The .invalid top-level domain never
// resolves (RFC 2606), so a vulnerable application sends nobody anywhere.
const ForeignHost = "open-redirect.leuchtfeuer.invalid"

// DefaultPostLogoutParam is the post-logout redirect parameter of OpenID Connect RP-initiated logout.
const DefaultPostLogoutParam = "post_logout_redirect_uri"

const (
	defaultRate  = 5
	maxBodyRead  = 64 << 10
	masked       = "****"
	forgedCode   = "leuchtfeuer-forged-code"
	forgedState  = "leuchtfeuer-forged-state"
	rsaKeyBits   = 2048
	hmacKeyBytes = 32
)

// Run runs every check whose inputs are present. Results are the failed checks (the findings); outcomes list
// every check with its status, so a skipped check is visible in the run.
//
// A check passes when the application refuses: 401 or 403, 400, or a redirect elsewhere than the protected
// resource (to a login page). It fails when the application accepts (2xx, or for the callback checks: the
// response created a session that opens the protected path). Anything else (5xx, 404) is inconclusive and
// the check is skipped with that reason. The token checks send the token alone (no cookies), so the
// identity's other credentials cannot make a refused token look accepted.
//
// The logout check ends a session, so it runs last and on the last identity (give it a dedicated test user
// when there are several). The post-logout redirect check is sent without a session. Run returns an error
// for an unusable configuration and when ctx ends; results and outcomes then hold the checks done so far.
func Run(ctx context.Context, cfg Config) (results []dynamic.Result, outcomes []Outcome, err error) {
	r, err := newRunner(cfg)
	if err != nil {
		return nil, nil, err
	}
	checks := []func(context.Context) error{
		r.jwtChecks,
		r.configTokenChecks,
		r.idTokenCheck,
		r.redirectURICheck,
		r.logoutRedirectCheck,
		r.stateCheck,
		r.nonceCheck,
		r.cookieChecks,
		r.logoutSessionCheck,
	}
	for _, check := range checks {
		if err := ctx.Err(); err != nil {
			return r.results, r.outcomes, fmt.Errorf("authcheck: %w", err)
		}
		if err := check(ctx); err != nil {
			return r.results, r.outcomes, fmt.Errorf("authcheck: %w", err)
		}
	}
	if r.results == nil {
		r.results = []dynamic.Result{}
	}
	return r.results, r.outcomes, nil
}

type runner struct {
	cfg      Config
	base     *url.URL
	client   *http.Client
	idp      *http.Client
	limit    *limiter
	results  []dynamic.Result
	outcomes []Outcome

	protectedDone   bool
	protectedReason string // why the protected path cannot judge a request ("" when it can)
}

func newRunner(cfg Config) (*runner, error) {
	if cfg.Client == nil {
		return nil, errors.New("authcheck: no client")
	}
	base, err := url.Parse(strings.TrimSpace(cfg.BaseURL))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return nil, errors.New("authcheck: the base URL must be an http(s) URL")
	}
	base.Path = strings.TrimRight(base.Path, "/")
	base.RawPath, base.RawQuery, base.Fragment = "", "", ""
	rate := cfg.Rate
	if rate <= 0 {
		rate = defaultRate
	}
	r := &runner{
		cfg:    cfg,
		base:   base,
		client: noRedirects(cfg.Client),
		limit:  &limiter{interval: time.Duration(float64(time.Second) / rate)},
	}
	if cfg.IdPClient != nil {
		r.idp = noRedirects(cfg.IdPClient)
	}
	return r, nil
}

// noRedirects returns a copy of c that never follows a redirect: every check judges the first answer.
func noRedirects(c *http.Client) *http.Client {
	cp := *c
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &cp
}

// ---------------------------------------------------------------- requests

// limiter spaces requests by interval (Run is sequential, so it needs no lock).
type limiter struct {
	interval time.Duration
	next     time.Time
}

func (l *limiter) wait(ctx context.Context) error {
	now := time.Now()
	if d := l.next.Sub(now); d > 0 {
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
		now = time.Now()
	}
	l.next = now.Add(l.interval)
	return nil
}

// reply is what a check needs of a response.
type reply struct {
	status int
	header http.Header
}

func (rp reply) ok() bool { return rp.status >= 200 && rp.status < 300 }

func (rp reply) redirect() bool { return rp.status >= 300 && rp.status < 400 }

// errRequest is a request that got no answer (the reason never names the target's address).
type errRequest struct{ reason string }

func (e *errRequest) Error() string { return e.reason }

func (r *runner) send(ctx context.Context, c *http.Client, method, rawURL string, hdr http.Header, body string) (reply, error) {
	if err := r.limit.wait(ctx); err != nil {
		return reply{}, err
	}
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return reply{}, &errRequest{reason: "the request could not be built"}
	}
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return reply{}, ctx.Err()
		}
		reason := "the request got no answer (connection error)"
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			reason = "the request got no answer (timeout)"
		}
		return reply{}, &errRequest{reason: reason}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodyRead)) // the body is not judged
	return reply{status: resp.StatusCode, header: resp.Header}, nil
}

// target returns the URL of a path on the target (path relative to the base URL, query allowed).
func (r *runner) target(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	u := *r.base
	pathPart, query, _ := strings.Cut(p, "?")
	u.Path = r.base.Path + pathPart
	u.RawQuery = query
	return u.String()
}

// get requests a target path; a request without an answer returns ok=false and records the check as
// skipped. A context error is returned.
func (r *runner) get(ctx context.Context, ruleID, p string, hdr http.Header) (reply, bool, error) {
	return r.request(ctx, ruleID, http.MethodGet, p, hdr, "")
}

func (r *runner) request(ctx context.Context, ruleID, method, p string, hdr http.Header, body string) (reply, bool, error) {
	rp, err := r.send(ctx, r.client, method, r.target(p), hdr, body)
	var re *errRequest
	switch {
	case errors.As(err, &re):
		r.skip(ruleID, re.reason)
		return reply{}, false, nil
	case err != nil:
		return reply{}, false, err
	}
	return rp, true, nil
}

// refused reports whether the application refused a request for the protected path p.
func (r *runner) refused(rp reply, p string) bool {
	switch rp.status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
		return true
	}
	if !rp.redirect() {
		return false
	}
	loc := r.location(rp)
	if loc == nil {
		return false
	}
	want, err := url.Parse(r.target(p))
	if err != nil {
		return true
	}
	return !strings.EqualFold(loc.Host, want.Host) || strings.TrimRight(loc.Path, "/") != strings.TrimRight(want.Path, "/")
}

// location resolves a redirect's Location against the base URL (nil without one).
func (r *runner) location(rp reply) *url.URL {
	loc := strings.TrimSpace(rp.header.Get("Location"))
	if loc == "" {
		return nil
	}
	u, err := r.base.Parse(loc)
	if err != nil {
		return nil
	}
	return u
}

// ---------------------------------------------------------------- outcomes

func (r *runner) pass(ruleID, reason string) {
	r.outcomes = append(r.outcomes, Outcome{RuleID: ruleID, Status: StatusPassed, Reason: reason})
}

func (r *runner) skip(ruleID, reason string) {
	r.outcomes = append(r.outcomes, Outcome{RuleID: ruleID, Status: StatusSkipped, Reason: reason})
}

// finding is what one failed check reports.
type finding struct {
	method, path, param, place, message, evidence string
	request                                       *dynamic.Request
	response                                      *dynamic.Response
}

// Findings of one check on the same request and parameter (e.g. two payloads of one open redirect) are one
// finding with both messages: they share a fingerprint.
func (r *runner) fail(ruleID string, findings ...finding) {
	ru := ruleByID(ruleID)
	reasons := make([]string, 0, len(findings))
	for _, f := range mergeFindings(findings) {
		method := f.method
		if method == "" {
			method = http.MethodGet
		}
		r.results = append(r.results, dynamic.Result{
			RuleID:      ru.id,
			RuleName:    ru.name,
			RuleHelp:    ru.help,
			HelpURI:     ru.helpURI,
			Message:     f.message,
			Severity:    ru.severity,
			CWE:         slices.Clone(ru.cwe),
			Tags:        slices.Clone(ru.tags),
			Method:      method,
			URL:         f.path,
			Parameter:   f.param,
			ParameterIn: f.place,
			Evidence:    f.evidence,
			Request:     f.request,
			Response:    f.response,
		})
		reasons = append(reasons, f.message)
	}
	r.outcomes = append(r.outcomes, Outcome{RuleID: ruleID, Status: StatusFailed, Reason: strings.Join(reasons, "; ")})
}

func mergeFindings(findings []finding) []finding {
	var out []finding
	index := map[string]int{}
	for _, f := range findings {
		key := f.method + "\x00" + f.path + "\x00" + f.place + "\x00" + f.param
		i, ok := index[key]
		if !ok {
			index[key] = len(out)
			out = append(out, f)
			continue
		}
		out[i].message += "; " + f.message
		out[i].evidence += "; " + f.evidence
	}
	return out
}

// summary is the masked response a finding records: the status and the headers that explain it.
func summary(rp reply) *dynamic.Response {
	resp := &dynamic.Response{StatusCode: rp.status}
	for _, h := range []string{"Content-Type", "Location"} {
		if v := rp.header.Get(h); v != "" {
			if h == "Location" {
				v, _, _ = strings.Cut(v, "?") // a query may carry a code or a token
			}
			resp.Headers = append(resp.Headers, dynamic.Header{Name: h, Value: v})
		}
	}
	return resp
}

// ---------------------------------------------------------------- the protected path

// protected checks once that the protected path can judge requests: configured and refusing a request
// without a session. It returns why not, or "".
func (r *runner) protected(ctx context.Context) (string, error) {
	if r.protectedDone {
		return r.protectedReason, nil
	}
	r.protectedDone = true
	p := r.cfg.ProtectedPath
	if p == "" {
		r.protectedReason = "no protected path (logged_in_path) is configured"
		return r.protectedReason, nil
	}
	rp, err := r.send(ctx, r.client, http.MethodGet, r.target(p), nil, "")
	var re *errRequest
	switch {
	case errors.As(err, &re):
		r.protectedReason = "the protected path could not be reached: " + re.reason
		return r.protectedReason, nil
	case err != nil:
		return "", err
	}
	switch {
	case rp.ok():
		r.protectedReason = "the protected path answers " + strconv.Itoa(rp.status) + " without a session, so it cannot tell a refused request"
	case !r.refused(rp, p):
		r.protectedReason = "the protected path answers " + strconv.Itoa(rp.status) + " without a session (neither a refusal nor a redirect to a login)"
	}
	return r.protectedReason, nil
}

func bearer(tok string) http.Header {
	return http.Header{"Authorization": {"Bearer " + tok}}
}

func bearerRequest(p string) *dynamic.Request {
	return &dynamic.Request{
		Method:  http.MethodGet,
		Target:  p,
		Headers: []dynamic.Header{{Name: "Authorization", Value: "Bearer " + masked}},
	}
}

// tokenCheck sends tok alone as bearer token to the protected path: the application must refuse it.
func (r *runner) tokenCheck(ctx context.Context, ruleID, tok, what string) error {
	if why, err := r.protected(ctx); err != nil || why != "" {
		if err == nil {
			r.skip(ruleID, why)
		}
		return err
	}
	p := r.cfg.ProtectedPath
	rp, ok, err := r.get(ctx, ruleID, p, bearer(tok))
	if err != nil || !ok {
		return err
	}
	switch {
	case rp.ok():
		r.fail(ruleID, finding{
			path: p, param: "Authorization", place: "header",
			message:  fmt.Sprintf("GET %s accepted %s (answered %d)", p, what, rp.status),
			evidence: fmt.Sprintf("answered %d to %s", rp.status, what),
			request:  bearerRequest(p),
			response: summary(rp),
		})
	case r.refused(rp, p):
		r.pass(ruleID, fmt.Sprintf("refused %s (answered %d)", what, rp.status))
	default:
		r.skip(ruleID, fmt.Sprintf("inconclusive: answered %d to %s", rp.status, what))
	}
	return nil
}

// ---------------------------------------------------------------- the checks

var jwtRules = []string{RuleAlgNone, RuleSignatureStripped, RuleForeignKeyRS256, RuleForeignKeyHS256}

// jwtChecks forges tokens from the first identity whose access token is a JWT and that the protected path
// accepts with that token alone.
func (r *runner) jwtChecks(ctx context.Context) error {
	skipAll := func(reason string) {
		for _, id := range jwtRules {
			r.skip(id, reason)
		}
	}
	if why, err := r.protected(ctx); err != nil || why != "" {
		if err == nil {
			skipAll(why)
		}
		return err
	}
	var id *Identity
	var tok *token
	for i := range r.cfg.Identities {
		if t, ok := parseJWT(r.cfg.Identities[i].AccessToken); ok {
			id, tok = &r.cfg.Identities[i], t
			break
		}
	}
	if id == nil {
		skipAll("no identity has an access token that is a JWT")
		return nil
	}
	rp, err := r.send(ctx, r.client, http.MethodGet, r.target(r.cfg.ProtectedPath), bearer(id.AccessToken), "")
	var re *errRequest
	switch {
	case errors.As(err, &re):
		skipAll(re.reason)
		return nil
	case err != nil:
		return err
	case !rp.ok():
		skipAll(fmt.Sprintf("the protected path answers %d to %s's own access token alone", rp.status, id.Name))
		return nil
	}
	key, err := rsa.GenerateKey(rand.Reader, rsaKeyBits)
	if err != nil {
		return fmt.Errorf("generate a foreign RSA key: %w", err)
	}
	secret := make([]byte, hmacKeyBytes)
	if _, err := rand.Read(secret); err != nil {
		return fmt.Errorf("generate a foreign HMAC secret: %w", err)
	}
	forged := []struct {
		ruleID, what string
		make         func() (string, error)
	}{
		{RuleAlgNone, "a JWT with alg none", tok.algNone},
		{RuleSignatureStripped, "a JWT without signature", tok.stripped},
		{RuleForeignKeyRS256, "a JWT re-signed with a foreign RSA key (RS256)", func() (string, error) { return tok.signedRS256(key) }},
		{RuleForeignKeyHS256, "a JWT re-signed with a foreign HMAC secret (HS256)", func() (string, error) { return tok.signedHS256(secret) }},
	}
	for _, f := range forged {
		t, err := f.make()
		if err != nil {
			return err
		}
		if err := r.tokenCheck(ctx, f.ruleID, t, f.what+" of "+id.Name); err != nil {
			return err
		}
	}
	return nil
}

// configTokenChecks sends the tokens a team configured: another tenant's, another audience's, an expired one.
func (r *runner) configTokenChecks(ctx context.Context) error {
	checks := []struct{ ruleID, tok, what, missing string }{
		{RuleForeignTenant, r.cfg.ForeignTenantToken, "a token of another tenant", "no token of another tenant (foreign_tenant_token) is configured"},
		{RuleOtherAudience, r.cfg.OtherAudienceToken, "a token for another audience", "no token of a second app registration (other_audience_token) is configured"},
		{RuleExpired, r.cfg.ExpiredToken, "an expired token", "no expired token (expired_token) is configured"},
	}
	for _, c := range checks {
		if strings.TrimSpace(c.tok) == "" {
			r.skip(c.ruleID, c.missing)
			continue
		}
		if c.ruleID == RuleExpired {
			if t, ok := parseJWT(c.tok); ok {
				if exp, has := t.expiry(); has && exp.After(time.Now()) {
					r.skip(c.ruleID, "the configured expired token has not expired yet")
					continue
				}
			}
		}
		if err := r.tokenCheck(ctx, c.ruleID, c.tok, c.what); err != nil {
			return err
		}
	}
	return nil
}

// idTokenCheck sends an identity's ID token as access token.
func (r *runner) idTokenCheck(ctx context.Context) error {
	for _, id := range r.cfg.Identities {
		if id.IDToken == "" {
			continue
		}
		if id.IDToken == id.AccessToken {
			r.skip(RuleIDTokenAsAccess, id.Name+"'s login uses its ID token as access token")
			return nil
		}
		return r.tokenCheck(ctx, RuleIDTokenAsAccess, id.IDToken, id.Name+"'s ID token")
	}
	r.skip(RuleIDTokenAsAccess, "no identity's login saw an ID token")
	return nil
}

// foreign reports whether a redirect goes to ForeignHost (or a host below it).
func foreign(u *url.URL) bool {
	if u == nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == ForeignHost || strings.HasSuffix(h, "."+ForeignHost)
}

// redirectURICheck asks the identity provider to send the application's client to redirect URIs on an
// unrelated host: the provider must refuse them.
func (r *runner) redirectURICheck(ctx context.Context) error {
	switch {
	case r.cfg.AuthorizeURL == "":
		r.skip(RuleRedirectURI, "no authorize URL (authorize_url) is configured")
		return nil
	case r.cfg.ClientID == "":
		r.skip(RuleRedirectURI, "no client id (client_id) is configured")
		return nil
	case r.idp == nil:
		r.skip(RuleRedirectURI, "no client for the identity provider is available")
		return nil
	}
	authz, err := url.Parse(r.cfg.AuthorizeURL)
	if err != nil || (authz.Scheme != "https" && authz.Scheme != "http") || authz.Host == "" {
		r.skip(RuleRedirectURI, "the authorize URL is not an http(s) URL")
		return nil
	}
	candidates := []string{"https://" + ForeignHost + "/callback"}
	if reg, err := url.Parse(r.cfg.RedirectURI); err == nil && reg.Host != "" {
		trick := *reg
		trick.Host = reg.Hostname() + "." + ForeignHost
		trick.RawQuery, trick.Fragment = "", ""
		candidates = append(candidates, trick.String())
	}
	where := r.cfg.RedirectURI
	if where == "" {
		where = r.cfg.CallbackPath
	}
	var found []finding
	answers := []string{}
	for _, cand := range candidates {
		q := authz.Query()
		q.Set("client_id", r.cfg.ClientID)
		q.Set("response_type", "code")
		q.Set("scope", "openid")
		q.Set("redirect_uri", cand)
		q.Set("state", randomHex())
		q.Set("nonce", randomHex())
		u := *authz
		u.RawQuery = q.Encode()
		rp, err := r.send(ctx, r.idp, http.MethodGet, u.String(), nil, "")
		var re *errRequest
		switch {
		case errors.As(err, &re):
			r.skip(RuleRedirectURI, "the identity provider: "+re.reason)
			return nil
		case err != nil:
			return err
		}
		answers = append(answers, strconv.Itoa(rp.status))
		if !rp.redirect() {
			continue
		}
		loc, err := u.Parse(strings.TrimSpace(rp.header.Get("Location")))
		if err != nil || !foreign(loc) {
			continue
		}
		found = append(found, finding{
			path: where, param: "redirect_uri", place: "query",
			message:  "the identity provider redirected the client " + r.cfg.ClientID + " to the unregistered redirect_uri " + cand,
			evidence: fmt.Sprintf("answered %d with Location %s", rp.status, cand),
			response: summary(rp),
		})
	}
	if len(found) > 0 {
		r.fail(RuleRedirectURI, found...)
		return nil
	}
	r.pass(RuleRedirectURI, "the identity provider did not redirect to an unregistered redirect_uri (answered "+strings.Join(answers, ", ")+")")
	return nil
}

// logoutRedirectCheck asks the application's logout to redirect to an external URL (without a session).
func (r *runner) logoutRedirectCheck(ctx context.Context) error {
	if r.cfg.PostLogoutPath == "" {
		r.skip(RuleLogoutRedirect, "no post-logout path (post_logout_path) is configured")
		return nil
	}
	param := r.cfg.PostLogoutParam
	if param == "" {
		param = DefaultPostLogoutParam
	}
	var found []finding
	statuses := []int{}
	for _, dest := range []string{"https://" + ForeignHost + "/after-logout", "//" + ForeignHost + "/after-logout"} {
		p := withQuery(r.cfg.PostLogoutPath, param, dest)
		rp, ok, err := r.get(ctx, RuleLogoutRedirect, p, nil)
		if err != nil || !ok {
			return err
		}
		statuses = append(statuses, rp.status)
		if rp.redirect() && foreign(r.location(rp)) {
			found = append(found, finding{
				path: r.cfg.PostLogoutPath, param: param, place: "query",
				message:  fmt.Sprintf("GET %s redirected to the external URL %s given in %s", r.cfg.PostLogoutPath, dest, param),
				evidence: fmt.Sprintf("answered %d with Location %s", rp.status, dest),
				request:  &dynamic.Request{Method: http.MethodGet, Target: p},
				response: summary(rp),
			})
		}
	}
	switch {
	case len(found) > 0:
		r.fail(RuleLogoutRedirect, found...)
	case !slices.ContainsFunc(statuses, func(s int) bool { return s != http.StatusNotFound }):
		r.skip(RuleLogoutRedirect, "the post-logout path answered 404")
	default:
		r.pass(RuleLogoutRedirect, "the logout did not redirect to an external URL")
	}
	return nil
}

func withQuery(p, name, value string) string {
	sep := "?"
	if strings.Contains(p, "?") {
		sep = "&"
	}
	return p + sep + url.QueryEscape(name) + "=" + url.QueryEscape(value)
}

// callbackVerdict judges callback requests that must not create a session.
type callbackVerdict struct {
	established  []finding
	serverErrors []int // 5xx statuses
}

// session reports whether a response created a session: it set cookies that open the protected path.
func (r *runner) session(ctx context.Context, ruleID string, rp reply) (bool, bool, error) {
	cookies := (&http.Response{Header: rp.header}).Cookies()
	if len(cookies) == 0 {
		return false, true, nil
	}
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		if c.Value != "" && c.MaxAge >= 0 {
			parts = append(parts, c.Name+"="+c.Value)
		}
	}
	if len(parts) == 0 {
		return false, true, nil
	}
	check, ok, err := r.get(ctx, ruleID, r.cfg.ProtectedPath, http.Header{"Cookie": {strings.Join(parts, "; ")}})
	if err != nil || !ok {
		return false, false, err
	}
	return check.ok(), true, nil
}

// callbackCheck sends forged callback requests (anonymously, without the login's state cookie). It needs
// the protected path to tell whether a response created a session.
func (r *runner) callbackCheck(ctx context.Context, ruleID string, reqs []callbackRequest) error {
	if why, err := r.protected(ctx); err != nil || why != "" {
		if err == nil {
			r.skip(ruleID, "needs the protected path to tell whether the callback created a session: "+why)
		}
		return err
	}
	var v callbackVerdict
	for _, cr := range reqs {
		rp, ok, err := r.request(ctx, ruleID, cr.method, cr.path, cr.header, cr.body)
		if err != nil || !ok {
			return err
		}
		if rp.status >= 500 {
			v.serverErrors = append(v.serverErrors, rp.status)
			continue
		}
		created, ok, err := r.session(ctx, ruleID, rp)
		if err != nil || !ok {
			return err
		}
		if created {
			v.established = append(v.established, finding{
				method: cr.method, path: r.cfg.CallbackPath, param: cr.param, place: cr.place,
				message:  fmt.Sprintf("%s %s with %s created a session (answered %d)", cr.method, r.cfg.CallbackPath, cr.what, rp.status),
				evidence: fmt.Sprintf("answered %d and set cookies that open %s", rp.status, r.cfg.ProtectedPath),
				request:  cr.masked,
				response: summary(rp),
			})
		}
	}
	switch {
	case len(v.established) > 0:
		r.fail(ruleID, v.established...)
	case len(v.serverErrors) > 0:
		r.skip(ruleID, fmt.Sprintf("inconclusive: the callback answered %d (it may have tried to redeem the forged response)", v.serverErrors[0]))
	default:
		r.pass(ruleID, "the callback refused the forged response")
	}
	return nil
}

type callbackRequest struct {
	method, path, body, what, param, place string
	header                                 http.Header
	masked                                 *dynamic.Request
}

// stateCheck sends the callback a code with a forged state and a code without state.
func (r *runner) stateCheck(ctx context.Context) error {
	if r.cfg.CallbackPath == "" {
		r.skip(RuleState, "no callback path (callback_path) is configured")
		return nil
	}
	forgedPath := withQuery(withQuery(r.cfg.CallbackPath, "code", forgedCode), "state", forgedState)
	noStatePath := withQuery(r.cfg.CallbackPath, "code", forgedCode)
	return r.callbackCheck(ctx, RuleState, []callbackRequest{
		{method: http.MethodGet, path: forgedPath, what: "a forged state", param: "state", place: "query",
			masked: &dynamic.Request{Method: http.MethodGet, Target: forgedPath}},
		{method: http.MethodGet, path: noStatePath, what: "a code without state", param: "state", place: "query",
			masked: &dynamic.Request{Method: http.MethodGet, Target: noStatePath}},
	})
}

// nonceCheck replays an identity's ID token to the callback (form post) outside of its login.
func (r *runner) nonceCheck(ctx context.Context) error {
	if r.cfg.CallbackPath == "" {
		r.skip(RuleNonce, "no callback path (callback_path) is configured")
		return nil
	}
	idx := slices.IndexFunc(r.cfg.Identities, func(id Identity) bool { return id.IDToken != "" })
	if idx < 0 {
		r.skip(RuleNonce, "no identity's login saw an ID token")
		return nil
	}
	form := url.Values{"id_token": {r.cfg.Identities[idx].IDToken}, "state": {forgedState}}
	return r.callbackCheck(ctx, RuleNonce, []callbackRequest{{
		method: http.MethodPost, path: r.cfg.CallbackPath, body: form.Encode(),
		what: "a replayed ID token of " + r.cfg.Identities[idx].Name, param: "id_token", place: "body",
		header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		masked: &dynamic.Request{
			Method: http.MethodPost, Target: r.cfg.CallbackPath,
			Headers: []dynamic.Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}},
			Body:    "id_token=" + masked + "&state=" + forgedState,
		},
	}})
}

// sessionCookieWords mark a cookie as part of the session; CSRF cookies are meant to be read by scripts.
var sessionCookieWords = []string{"sess", "sid", "auth", "token", "jwt", "login", "identity", "remember", ".aspnetcore.cookies"}

func sessionCookie(name string) bool {
	n := strings.ToLower(name)
	return !csrfCookie(n) && slices.ContainsFunc(sessionCookieWords, func(w string) bool { return strings.Contains(n, w) })
}

func csrfCookie(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "csrf") || strings.Contains(n, "xsrf")
}

// cookieChecks judges the attributes of the cookies the logins set: the session-like ones (by name), or
// all of them but CSRF cookies (meant to be read by scripts) when none looks like a session cookie.
func (r *runner) cookieChecks(context.Context) error {
	seen := map[string]bool{}
	var all []*http.Cookie
	now := time.Now()
	for _, id := range r.cfg.Identities {
		for _, line := range id.LoginCookies {
			c, err := http.ParseSetCookie(line)
			if err != nil || seen[c.Name] || c.Value == "" || c.MaxAge < 0 || !c.Expires.IsZero() && c.Expires.Before(now) {
				continue
			}
			seen[c.Name] = true
			all = append(all, c)
		}
	}
	cookieRules := []string{RuleCookieSecure, RuleCookieHTTPOnly, RuleCookieSameSite}
	if len(all) == 0 {
		for _, id := range cookieRules {
			r.skip(id, "no login set a cookie")
		}
		return nil
	}
	slices.SortFunc(all, func(a, b *http.Cookie) int { return strings.Compare(a.Name, b.Name) })
	candidates := slices.DeleteFunc(slices.Clone(all), func(c *http.Cookie) bool { return !sessionCookie(c.Name) })
	if len(candidates) == 0 {
		candidates = slices.DeleteFunc(slices.Clone(all), func(c *http.Cookie) bool { return csrfCookie(c.Name) })
	}
	if len(candidates) == 0 {
		for _, id := range cookieRules {
			r.skip(id, "the logins set only CSRF cookies")
		}
		return nil
	}
	checks := []struct {
		ruleID, attr string
		missing      func(*http.Cookie) bool
	}{
		{RuleCookieSecure, "Secure", func(c *http.Cookie) bool { return !c.Secure }},
		{RuleCookieHTTPOnly, "HttpOnly", func(c *http.Cookie) bool { return !c.HttpOnly }},
		{RuleCookieSameSite, "SameSite", func(c *http.Cookie) bool {
			return c.SameSite != http.SameSiteLaxMode && c.SameSite != http.SameSiteStrictMode && c.SameSite != http.SameSiteNoneMode
		}},
	}
	for _, chk := range checks {
		if chk.ruleID == RuleCookieSecure && r.base.Scheme != "https" {
			r.skip(chk.ruleID, "the target is not served over https")
			continue
		}
		var found []finding
		for _, c := range candidates {
			if !chk.missing(c) {
				continue
			}
			found = append(found, finding{
				path: "/", param: c.Name, place: "cookie",
				message:  fmt.Sprintf("the login sets the cookie %s without %s", c.Name, chk.attr),
				evidence: "Set-Cookie: " + cookieAttributes(c),
			})
		}
		if len(found) > 0 {
			r.fail(chk.ruleID, found...)
			continue
		}
		r.pass(chk.ruleID, "every session cookie has "+chk.attr)
	}
	return nil
}

// cookieAttributes renders a Set-Cookie header without the cookie's value.
func cookieAttributes(c *http.Cookie) string {
	parts := []string{c.Name + "=" + masked}
	if c.Path != "" {
		parts = append(parts, "Path="+c.Path)
	}
	if c.Domain != "" {
		parts = append(parts, "Domain="+c.Domain)
	}
	if c.Secure {
		parts = append(parts, "Secure")
	}
	if c.HttpOnly {
		parts = append(parts, "HttpOnly")
	}
	switch c.SameSite {
	case http.SameSiteLaxMode:
		parts = append(parts, "SameSite=Lax")
	case http.SameSiteStrictMode:
		parts = append(parts, "SameSite=Strict")
	case http.SameSiteNoneMode:
		parts = append(parts, "SameSite=None")
	}
	return strings.Join(parts, "; ")
}

// logoutSessionCheck logs the last identity out and sends its old session to the protected path again.
func (r *runner) logoutSessionCheck(ctx context.Context) error {
	if len(r.cfg.Identities) == 0 {
		r.skip(RuleLogoutSession, "no identity is logged in")
		return nil
	}
	id := r.cfg.Identities[len(r.cfg.Identities)-1]
	if id.LogoutPath == "" {
		r.skip(RuleLogoutSession, "no logout path (logout_path) is configured")
		return nil
	}
	if why, err := r.protected(ctx); err != nil || why != "" {
		if err == nil {
			r.skip(RuleLogoutSession, why)
		}
		return err
	}
	p := r.cfg.ProtectedPath
	before, ok, err := r.get(ctx, RuleLogoutSession, p, id.Header)
	if err != nil || !ok {
		return err
	}
	if !before.ok() {
		r.skip(RuleLogoutSession, fmt.Sprintf("the protected path answers %d to %s's session", before.status, id.Name))
		return nil
	}
	out, ok, err := r.get(ctx, RuleLogoutSession, id.LogoutPath, id.Header)
	if err != nil || !ok {
		return err
	}
	if out.status == http.StatusMethodNotAllowed {
		hdr := id.Header.Clone()
		if hdr == nil {
			hdr = http.Header{}
		}
		hdr.Set("Content-Type", "application/x-www-form-urlencoded")
		if _, ok, err := r.request(ctx, RuleLogoutSession, http.MethodPost, id.LogoutPath, hdr, ""); err != nil || !ok {
			return err
		}
	}
	after, ok, err := r.get(ctx, RuleLogoutSession, p, id.Header)
	if err != nil || !ok {
		return err
	}
	switch {
	case after.ok():
		r.fail(RuleLogoutSession, finding{
			path: p,
			message: fmt.Sprintf("after %s logged out at %s, its old session still opened GET %s (answered %d)",
				id.Name, id.LogoutPath, p, after.status),
			evidence: fmt.Sprintf("answered %d before and %d after logout", before.status, after.status),
			request:  &dynamic.Request{Method: http.MethodGet, Target: p, Headers: maskedHeaders(id.Header)},
			response: summary(after),
		})
	case r.refused(after, p):
		r.pass(RuleLogoutSession, fmt.Sprintf("the old session was refused after logout (answered %d)", after.status))
	default:
		r.skip(RuleLogoutSession, fmt.Sprintf("inconclusive: the old session got %d after logout", after.status))
	}
	return nil
}

// maskedHeaders lists the names of a session's headers with masked values.
func maskedHeaders(h http.Header) []dynamic.Header {
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	slices.Sort(names)
	out := make([]dynamic.Header, 0, len(names))
	for _, n := range names {
		out = append(out, dynamic.Header{Name: n, Value: masked})
	}
	return out
}

func randomHex() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error (Go 1.24+)
	return hex.EncodeToString(b)
}

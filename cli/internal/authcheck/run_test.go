package authcheck

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/dynamic"
	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
)

const (
	appAudience  = "api://app"
	clientID     = "client-1"
	tenant       = "tenant-a"
	aliceSession = "alice-session-value-0123456789"
	bobSession   = "bob-session-value-9876543210"
)

var (
	idpKeyOnce sync.Once
	idpKey     *rsa.PrivateKey
)

// testIdPKey is the identity provider's signing key (generated once: RSA key generation is slow).
func testIdPKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	idpKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		idpKey = k
	})
	return idpKey
}

// issue signs claims like the identity provider (RS256, kid k1).
func issue(t *testing.T, claims map[string]any) string {
	t.Helper()
	h := b64.EncodeToString([]byte(`{"alg":"RS256","kid":"k1","typ":"JWT"}`))
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := h + "." + b64.EncodeToString(c)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, testIdPKey(t), crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64.EncodeToString(sig)
}

type tokens struct {
	access, id, foreignTenant, otherAudience, expired string
}

func testTokens(t *testing.T) tokens {
	t.Helper()
	exp := float64(time.Now().Add(time.Hour).Unix())
	return tokens{
		access:        issue(t, map[string]any{"sub": "alice", "aud": appAudience, "tid": tenant, "exp": exp}),
		id:            issue(t, map[string]any{"sub": "alice", "aud": clientID, "tid": tenant, "exp": exp, "nonce": "n-1"}),
		foreignTenant: issue(t, map[string]any{"sub": "mallory", "aud": appAudience, "tid": "tenant-b", "exp": exp}),
		otherAudience: issue(t, map[string]any{"sub": "alice", "aud": "api://other", "tid": tenant, "exp": exp}),
		expired:       issue(t, map[string]any{"sub": "alice", "aud": appAudience, "tid": tenant, "exp": float64(time.Now().Add(-time.Hour).Unix())}),
	}
}

// app simulates a staging target below /app. broken turns every protection off.
type app struct {
	broken bool
	pub    *rsa.PublicKey

	mu       sync.Mutex
	sessions map[string]string
	requests []time.Time
	next     int
}

func newApp(t *testing.T, broken bool) *app {
	t.Helper()
	return &app{
		broken:   broken,
		pub:      &testIdPKey(t).PublicKey,
		sessions: map[string]string{aliceSession: "alice", bobSession: "bob"},
	}
}

// valid verifies a bearer token like a correct resource server.
func (a *app) valid(tok string) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	t, ok := parseJWT(tok)
	if !ok {
		return false
	}
	if a.broken {
		return true // decodes without verifying anything
	}
	if t.header["alg"] != "RS256" {
		return false
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(a.pub, crypto.SHA256, sum[:], sig) != nil {
		return false
	}
	exp, _ := t.expiry()
	return t.claims["aud"] == appAudience && t.claims["tid"] == tenant && exp.After(time.Now())
}

func (a *app) session(r *http.Request) bool {
	c, err := r.Cookie("session")
	if err != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.sessions[c.Value]
	return ok
}

func (a *app) newSession(w http.ResponseWriter) {
	a.mu.Lock()
	a.next++
	v := "created-" + strings.Repeat("x", a.next)
	a.sessions[v] = "someone"
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "session", Value: v, Path: "/"})
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.requests = append(a.requests, time.Now())
	a.mu.Unlock()
	switch r.URL.Path {
	case "/app/api/me":
		authz := r.Header.Get("Authorization")
		if tok, ok := strings.CutPrefix(authz, "Bearer "); ok && a.valid(tok) || authz == "" && a.session(r) {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	case "/app/logout":
		if c, err := r.Cookie("session"); err == nil && !a.broken {
			a.mu.Lock()
			delete(a.sessions, c.Value)
			a.mu.Unlock()
		}
		dest := r.URL.Query().Get(DefaultPostLogoutParam)
		if !a.broken && (!strings.HasPrefix(dest, "/") || strings.HasPrefix(dest, "//")) {
			dest = "/app/"
		}
		if dest == "" {
			dest = "/app/"
		}
		http.Redirect(w, r, dest, http.StatusFound)
	case "/app/callback":
		_ = r.ParseForm()
		state, err := r.Cookie("oidc_state")
		if !a.broken && (err != nil || state.Value != r.Form.Get("state")) {
			http.Error(w, "state mismatch", http.StatusBadRequest)
			return
		}
		a.newSession(w)
		http.Redirect(w, r, "/app/", http.StatusFound)
	case "/app/login":
		http.Redirect(w, r, "/app/", http.StatusFound)
	default:
		http.NotFound(w, r)
	}
}

// idp simulates the identity provider's authorize endpoint.
func idp(broken bool, registered string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ru := r.URL.Query().Get("redirect_uri")
		if r.URL.Path != "/oauth2/authorize" || r.URL.Query().Get("client_id") != clientID {
			http.Error(w, "unknown client", http.StatusBadRequest)
			return
		}
		if !broken && ru != registered {
			http.Error(w, "AADSTS50011: The redirect URI "+ru+" does not match", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, ru+"?code=c&state="+url.QueryEscape(r.URL.Query().Get("state")), http.StatusFound)
	})
}

type env struct {
	app    *app
	cfg    Config
	tokens tokens
}

func newEnv(t *testing.T, broken bool) *env {
	t.Helper()
	a := newApp(t, broken)
	srv := httptest.NewTLSServer(a)
	t.Cleanup(srv.Close)
	base := srv.URL + "/app"
	idpSrv := httptest.NewTLSServer(idp(broken, base+"/callback"))
	t.Cleanup(idpSrv.Close)
	tk := testTokens(t)
	flags := "; Path=/; Secure; HttpOnly; SameSite=Lax"
	if broken {
		flags = "; Path=/"
	}
	cfg := Config{
		BaseURL:       base,
		Client:        srv.Client(),
		ProtectedPath: "/api/me",
		Identities: []Identity{
			{
				Name:         "alice",
				Header:       http.Header{"Authorization": {"Bearer " + tk.access}},
				AccessToken:  tk.access,
				IDToken:      tk.id,
				LoginCookies: []string{"session=" + aliceSession + flags, "XSRF-TOKEN=abc; Path=/; Secure; SameSite=Strict"},
			},
			{
				Name:         "bob",
				Header:       http.Header{"Cookie": {"session=" + bobSession}},
				LoginCookies: []string{"session=" + bobSession + flags},
				LogoutPath:   "/logout",
			},
		},
		ForeignTenantToken: tk.foreignTenant,
		OtherAudienceToken: tk.otherAudience,
		ExpiredToken:       tk.expired,
		AuthorizeURL:       idpSrv.URL + "/oauth2/authorize",
		RedirectURI:        base + "/callback",
		ClientID:           clientID,
		PostLogoutPath:     "/logout",
		CallbackPath:       "/callback",
		Rate:               1000,
		IdPClient:          idpSrv.Client(),
	}
	return &env{app: a, cfg: cfg, tokens: tk}
}

func statuses(outcomes []Outcome) map[string]Outcome {
	m := map[string]Outcome{}
	for _, o := range outcomes {
		m[o.RuleID] = o
	}
	return m
}

func checkEveryRuleOnce(t *testing.T, outcomes []Outcome) {
	t.Helper()
	got := make([]string, len(outcomes))
	for i, o := range outcomes {
		got[i] = o.RuleID
	}
	if !slices.Equal(got, RuleIDs()) {
		t.Fatalf("outcomes %v, want one per rule in order %v", got, RuleIDs())
	}
}

func TestRunCorrectApp(t *testing.T) {
	t.Parallel()
	e := newEnv(t, false)
	results, outcomes, err := Run(t.Context(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	checkEveryRuleOnce(t, outcomes)
	for _, o := range outcomes {
		if o.Status != StatusPassed {
			t.Errorf("%s: %s (%s), want passed", o.RuleID, o.Status, o.Reason)
		}
	}
	if len(results) != 0 || results == nil {
		t.Fatalf("a correct app has no findings: %+v", results)
	}
}

func TestRunBrokenApp(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true)
	results, outcomes, err := Run(t.Context(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	checkEveryRuleOnce(t, outcomes)
	for _, o := range outcomes {
		if o.Status != StatusFailed {
			t.Errorf("%s: %s (%s), want failed", o.RuleID, o.Status, o.Reason)
		}
	}
	byRule := map[string][]dynamic.Result{}
	for _, r := range results {
		byRule[r.RuleID] = append(byRule[r.RuleID], r)
	}
	for _, id := range RuleIDs() {
		if len(byRule[id]) == 0 {
			t.Errorf("no finding for %s", id)
		}
	}
	// Several payloads of one check on one request and parameter are one finding naming each.
	for _, id := range []string{RuleRedirectURI, RuleLogoutRedirect, RuleState} {
		if rs := byRule[id]; len(rs) != 1 || strings.Count(rs[0].Message, "; ") != 1 {
			t.Errorf("%s: %+v, want one finding naming both payloads", id, rs)
		}
	}
	// Cookie findings: the session cookie only (the CSRF cookie is not a session cookie).
	for _, id := range []string{RuleCookieSecure, RuleCookieHTTPOnly, RuleCookieSameSite} {
		if rs := byRule[id]; len(rs) != 1 || rs[0].Parameter != "session" || rs[0].ParameterIn != "cookie" {
			t.Errorf("%s: %+v", id, rs)
		}
	}
	alg := byRule[RuleAlgNone][0]
	if alg.Method != "GET" || alg.URL != "/api/me" || alg.Parameter != "Authorization" || alg.ParameterIn != "header" ||
		alg.Severity != "critical" || !slices.Contains(alg.Tags, "WSTG-SESS-10") || alg.Request.Headers[0].Value != "Bearer ****" {
		t.Errorf("alg none finding: %+v", alg)
	}
	// No credential, session or forged token leaves the checks.
	b, err := json.Marshal(results)
	if err != nil {
		t.Fatal(err)
	}
	payload := strings.Split(e.tokens.access, ".")[1]
	idPayload := strings.Split(e.tokens.id, ".")[1]
	for _, secret := range []string{payload, idPayload, aliceSession, bobSession, "created-"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("results contain %q", secret)
		}
	}
	// The findings build into a normalized run with one fingerprint each.
	l, err := dynamic.Build(results, dynamic.Options{Tool: Tool, Category: dynamic.CategoryDAST, BaseURL: e.cfg.BaseURL})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range l.Runs[0].Results {
		seen[r.PartialFingerprints[normalize.FingerprintKey]] = true
	}
	if len(seen) != len(results) {
		t.Fatalf("%d fingerprints for %d findings", len(seen), len(results))
	}
	for _, rule := range l.Runs[0].Tool.Driver.Rules {
		tags, _ := rule.Properties["tags"].([]string)
		if !slices.ContainsFunc(tags, func(s string) bool { return strings.HasPrefix(s, "WSTG-") }) ||
			!slices.ContainsFunc(tags, func(s string) bool { return strings.HasPrefix(s, "CWE-") }) {
			t.Errorf("rule %s lacks its WSTG or CWE tag: %v", rule.ID, tags)
		}
	}
}

func TestRunSkipsWithoutInputs(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(newApp(t, false))
	t.Cleanup(srv.Close)
	results, outcomes, err := Run(t.Context(), Config{BaseURL: srv.URL + "/app", Client: srv.Client(), Rate: 1000})
	if err != nil {
		t.Fatal(err)
	}
	checkEveryRuleOnce(t, outcomes)
	for _, o := range outcomes {
		if o.Status != StatusSkipped || o.Reason == "" {
			t.Errorf("%s: %s (%q), want skipped with a reason", o.RuleID, o.Status, o.Reason)
		}
	}
	if len(results) != 0 {
		t.Fatalf("findings without inputs: %+v", results)
	}
}

func TestRunSkipsWhenTheProtectedPathCannotJudge(t *testing.T) {
	t.Parallel()
	e := newEnv(t, false)
	e.cfg.ProtectedPath = "/missing"
	_, outcomes, err := Run(t.Context(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	st := statuses(outcomes)
	for _, id := range []string{RuleAlgNone, RuleForeignTenant, RuleIDTokenAsAccess, RuleState, RuleNonce, RuleLogoutSession} {
		if st[id].Status != StatusSkipped || !strings.Contains(st[id].Reason, "404") {
			t.Errorf("%s: %+v, want skipped because the protected path answers 404", id, st[id])
		}
	}
	// Checks that do not need the protected path still run.
	for _, id := range []string{RuleRedirectURI, RuleLogoutRedirect, RuleCookieSecure} {
		if st[id].Status != StatusPassed {
			t.Errorf("%s: %+v, want passed", id, st[id])
		}
	}
}

func TestRunWithoutIdPClientSkipsTheAuthorizeCheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true)
	e.cfg.IdPClient = nil
	_, outcomes, err := Run(t.Context(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if o := statuses(outcomes)[RuleRedirectURI]; o.Status != StatusSkipped {
		t.Fatalf("redirect_uri check without an IdP client: %+v", o)
	}
}

func TestRunSkipsAnExpiredTokenThatIsValid(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true)
	e.cfg.ExpiredToken = e.tokens.access
	_, outcomes, err := Run(t.Context(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if o := statuses(outcomes)[RuleExpired]; o.Status != StatusSkipped || !strings.Contains(o.Reason, "not expired") {
		t.Fatalf("expired check with a valid token: %+v", o)
	}
}

// recorder notes when each request leaves the client.
type recorder struct {
	next  http.RoundTripper
	mu    sync.Mutex
	times []time.Time
}

func (rec *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	rec.mu.Lock()
	rec.times = append(rec.times, time.Now())
	rec.mu.Unlock()
	return rec.next.RoundTrip(req)
}

func TestRunHonorsTheRate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, false)
	const rate = 20.0
	e.cfg.Rate = rate
	e.cfg.IdPClient = nil
	rec := &recorder{next: e.cfg.Client.Transport}
	client := *e.cfg.Client
	client.Transport = rec
	e.cfg.Client = &client
	if _, _, err := Run(t.Context(), e.cfg); err != nil {
		t.Fatal(err)
	}
	if len(rec.times) < 10 {
		t.Fatalf("only %d requests", len(rec.times))
	}
	interval := time.Duration(float64(time.Second) / rate)
	for i := 1; i < len(rec.times); i++ {
		if gap := rec.times[i].Sub(rec.times[i-1]); gap < interval*9/10 {
			t.Fatalf("requests %d and %d only %v apart, want at least %v", i-1, i, gap, interval)
		}
	}
}

func TestRunStopsWhenTheContextEnds(t *testing.T) {
	t.Parallel()
	e := newEnv(t, false)
	e.cfg.Rate = 2
	ctx, cancel := context.WithTimeout(t.Context(), 700*time.Millisecond)
	defer cancel()
	_, _, err := Run(ctx, e.cfg)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error %v, want the context's", err)
	}
}

func TestRunRefusesAnUnusableConfig(t *testing.T) {
	t.Parallel()
	if _, _, err := Run(t.Context(), Config{BaseURL: "https://h.example"}); err == nil {
		t.Fatal("a config without client must fail")
	}
	if _, _, err := Run(t.Context(), Config{BaseURL: "ftp://h.example", Client: http.DefaultClient}); err == nil {
		t.Fatal("a non-http base URL must fail")
	}
}

func TestRefused(t *testing.T) {
	t.Parallel()
	r, err := newRunner(Config{BaseURL: "https://h.example/app", Client: http.DefaultClient})
	if err != nil {
		t.Fatal(err)
	}
	loc := func(l string) http.Header { return http.Header{"Location": {l}} }
	tests := []struct {
		name   string
		status int
		header http.Header
		want   bool
	}{
		{name: "401", status: 401, want: true},
		{name: "403", status: 403, want: true},
		{name: "400", status: 400, want: true},
		{name: "redirect to login", status: 302, header: loc("/app/login?next=/app/api/me"), want: true},
		{name: "redirect to the identity provider", status: 302, header: loc("https://login.example/authorize"), want: true},
		{name: "redirect to the resource itself", status: 301, header: loc("/app/api/me/"), want: false},
		{name: "redirect without location", status: 302, want: false},
		{name: "200", status: 200, want: false},
		{name: "500", status: 500, want: false},
		{name: "404", status: 404, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := tt.header
			if h == nil {
				h = http.Header{}
			}
			if got := r.refused(reply{status: tt.status, header: h}, "/api/me"); got != tt.want {
				t.Errorf("refused(%d %v) = %v, want %v", tt.status, h, got, tt.want)
			}
		})
	}
}

func TestSessionCookie(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"session": true, "JSESSIONID": true, "connect.sid": true, ".AspNetCore.Cookies": true, "auth_token": true,
		"XSRF-TOKEN": false, "csrftoken": false, "theme": false, "lang": false,
	} {
		if got := sessionCookie(name); got != want {
			t.Errorf("sessionCookie(%q) = %v, want %v", name, got, want)
		}
	}
}

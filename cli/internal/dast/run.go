package dast

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/fa-krug/leuchtfeuer/cli/internal/netguard"
)

// Limits of a run.
const (
	maxIdentities  = 20
	maxLogEntries  = 500
	maxLogField    = 300
	maxCredential  = 16 << 10
	maxOpenAPI     = 8 << 20
	defaultRate    = 10
	maxRate        = 200
	loginParallel  = 4
	loginTimeout   = 30 * time.Second
	browserTimeout = 2 * time.Minute
	openAPITimeout = 30 * time.Second
	maxLoginHops   = 5
)

// Modes of a run.
const (
	modePassive = "passive"
	modeActive  = "active"
)

var identityNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$`)

// A Run is one test run's access to its target. Its credentials and sessions live only here, in memory.
type Run struct {
	engine     *Engine
	id         string // a random id for logs
	target     *url.URL
	origin     string // scheme://host[:port] as the URL shows it
	authority  string // host:port, the dial and CONNECT key
	hostname   string
	port       string
	display    string // host, with the port only when it is not the scheme's default
	basePath   string // "" or "/app": the target's path without a trailing slash
	allow      *netguard.Allowlist
	production bool
	modes      map[string]bool
	scope      pathScope
	rate       float64
	limiter    *bucket

	insecureTLS  bool
	loggedInPath string
	logoutPath   string
	authChecks   AuthChecks
	openapi      []byte
	templates    []string

	identities map[string]*identity
	names      []string // identity names in request order
	masker     *masker
	transport  *http.Transport
	client     *http.Client // the guarded client: target only, no redirects followed, rate limited, logged

	expires time.Time
	// ctx ends when the run is closed or expires; its scans, proxies and tunnels end with it.
	ctx    context.Context
	cancel context.CancelFunc

	mu         sync.Mutex
	log        []LogEntry // ring buffer of the last maxLogEntries requests
	next       int
	zapRunning bool
	local      *localProxy // the scanners' proxy, started with the first scan
	closed     bool
}

// LogEntry is one request a run sent to its target or identity provider (path and note masked).
type LogEntry struct {
	At       time.Time `json:"at"`
	Method   string    `json:"method"`
	Path     string    `json:"path"`
	Status   int       `json:"status"`
	Identity string    `json:"identity"`
	Note     string    `json:"note"`
}

// Close ends the run: its scans are cancelled (their processes killed), its proxies and connections end. It
// returns the run's request log, oldest first.
func (t *Run) Close() []LogEntry {
	t.mu.Lock()
	t.closed = true
	local := t.local
	t.local = nil
	t.mu.Unlock()
	t.cancel()
	if local != nil {
		local.close()
	}
	t.transport.CloseIdleConnections()
	t.engine.cfg.Logger.Info("run closed", "run", t.id)
	return t.entries()
}

// record adds e to the run's log, its fields clipped (callers mask the path and note).
func (t *Run) record(e LogEntry) {
	e.At = time.Now().UTC().Truncate(time.Second)
	e.Method = clip(e.Method, 20)
	e.Path = clip(e.Path, maxLogField)
	e.Identity = clip(e.Identity, 64)
	e.Note = clip(e.Note, 2*maxLogField)
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.log) < maxLogEntries {
		t.log = append(t.log, e)
		return
	}
	t.log[t.next] = e
	t.next = (t.next + 1) % maxLogEntries
}

// entries returns the log, oldest first.
func (t *Run) entries() []LogEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]LogEntry, 0, len(t.log))
	out = append(out, t.log[t.next:]...)
	return append(out, t.log[:t.next]...)
}

// isTarget reports whether u points at the target's own scheme, host and port.
func (t *Run) isTarget(u *url.URL) bool {
	if u == nil || u.Scheme != t.target.Scheme || u.User != nil || u.Opaque != "" {
		return false
	}
	authority, _, _, err := netguard.SplitTarget(u.Host, defaultPort(u.Scheme))
	return err == nil && authority == t.authority
}

// relative returns a target URL's path relative to the base path (decoded, dot segments resolved), or false
// when it lies outside the base path.
func (t *Run) relative(u *url.URL) (string, bool) {
	p := cleanPath(u)
	if t.basePath == "" {
		return p, true
	}
	if p == t.basePath || p == t.basePath+"/" {
		return "/", true
	}
	if rest, ok := strings.CutPrefix(p, t.basePath+"/"); ok {
		return "/" + rest, true
	}
	return "", false
}

// AllowlistSpec are the hosts and private address ranges a run may reach.
type AllowlistSpec struct {
	Hosts  []string `json:"hosts"`
	Ranges []string `json:"ranges"`
}

// OpenAPISpec is the target's OpenAPI document: its URL (a path on the target) or its content.
type OpenAPISpec struct {
	URL     string `json:"url"`
	Content string `json:"content"`
}

// LoginSpec is how an identity logs in: bearer, header, basic, form or browser.
type LoginSpec struct {
	Method        string            `json:"method"`
	Token         string            `json:"token"`
	Header        string            `json:"header"`
	Value         string            `json:"value"`
	Username      string            `json:"username"`
	Password      string            `json:"password"`
	URL           string            `json:"url"`
	UsernameField string            `json:"username_field"`
	PasswordField string            `json:"password_field"`
	ExtraFields   map[string]string `json:"extra_fields"`
	TOTPSeed      string            `json:"totp_seed"`
	Steps         []BrowserStep     `json:"steps"`
}

// IdentitySpec is a test user of the target.
type IdentitySpec struct {
	Name  string    `json:"name"`
	Login LoginSpec `json:"login"`
}

// AuthChecks are the inputs of the authentication checks beyond the identities.
type AuthChecks struct {
	ForeignTenantToken string `json:"foreign_tenant_token"`
	OtherAudienceToken string `json:"other_audience_token"`
	ExpiredToken       string `json:"expired_token"`
	AuthorizeURL       string `json:"authorize_url"`
	RedirectURI        string `json:"redirect_uri"`
	ClientID           string `json:"client_id"`
	PostLogoutPath     string `json:"post_logout_path"`
	PostLogoutParam    string `json:"post_logout_param"`
	CallbackPath       string `json:"callback_path"`
}

// Request describes a run: the target, its scope, the identities and the limits.
type Request struct {
	Target        string         `json:"target"`
	Allowlist     AllowlistSpec  `json:"allowlist"`
	Production    bool           `json:"production"`
	Modes         []string       `json:"modes"`
	Include       []string       `json:"include"`
	Exclude       []string       `json:"exclude"`
	OpenAPI       *OpenAPISpec   `json:"openapi"`
	Identities    []IdentitySpec `json:"identities"`
	LoggedInPath  string         `json:"logged_in_path"`
	LogoutPath    string         `json:"logout_path"`
	AuthChecks    AuthChecks     `json:"auth_checks"`
	RatePerSecond float64        `json:"rate_per_second"`
	MaxSeconds    int64          `json:"max_seconds"`
	InsecureTLS   bool           `json:"insecure_tls"`
}

// IdentityStatus is the outcome of an identity's login.
type IdentityStatus struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// OpenAPIStatus is the outcome of reading the OpenAPI document.
type OpenAPIStatus struct {
	OK        bool   `json:"ok"`
	Templates int    `json:"templates"`
	Error     string `json:"error,omitempty"`
}

// Opened is what opening a run found out: the target's address, the logins and the OpenAPI document.
type Opened struct {
	ExpiresAt  time.Time                 `json:"expires_at"`
	Address    string                    `json:"address"`
	Identities map[string]IdentityStatus `json:"identities"`
	OpenAPI    *OpenAPIStatus            `json:"openapi,omitempty"`
}

// Open validates req, resolves the target, reads the OpenAPI document and logs every identity in (a failed
// login is reported in Opened, not as an error). The run lives until Close, ctx's end or its time limit.
func (s *Engine) Open(ctx context.Context, req *Request) (*Run, *Opened, error) {
	t, err := s.newRun(req)
	if err != nil {
		return nil, nil, err
	}
	addrs, err := s.targetAddrs(ctx, t)
	if err != nil {
		t.Close()
		return nil, nil, refuse("target %s: %s", t.display, describe(err))
	}
	opened := &Opened{Address: addrs[0].String(), Identities: map[string]IdentityStatus{}}
	if req.OpenAPI != nil {
		opened.OpenAPI = s.loadOpenAPI(ctx, t, req.OpenAPI)
	}
	s.loginAll(ctx, t, req.Identities)
	loggedIn := make([]string, 0, len(t.names))
	for _, name := range t.names {
		id := t.identities[name]
		opened.Identities[name] = IdentityStatus{OK: id.ok, Error: t.masker.String(id.err)}
		if id.ok {
			loggedIn = append(loggedIn, name)
		}
	}
	opened.ExpiresAt = t.expires.UTC().Truncate(time.Second)
	s.cfg.Logger.Info("run opened", "run", t.id, "target", t.display, "production", t.production,
		"identities", len(t.names), "logged_in", loggedIn, "expires_at", opened.ExpiresAt)
	return t, opened, nil
}

func newRunID() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("run id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func defaultPort(scheme string) string {
	if scheme == "http" {
		return "80"
	}
	return "443"
}

// newRun validates a request and builds the run (no logins yet).
func (s *Engine) newRun(req *Request) (*Run, error) {
	t, err := parseTarget(req.Target)
	if err != nil {
		return nil, err
	}
	t.engine = s
	if t.allow, err = netguard.ParseAllowlist(req.Allowlist.Hosts, req.Allowlist.Ranges); err != nil {
		return nil, refuse("allowlist: %v", err)
	}
	if !t.allow.AllowsHost(t.hostname) {
		return nil, refuse("target host %s is not in the allowlist", t.hostname)
	}
	t.production = req.Production
	if t.modes, err = parseModes(req.Modes, req.Production); err != nil {
		return nil, err
	}
	if t.scope, err = parseScope(req.Include, req.Exclude); err != nil {
		return nil, err
	}
	for name, p := range map[string]string{"logged_in_path": req.LoggedInPath, "logout_path": req.LogoutPath} {
		if p != "" && !validRelativePath(p) {
			return nil, refuse("%s must start with / and be a URL path", name)
		}
	}
	t.loggedInPath, t.logoutPath = req.LoggedInPath, req.LogoutPath
	if err := checkAuthChecks(req.AuthChecks); err != nil {
		return nil, err
	}
	t.authChecks = req.AuthChecks
	if err := checkIdentities(req.Identities); err != nil {
		return nil, err
	}
	switch {
	case req.RatePerSecond == 0:
		t.rate = defaultRate
	case req.RatePerSecond < 0 || req.RatePerSecond > maxRate || math.IsNaN(req.RatePerSecond):
		return nil, refuse("rate_per_second must be between 0 and %d", maxRate)
	default:
		t.rate = req.RatePerSecond
	}
	if req.MaxSeconds < 0 {
		return nil, refuse("max_seconds must not be negative")
	}
	ttl := s.cfg.MaxTTL
	if req.MaxSeconds > 0 && req.MaxSeconds < int64(s.cfg.MaxTTL/time.Second) {
		ttl = time.Duration(req.MaxSeconds) * time.Second
	}
	if req.OpenAPI != nil {
		if (req.OpenAPI.URL == "") == (req.OpenAPI.Content == "") {
			return nil, refuse("openapi needs either url or content")
		}
		if len(req.OpenAPI.Content) > maxOpenAPI {
			return nil, refuse("the OpenAPI document is larger than %d bytes", maxOpenAPI)
		}
	}
	t.insecureTLS = req.InsecureTLS
	t.limiter = newBucket(t.rate)
	t.masker = newMasker()
	t.identities = map[string]*identity{}
	for _, id := range req.Identities {
		t.masker.addSecret(credentialValues(id.Login)...)
		if id.Login.Method == "header" {
			t.masker.addHeader(id.Login.Header)
		}
	}
	a := req.AuthChecks
	t.masker.addSecret(a.ForeignTenantToken, a.OtherAudienceToken, a.ExpiredToken)
	if t.id, err = newRunID(); err != nil {
		return nil, err
	}
	t.expires = time.Now().Add(ttl)
	// Close or the time limit ends the run.
	t.ctx, t.cancel = context.WithDeadline(context.Background(), t.expires)
	t.transport = s.newTransport(t)
	t.client = &http.Client{Transport: targetTransport{t: t, base: t.transport}, CheckRedirect: noRedirects}
	return t, nil
}

// parseTarget validates the target base URL: http or https, a host, no user, query or fragment.
func parseTarget(raw string) (*Run, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Opaque != "" {
		return nil, refuse("the target must be an http:// or https:// URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, refuse("the target must not carry a user, query or fragment")
	}
	authority, hostname, port, err := netguard.SplitTarget(u.Host, defaultPort(u.Scheme))
	if err != nil {
		return nil, refuse("target host: %v", err)
	}
	if strings.Contains(u.Path, "..") || strings.ContainsAny(u.Path, "*\\") {
		return nil, refuse("the target path must be a plain path")
	}
	host := hostname
	if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	}
	display := hostname
	if port != defaultPort(u.Scheme) {
		host = host + ":" + port
		display = authority
	}
	base := strings.TrimSuffix(u.EscapedPath(), "/")
	target := &url.URL{Scheme: u.Scheme, Host: host}
	if base != "" {
		parsed, err := url.Parse(base)
		if err != nil {
			return nil, refuse("invalid target path")
		}
		target.Path, target.RawPath = parsed.Path, parsed.RawPath
	}
	return &Run{
		target:    target,
		origin:    u.Scheme + "://" + host,
		authority: authority,
		hostname:  hostname,
		port:      port,
		display:   display,
		basePath:  target.Path,
	}, nil
}

func parseModes(modes []string, production bool) (map[string]bool, error) {
	out := map[string]bool{}
	for _, m := range modes {
		switch m {
		case modePassive, modeActive:
			out[m] = true
		default:
			return nil, refuse("unknown mode %q (passive, active)", clip(m, 40))
		}
	}
	if len(out) == 0 {
		out[modePassive] = true
	}
	if production && out[modeActive] {
		return nil, refuse("a production target allows only the passive mode")
	}
	return out, nil
}

// validRelativePath reports whether p is a URL path (with an optional query) relative to the target.
func validRelativePath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || len(p) > 2048 || strings.ContainsAny(p, " #\x00\r\n\t\\") {
		return false
	}
	_, err := url.ParseRequestURI(p)
	return err == nil
}

func checkAuthChecks(a AuthChecks) error {
	for name, v := range map[string]string{
		"foreign_tenant_token": a.ForeignTenantToken, "other_audience_token": a.OtherAudienceToken,
		"expired_token": a.ExpiredToken, "authorize_url": a.AuthorizeURL, "redirect_uri": a.RedirectURI,
		"client_id": a.ClientID, "post_logout_path": a.PostLogoutPath, "post_logout_param": a.PostLogoutParam,
		"callback_path": a.CallbackPath,
	} {
		if len(v) > maxCredential || !printable(v) {
			return refuse("auth_checks.%s must be printable text of at most %d bytes", name, maxCredential)
		}
	}
	for name, p := range map[string]string{"post_logout_path": a.PostLogoutPath, "callback_path": a.CallbackPath} {
		if p != "" && !validRelativePath(p) {
			return refuse("auth_checks.%s must start with / and be a URL path", name)
		}
	}
	return nil
}

func checkIdentities(ids []IdentitySpec) error {
	if len(ids) > maxIdentities {
		return refuse("at most %d identities", maxIdentities)
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if !identityNamePattern.MatchString(id.Name) {
			return refuse("identity name %q must be 1 to 64 letters, digits, _ . @ -", clip(id.Name, 70))
		}
		if seen[id.Name] {
			return refuse("identity %s is listed twice", id.Name)
		}
		seen[id.Name] = true
		if err := checkLogin(id.Login); err != nil {
			return refuse("identity %s: %v", id.Name, err)
		}
	}
	return nil
}

// printable reports whether s is valid UTF-8 without control characters (one line).
func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// headerSafe reports whether v can be a header value: printable ASCII without line breaks.
func headerSafe(v string) bool {
	for i := range len(v) {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

var headerNamePattern = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}$")

// forbiddenLoginHeaders may not carry an identity's credential: the connection's own headers.
var forbiddenLoginHeaders = []string{"host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "keep-alive"}

func checkLogin(l LoginSpec) error {
	for name, v := range map[string]string{
		"token": l.Token, "value": l.Value, "username": l.Username, "password": l.Password, "totp_seed": l.TOTPSeed,
	} {
		if len(v) > maxCredential || !printable(v) {
			return fmt.Errorf("%s must be printable text of at most %d bytes", name, maxCredential)
		}
	}
	switch l.Method {
	case "bearer":
		if l.Token == "" || !headerSafe(l.Token) || strings.ContainsAny(l.Token, " \t") {
			return errors.New("a bearer login needs a token (printable ASCII without spaces)")
		}
	case "header":
		lower := strings.ToLower(l.Header)
		if !headerNamePattern.MatchString(l.Header) || slices.Contains(forbiddenLoginHeaders, lower) || strings.HasPrefix(lower, "proxy-") {
			return errors.New("a header login needs a header name that is not a connection header")
		}
		if l.Value == "" || !headerSafe(l.Value) {
			return errors.New("a header login needs a value (printable ASCII)")
		}
	case "basic":
		if l.Username == "" || strings.Contains(l.Username, ":") {
			return errors.New("a basic login needs a username without ':' and a password")
		}
	case "form":
		if !validRelativePath(l.URL) && !strings.HasPrefix(l.URL, "http") {
			return errors.New("a form login needs the url of the login form (a path on the target)")
		}
		if l.UsernameField == "" || l.PasswordField == "" {
			return errors.New("a form login needs username_field and password_field")
		}
		if len(l.ExtraFields) > 20 {
			return errors.New("at most 20 extra_fields")
		}
	case "browser":
		if l.URL != "" && !validRelativePath(l.URL) && !strings.HasPrefix(l.URL, "http") {
			return errors.New("a browser login's url must be a path on the target")
		}
		if l.TOTPSeed != "" {
			if _, err := parseTOTPSeed(l.TOTPSeed); err != nil {
				return err
			}
		}
		if err := checkSteps(l.Steps); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown login method %q (bearer, header, basic, form, browser)", clip(l.Method, 40))
	}
	return nil
}

// credentialValues are a login's secret values: masked wherever they appear.
func credentialValues(l LoginSpec) []string {
	out := []string{l.Token, l.Password, l.TOTPSeed}
	if l.Method == "header" {
		out = append(out, l.Value)
	}
	if l.Method == "basic" {
		out = append(out, base64.StdEncoding.EncodeToString([]byte(l.Username+":"+l.Password)))
	}
	return out
}

// clip returns s as valid UTF-8 of at most n runes.
func clip(s string, n int) string {
	if len(s) > n*utf8.UTFMax {
		s = s[:n*utf8.UTFMax]
	}
	s = strings.ToValidUTF8(s, "�")
	runes := 0
	for i := range s {
		if runes == n {
			return s[:i]
		}
		runes++
	}
	return s
}

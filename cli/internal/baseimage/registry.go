package baseimage

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Registry lookup limits.
const (
	// MaxRequests is the most registry requests of one check (token requests included).
	MaxRequests = 150
	// MaxTagPages is the most pages of one repository's tag list that are read.
	MaxTagPages = 10
	// PageSize is the number of tags asked for per page.
	PageSize = 1000
	// MaxResponseSize is the largest registry answer that is read.
	MaxResponseSize = 5 << 20
	// requestTimeout is the time limit of one request.
	requestTimeout = 15 * time.Second
)

// dockerHub are the names of Docker Hub; its registry API is at registry-1.docker.io.
var dockerHub = map[string]bool{"docker.io": true, "index.docker.io": true, "registry-1.docker.io": true}

// errNotFound is a registry's 404: a private, removed or mistyped repository, not worth a warning.
var errNotFound = errors.New("not found")

// errBudget is the end of the request budget (MaxRequests).
var errBudget = errors.New("request limit reached")

// Credentials are a user name and password (or token) for one registry host.
type Credentials struct {
	Username string
	Password string
}

// Location is where an image's tags are listed: the registry host and the repository path.
type Location struct {
	Host       string // registry host[:port] as the API is reached
	Repository string // path below /v2/
}

// Locate is the registry location of an image as written in a FROM line. Docker Hub images (no
// registry host) are at registry-1.docker.io, official ones under library/. With mirror (a
// registry prefix such as registry.internal/mirror) the lookup goes through it as the generated
// pipelines' images do: <mirror>/<namespace>/<name> for Docker Hub, <mirror>/<host>/<path> for
// others; an image already below the mirror stays as it is.
func Locate(image, mirror string) Location {
	mirror = strings.TrimRight(strings.TrimSpace(mirror), "/")
	host, path := splitHost(image)
	hub := dockerHub[host]
	if hub && !strings.Contains(path, "/") {
		path = "library/" + path
	}
	if mirror != "" && !strings.HasPrefix(image, mirror+"/") {
		mhost, mpath := splitHost(mirror)
		if dockerHub[mhost] {
			mhost = "registry-1.docker.io"
		}
		if !hub {
			path = host + "/" + path
		}
		if mpath != "" {
			path = mpath + "/" + path
		}
		return Location{Host: mhost, Repository: path}
	}
	if hub {
		host = "registry-1.docker.io"
	}
	return Location{Host: host, Repository: path}
}

// splitHost splits a reference into its registry host (docker.io when it names none) and path.
func splitHost(ref string) (string, string) {
	first, rest, _ := strings.Cut(ref, "/")
	if strings.ContainsAny(first, ".:") || first == "localhost" {
		return strings.ToLower(first), rest // rest "": a bare host (a mirror without a path)
	}
	return "docker.io", ref
}

// Registries lists tags through the registry API (OCI distribution v2): anonymous, with the
// bearer token flow of the registry's challenge, or with credentials for the hosts in Credentials.
// Every request is https; redirects stay on the same host; a token realm must be on the registry's
// host or its site (registry.gitlab.com → gitlab.com, registry-1.docker.io → auth.docker.io).
type Registries struct {
	// HTTP is the client of the lookups; nil uses one with a timeout that follows redirects only
	// on the same host.
	HTTP *http.Client
	// UserAgent is sent with every request.
	UserAgent string
	// Credentials by registry host (as in Location.Host).
	Credentials map[string]Credentials
	// Scheme is the URL scheme (tests); "" is https.
	Scheme string

	mu       sync.Mutex
	requests int
	tokens   map[string]string // realm + scope → bearer token
}

func (r *Registries) client() *http.Client {
	if r.HTTP != nil {
		return r.HTTP
	}
	return &http.Client{Timeout: requestTimeout, CheckRedirect: sameHostRedirect}
}

// sameHostRedirect allows a redirect only to the same scheme and host, at most three times.
func sameHostRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return errors.New("too many redirects")
	}
	first := via[0].URL
	if req.URL.Scheme != first.Scheme || !strings.EqualFold(req.URL.Host, first.Host) {
		return fmt.Errorf("redirect to another host (%s) refused", req.URL.Host)
	}
	return nil
}

func (r *Registries) scheme() string {
	if r.Scheme != "" {
		return r.Scheme
	}
	return "https"
}

// take counts a request against the budget.
func (r *Registries) take() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.requests >= MaxRequests {
		return errBudget
	}
	r.requests++
	return nil
}

// Tags lists the tags of a repository, following the Link header's next pages (on the same host)
// up to MaxTagPages.
func (r *Registries) Tags(ctx context.Context, loc Location) ([]string, error) {
	next := fmt.Sprintf("%s://%s/v2/%s/tags/list?n=%d", r.scheme(), loc.Host, loc.Repository, PageSize)
	tags := []string{}
	for page := 0; next != "" && page < MaxTagPages; page++ {
		resp, err := r.get(ctx, loc, next)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Tags []string `json:"tags"`
		}
		b, err := readLimited(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			return nil, fmt.Errorf("tag list of %s/%s: %w", loc.Host, loc.Repository, err)
		}
		tags = append(tags, doc.Tags...)
		next, err = nextPage(resp, loc.Host)
		if err != nil {
			return nil, err
		}
	}
	return tags, nil
}

// nextPage is the URL of the Link header's rel="next" page ("" when there is none); it must be on
// the registry's host.
func nextPage(resp *http.Response, host string) (string, error) {
	for _, link := range resp.Header.Values("Link") {
		for _, part := range strings.Split(link, ",") {
			target, params, ok := strings.Cut(strings.TrimSpace(part), ";")
			if !ok || !strings.Contains(strings.ReplaceAll(params, " ", ""), `rel="next"`) {
				continue
			}
			target = strings.Trim(strings.TrimSpace(target), "<>")
			u, err := resp.Request.URL.Parse(target)
			if err != nil {
				return "", fmt.Errorf("next page %q: %w", target, err)
			}
			if !strings.EqualFold(u.Host, host) || u.Scheme != resp.Request.URL.Scheme {
				return "", fmt.Errorf("next page on another host (%s) refused", u.Host)
			}
			return u.String(), nil
		}
	}
	return "", nil
}

// get requests u; on a 401 it answers the challenge (a bearer token from the realm, or basic
// credentials for the registry) and asks again.
func (r *Registries) get(ctx context.Context, loc Location, u string) (*http.Response, error) {
	scope := "repository:" + loc.Repository + ":pull"
	r.mu.Lock()
	token := r.tokens[loc.Host+"\x00"+scope]
	r.mu.Unlock()
	auth := ""
	if token != "" {
		auth = "Bearer " + token
	}
	resp, err := r.do(ctx, u, auth)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		challenge := resp.Header.Get("WWW-Authenticate")
		drain(resp)
		auth, err = r.answer(ctx, loc, challenge, scope)
		if err != nil {
			return nil, err
		}
		if resp, err = r.do(ctx, u, auth); err != nil {
			return nil, err
		}
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return resp, nil
	case http.StatusNotFound, http.StatusUnauthorized, http.StatusForbidden:
		drain(resp)
		return nil, errNotFound
	default:
		drain(resp)
		return nil, fmt.Errorf("%s: HTTP %d", loc.Host, resp.StatusCode)
	}
}

func (r *Registries) do(ctx context.Context, u, auth string) (*http.Response, error) {
	if err := r.take(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if r.UserAgent != "" {
		req.Header.Set("User-Agent", r.UserAgent)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := r.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", req.URL.Host, scrubURLError(err))
	}
	return resp, nil
}

// answer returns the Authorization header for a registry's challenge.
func (r *Registries) answer(ctx context.Context, loc Location, challenge, scope string) (string, error) {
	kind, params := parseChallenge(challenge)
	creds, hasCreds := r.Credentials[loc.Host]
	switch kind {
	case "basic":
		if !hasCreds {
			return "", errNotFound
		}
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(creds.Username+":"+creds.Password)), nil
	case "bearer":
	default:
		return "", fmt.Errorf("%s: unknown authentication %q", loc.Host, kind)
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || realm.Host == "" {
		return "", fmt.Errorf("%s: token realm %q unreadable", loc.Host, params["realm"])
	}
	if realm.Scheme != r.scheme() || !sameSite(loc.Host, realm.Host) {
		return "", fmt.Errorf("%s: token realm %s is not on the registry's site", loc.Host, realm.Redacted())
	}
	key := loc.Host + "\x00" + scope
	if s := params["scope"]; s != "" {
		scope = s
	}
	q := realm.Query()
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	q.Set("scope", scope)
	realm.RawQuery = q.Encode()
	if err := r.take(); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return "", err
	}
	if r.UserAgent != "" {
		req.Header.Set("User-Agent", r.UserAgent)
	}
	if hasCreds {
		req.SetBasicAuth(creds.Username, creds.Password)
	}
	resp, err := r.client().Do(req)
	if err != nil {
		return "", fmt.Errorf("%s token: %w", realm.Host, scrubURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s token: HTTP %d", realm.Host, resp.StatusCode)
	}
	b, err := readLimited(resp.Body)
	if err != nil {
		return "", err
	}
	var doc struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return "", fmt.Errorf("%s token: %w", realm.Host, err)
	}
	token := doc.Token
	if token == "" {
		token = doc.AccessToken
	}
	if token == "" {
		return "", fmt.Errorf("%s token: empty answer", realm.Host)
	}
	r.mu.Lock()
	if r.tokens == nil {
		r.tokens = map[string]string{}
	}
	r.tokens[key] = token
	r.mu.Unlock()
	return "Bearer " + token, nil
}

// parseChallenge reads a WWW-Authenticate header: the scheme (lower case) and its parameters.
func parseChallenge(h string) (string, map[string]string) {
	kind, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
	params := map[string]string{}
	for rest != "" {
		rest = strings.TrimLeft(rest, " ,")
		key, after, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		key = strings.ToLower(strings.TrimSpace(key))
		var value string
		if strings.HasPrefix(after, `"`) {
			end := strings.Index(after[1:], `"`)
			if end < 0 {
				break
			}
			value, rest = after[1:end+1], after[end+2:]
		} else {
			value, rest, _ = strings.Cut(after, ",")
		}
		params[key] = strings.TrimSpace(value)
	}
	return strings.ToLower(kind), params
}

// sameSite reports whether a token realm's host may serve the registry's tokens: the registry's
// own host, or a host in the registry's parent domain when that has at least two labels
// (registry.gitlab.com → gitlab.com and its subdomains; ghcr.io → only ghcr.io).
func sameSite(registry, realm string) bool {
	rh, rr := hostOnly(registry), hostOnly(realm)
	if rh == rr {
		return true
	}
	if net.ParseIP(rh) != nil {
		return false
	}
	_, parent, ok := strings.Cut(rh, ".")
	if !ok || !strings.Contains(parent, ".") {
		return false
	}
	return rr == parent || strings.HasSuffix(rr, "."+parent)
}

// hostOnly is a host[:port] without its port, in lower case.
func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}

func readLimited(body io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(body, MaxResponseSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxResponseSize {
		return nil, fmt.Errorf("answer larger than %d MB", MaxResponseSize>>20)
	}
	return b, nil
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
}

// scrubURLError drops the URL (its query may carry a scope) from a transport error.
func scrubURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

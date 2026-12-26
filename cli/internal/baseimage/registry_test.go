package baseimage

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/fa-krug/leuchtfeuer/cli/internal/outdated"
)

func TestLocate(t *testing.T) {
	t.Parallel()
	cases := []struct {
		image, mirror string
		want          Location
	}{
		{"python", "", Location{"registry-1.docker.io", "library/python"}},
		{"bitnami/redis", "", Location{"registry-1.docker.io", "bitnami/redis"}},
		{"docker.io/library/node", "", Location{"registry-1.docker.io", "library/node"}},
		{"ghcr.io/astral-sh/uv", "", Location{"ghcr.io", "astral-sh/uv"}},
		{"Registry.Example.com:5000/group/app", "", Location{"registry.example.com:5000", "group/app"}},
		{"python", "registry.internal/mirror", Location{"registry.internal", "mirror/library/python"}},
		{"ghcr.io/astral-sh/uv", "registry.internal/mirror/", Location{"registry.internal", "mirror/ghcr.io/astral-sh/uv"}},
		{"python", "mirror.example.com", Location{"mirror.example.com", "library/python"}},
		{"registry.internal/mirror/library/python", "registry.internal/mirror", Location{"registry.internal", "mirror/library/python"}},
	}
	for _, tc := range cases {
		if got := Locate(tc.image, tc.mirror); got != tc.want {
			t.Errorf("Locate(%s, %s) = %+v, want %+v", tc.image, tc.mirror, got, tc.want)
		}
	}
}

func TestSameSite(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		registry, realm string
		want            bool
	}{
		{"registry-1.docker.io", "auth.docker.io", true},
		{"registry.gitlab.com", "gitlab.com", true},
		{"registry.example.com:5050", "gitlab.example.com", true},
		{"ghcr.io", "ghcr.io", true},
		{"ghcr.io", "evil.io", false},
		{"registry.gitlab.com", "gitlab.com.evil.net", false},
		{"registry.example.com", "example.org", false},
		{"127.0.0.1:5000", "127.0.0.1:6000", true},
		{"10.0.0.1", "0.0.1", false},
	} {
		if got := sameSite(tc.registry, tc.realm); got != tc.want {
			t.Errorf("sameSite(%s, %s) = %v", tc.registry, tc.realm, got)
		}
	}
}

func TestParseChallenge(t *testing.T) {
	t.Parallel()
	kind, p := parseChallenge(`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/python:pull"`)
	want := map[string]string{"realm": "https://auth.docker.io/token", "service": "registry.docker.io", "scope": "repository:library/python:pull"}
	if kind != "bearer" || !reflect.DeepEqual(p, want) {
		t.Fatalf("%s %v", kind, p)
	}
}

// fakeRegistry is an OCI registry with the bearer token flow: tags of library/python on two pages,
// private/app only with the credentials user:pass.
type fakeRegistry struct {
	srv      *httptest.Server
	mu       sync.Mutex
	tokenReq []string // the Authorization headers of token requests
	realm    string   // the realm the challenge names ("": the server's own /token)
}

func newFakeRegistry(t *testing.T) *fakeRegistry {
	t.Helper()
	f := &fakeRegistry{}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeRegistry) host() string { return strings.TrimPrefix(f.srv.URL, "https://") }

func (f *fakeRegistry) registries(creds map[string]Credentials) *Registries {
	c := f.srv.Client()
	c.CheckRedirect = sameHostRedirect
	return &Registries{HTTP: c, UserAgent: "test", Credentials: creds}
}

func (f *fakeRegistry) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/token":
		f.mu.Lock()
		f.tokenReq = append(f.tokenReq, r.Header.Get("Authorization"))
		f.mu.Unlock()
		scope := r.URL.Query().Get("scope")
		if r.URL.Query().Get("service") != "fake" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if scope == "repository:private/app:pull" {
			if u, p, ok := r.BasicAuth(); !ok || u != "user" || p != "pass" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		_, _ = w.Write([]byte(`{"token":"tok:` + scope + `"}`))
		return
	case r.URL.Path == "/v2/moved/tags/list":
		http.Redirect(w, r, "https://other.example.com/v2/moved/tags/list", http.StatusFound)
		return
	}
	repo := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v2/"), "/tags/list")
	if r.Header.Get("Authorization") != "Bearer tok:repository:"+repo+":pull" {
		realm := f.realm
		if realm == "" {
			realm = f.srv.URL + "/token"
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`",service="fake",scope="repository:`+repo+`:pull"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch repo {
	case "library/python":
		if r.URL.Query().Get("last") == "" {
			w.Header().Set("Link", `</v2/library/python/tags/list?last=3.12.8-slim&n=1000>; rel="next"`)
			_, _ = w.Write([]byte(`{"name":"library/python","tags":["3.12.7-slim","3.12.8-slim"]}`))
			return
		}
		_, _ = w.Write([]byte(`{"name":"library/python","tags":["3.12.9-slim","3.12.10-rc1-slim","3.13.1-slim","3.12.11"]}`))
	case "private/app":
		_, _ = w.Write([]byte(`{"tags":["2.0.1","2.0.4","2.1.0"]}`))
	case "elsewhere/link":
		w.Header().Set("Link", `<https://other.example.com/v2/elsewhere/link/tags/list?last=a>; rel="next"`)
		_, _ = w.Write([]byte(`{"tags":["1.0.0"]}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestTagsTokenFlowAndPages(t *testing.T) {
	t.Parallel()
	f := newFakeRegistry(t)
	reg := f.registries(nil)
	tags, err := reg.Tags(context.Background(), Location{Host: f.host(), Repository: "library/python"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"3.12.7-slim", "3.12.8-slim", "3.12.9-slim", "3.12.10-rc1-slim", "3.13.1-slim", "3.12.11"}
	if !reflect.DeepEqual(tags, want) {
		t.Fatalf("tags %v", tags)
	}
	// one token for both pages, asked for anonymously
	if len(f.tokenReq) != 1 || f.tokenReq[0] != "" {
		t.Fatalf("token requests %q", f.tokenReq)
	}
}

func TestTagsRefusesOtherHosts(t *testing.T) {
	t.Parallel()
	f := newFakeRegistry(t)
	ctx := context.Background()
	reg := f.registries(nil)
	if _, err := reg.Tags(ctx, Location{Host: f.host(), Repository: "moved"}); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("redirect: %v", err)
	}
	if _, err := reg.Tags(ctx, Location{Host: f.host(), Repository: "elsewhere/link"}); err == nil || !strings.Contains(err.Error(), "next page on another host") {
		t.Fatalf("link: %v", err)
	}
	off := newFakeRegistry(t)
	off.realm = "https://auth.evil.test/token"
	_, err := off.registries(map[string]Credentials{off.host(): {Username: "user", Password: "pass"}}).
		Tags(ctx, Location{Host: off.host(), Repository: "private/app"})
	if err == nil || !strings.Contains(err.Error(), "not on the registry's site") || len(off.tokenReq) != 0 {
		t.Fatalf("realm: %v %q", err, off.tokenReq)
	}
}

func TestTagsWithCredentials(t *testing.T) {
	t.Parallel()
	f := newFakeRegistry(t)
	ctx := context.Background()
	loc := Location{Host: f.host(), Repository: "private/app"}
	if _, err := f.registries(nil).Tags(ctx, loc); err != errNotFound {
		t.Fatalf("anonymous: %v", err)
	}
	tags, err := f.registries(map[string]Credentials{f.host(): {Username: "user", Password: "pass"}}).Tags(ctx, loc)
	if err != nil || len(tags) != 3 {
		t.Fatalf("%v %v", err, tags)
	}
	if last := f.tokenReq[len(f.tokenReq)-1]; !strings.HasPrefix(last, "Basic ") {
		t.Fatalf("token request without credentials: %q", last)
	}
}

func TestTagsRequestBudget(t *testing.T) {
	t.Parallel()
	f := newFakeRegistry(t)
	reg := f.registries(nil)
	reg.requests = MaxRequests
	if _, err := reg.Tags(context.Background(), Location{Host: f.host(), Repository: "library/python"}); err != errBudget {
		t.Fatalf("%v", err)
	}
}

func TestCheck(t *testing.T) {
	t.Parallel()
	f := newFakeRegistry(t)
	h := f.host()
	refs := []Ref{
		{Image: h + "/library/python", Tag: "3.12.7-slim", Dockerfile: "Dockerfile", Line: 1},
		{Image: h + "/library/python", Tag: "3.12.7", Dockerfile: "Dockerfile", Line: 5},
		{Image: h + "/private/app", Tag: "2.0.1", Dockerfile: "deploy/app.Dockerfile", Line: 1},
		{Image: h + "/library/python", Tag: "3.12-slim", Dockerfile: "Dockerfile.dev", Line: 1},
		{Image: h + "/gone/image", Tag: "1.0.0", Dockerfile: "Dockerfile.dev", Line: 2},
		{Image: "nowhere.invalid/x", Tag: "1.0.0", Dockerfile: "Dockerfile.dev", Line: 3},
	}
	holds := []outdated.Hold{
		{Ecosystem: "docker", Name: h + "/private/app", Below: "2.1"},
		{Ecosystem: "npm", Name: h + "/library/python"},
	}
	reg := f.registries(map[string]Credentials{h: {Username: "user", Password: "pass"}})
	res := reg.Check(context.Background(), refs, "", holds)
	pkg := func(name, cur, latest, manifest string) outdated.Package {
		return outdated.Package{Ecosystem: "docker", Name: h + "/" + name, Current: cur, Latest: latest, Manifest: manifest}
	}
	wantOutdated := []outdated.Package{
		pkg("library/python", "3.12.7-slim", "3.12.9-slim", "Dockerfile"),
		pkg("library/python", "3.12.7", "3.12.11", "Dockerfile"),
		pkg("private/app", "2.0.1", "2.0.4", "deploy/app.Dockerfile"),
	}
	if !reflect.DeepEqual(res.Outdated, wantOutdated) {
		t.Fatalf("outdated %+v", res.Outdated)
	}
	if len(res.Held) != 0 { // 2.1.0 is a new minor version: not on 2.0's line
		t.Fatalf("held %+v", res.Held)
	}
	if res.Checked != 5 {
		t.Fatalf("checked %d", res.Checked)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "nowhere.invalid") {
		t.Fatalf("warnings %v", res.Warnings)
	}
}

func TestCheckHoldsAnImageEntirely(t *testing.T) {
	t.Parallel()
	f := newFakeRegistry(t)
	image := f.host() + "/library/python"
	res := f.registries(nil).Check(context.Background(), []Ref{{Image: image, Tag: "3.12.7-slim", Dockerfile: "Dockerfile"}}, "",
		[]outdated.Hold{{Ecosystem: "docker", Name: image}})
	if len(res.Outdated) != 0 || len(res.Held) != 1 || res.Held[0].Latest != "3.12.9-slim" {
		t.Fatalf("%+v", res)
	}
}

func TestCheckThroughTheMirror(t *testing.T) {
	t.Parallel()
	f := newFakeRegistry(t)
	// python on Docker Hub is looked up as <mirror>/library/python: the fake registry is the mirror
	res := f.registries(nil).Check(context.Background(), []Ref{{Image: "python", Tag: "3.12.7-slim", Dockerfile: "Dockerfile"}}, f.host(), nil)
	if len(res.Outdated) != 1 || res.Outdated[0].Name != "python" || res.Outdated[0].Latest != "3.12.9-slim" {
		t.Fatalf("%+v", res)
	}
}

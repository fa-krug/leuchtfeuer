package dynamic

import (
	"errors"
	"slices"
	"testing"
)

func TestRoute(t *testing.T) {
	t.Parallel()
	templates := []string{"/users/{id}", "/users/me", "/users/{id}/orders/{orderId}/", "/files/{name}.{ext}", "/"}
	tests := []struct {
		name, method, url, base string
		templates               []string
		want                    string
	}{
		{name: "root", method: "get", url: "https://staging.example.com/", want: "GET /"},
		{name: "empty url", method: "", url: "", want: "GET /"},
		{name: "base path itself", method: "GET", url: "https://h.example/app", base: "https://h.example/app/", want: "GET /"},
		{name: "base path stripped", method: "post", url: "https://h.example/app/login?next=/x", base: "https://h.example/app", want: "POST /login"},
		{name: "base path only at segment boundary", method: "GET", url: "https://h.example/apple/x", base: "https://h.example/app", want: "GET /apple/x"},
		{name: "relative url with base path", method: "GET", url: "/app/api/orders/2?expand=1", base: "https://h.example/app", want: "GET /api/orders/{id}"},
		{name: "relative url without base path", method: "GET", url: "/api/orders/2", base: "https://h.example/app", want: "GET /api/orders/{id}"},
		{name: "trailing slash dropped", method: "GET", url: "/a/b/", want: "GET /a/b"},
		{name: "duplicate slashes", method: "GET", url: "//h.example//a//b", want: "GET /a/b"},
		{name: "fragment dropped", method: "GET", url: "/a#frag", want: "GET /a"},
		{name: "numeric", method: "GET", url: "/orders/1234/items/5", want: "GET /orders/{id}/items/{id}"},
		{name: "uuid", method: "DELETE", url: "/api/users/7D0F9A2E-3B4C-4D5E-8F60-1A2B3C4D5E6F", want: "DELETE /api/users/{id}"},
		{name: "hex hash", method: "GET", url: "/blobs/9f86d081884c7d659a2feaa0c55ad015", want: "GET /blobs/{id}"},
		{name: "short hex stays", method: "GET", url: "/colors/beef", want: "GET /colors/beef"},
		{name: "opaque token", method: "GET", url: "/s/dGhpcyBpcyBhIHRva2Vu3Kq9", want: "GET /s/{id}"},
		{name: "slug stays", method: "GET", url: "/docs/oauth2-authorization-callback-overview", want: "GET /docs/oauth2-authorization-callback-overview"},
		{name: "long word stays", method: "GET", url: "/internationalizationsettings", want: "GET /internationalizationsettings"},
		{name: "template wins over collapsing", method: "GET", url: "/users/alice", templates: templates, want: "GET /users/{id}"},
		{name: "most literal template wins", method: "GET", url: "/users/me", templates: templates, want: "GET /users/me"},
		{name: "template with trailing slash", method: "GET", url: "/users/1/orders/2", templates: templates, want: "GET /users/{id}/orders/{orderId}"},
		{name: "partial segment template", method: "GET", url: "/files/report.pdf", templates: templates, want: "GET /files/{name}.{ext}"},
		{name: "segment count must match", method: "GET", url: "/users/1/orders", templates: templates, want: "GET /users/{id}/orders"},
		{name: "root template", method: "GET", url: "/", templates: templates, want: "GET /"},
		{name: "templates relative to base", method: "GET", url: "https://h.example/app/users/7", base: "https://h.example/app", templates: templates, want: "GET /users/{id}"},
		{name: "network check without path", method: "ssl", url: "staging.example.com:443", want: "SSL /"},
		{name: "escaped literal matches", method: "GET", url: "/a%20b/1", templates: []string{"/a b/{id}"}, want: "GET /a b/{id}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Route(tt.method, tt.url, tt.base, tt.templates); got != tt.want {
				t.Errorf("Route(%q, %q, %q) = %q, want %q", tt.method, tt.url, tt.base, got, tt.want)
			}
		})
	}
}

func TestRouteTemplateTieIsStable(t *testing.T) {
	t.Parallel()
	a := Route("GET", "/x/y", "", []string{"/{b}/y", "/x/{a}"})
	b := Route("GET", "/x/y", "", []string{"/x/{a}", "/{b}/y"})
	if a != b || a != "GET /x/{a}" {
		t.Fatalf("tie between templates must not depend on their order: %q %q", a, b)
	}
}

func TestOpenAPITemplates(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, spec, base string
		want             []string
	}{
		{
			name: "openapi 3 yaml, server path equals the base path",
			spec: "openapi: 3.1.0\nservers:\n  - url: https://staging.example.com/app\npaths:\n  /users/{id}:\n    get: {}\n  /users/:\n    post: {}\n  x-internal: {}\n",
			base: "/app",
			want: []string{"/users", "/users/{id}"},
		},
		{
			name: "openapi 3 json, server below the base path",
			spec: `{"openapi":"3.0.3","servers":[{"url":"/app/api/v1"}],"paths":{"/orders/{orderId}":{},"/orders":{}}}`,
			base: "/app",
			want: []string{"/api/v1/orders", "/api/v1/orders/{orderId}"},
		},
		{
			name: "openapi 3 relative server, root target",
			spec: `{"openapi":"3.0.3","servers":[{"url":"/api"}],"paths":{"/x":{}}}`,
			base: "",
			want: []string{"/api/x"},
		},
		{
			name: "openapi 3 without servers",
			spec: `{"openapi":"3.0.3","paths":{"/x/{id}":{}}}`,
			base: "/app",
			want: []string{"/x/{id}"},
		},
		{
			name: "swagger 2 basePath",
			spec: "swagger: '2.0'\nbasePath: /app/v2\npaths:\n  /pets/{petId}: {}\n",
			base: "/app/",
			want: []string{"/v2/pets/{petId}"},
		},
		{
			name: "server path unrelated to the base path",
			spec: `{"openapi":"3.0.0","servers":[{"url":"https://api.example.com/v1"}],"paths":{"/a":{}}}`,
			base: "/app",
			want: []string{"/a"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := OpenAPITemplates([]byte(tt.spec), tt.base)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("templates %q, want %q", got, tt.want)
			}
		})
	}
}

func TestOpenAPITemplatesRefusesOtherDocuments(t *testing.T) {
	t.Parallel()
	if _, err := OpenAPITemplates([]byte(`{"name":"package.json"}`), ""); !errors.Is(err, ErrNotOpenAPI) {
		t.Fatalf("error %v, want ErrNotOpenAPI", err)
	}
	if _, err := OpenAPITemplates([]byte("{not yaml: ["), ""); err == nil {
		t.Fatal("a broken document must fail")
	}
}

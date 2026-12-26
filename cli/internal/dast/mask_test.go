package dast

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestMasker_String(t *testing.T) {
	t.Parallel()
	m := newMasker()
	m.addSecret(fakePassword, "abc") // too short to mask
	jwt := fakeJWT()
	tests := []struct {
		name, in, want string
	}{
		{name: "query", in: "/a?id=1&access_token=xyz123&page=2", want: "/a?id=1&access_token=****&page=2"},
		{name: "query auth code", in: "/cb?code=AbC-1&state=s", want: "/cb?code=****&state=s"},
		{name: "form", in: "user=dave&password=x1&remember=1", want: "user=dave&password=****&remember=1"},
		{name: "otp", in: "otp=123456", want: "otp=****"},
		{name: "api key param", in: "?apiKey=k-1", want: "?apiKey=****"},
		{name: "plain param", in: "?page=2&sort=name", want: "?page=2&sort=name"},
		{name: "json string", in: `{"refresh_token": "r-1", "name": "x"}`, want: `{"refresh_token": "****", "name": "x"}`},
		{name: "json number", in: `{"otp":123456}`, want: `{"otp":"****"}`},
		{name: "json escaped", in: `{"secret":"a\"b"}`, want: `{"secret":"****"}`},
		{name: "jwt", in: "token " + jwt + " end", want: "token **** end"},
		{name: "header line", in: "GET / HTTP/1.1\r\nAuthorization: Bearer abc\r\nAccept: */*", want: "GET / HTTP/1.1\r\nAuthorization: ****\r\nAccept: */*"},
		{name: "cookie line", in: "Set-Cookie: sid=1; Path=/", want: "Set-Cookie: ****"},
		{name: "literal secret", in: "pw is " + fakePassword + ".", want: "pw is ****."},
		{name: "url-encoded secret", in: "x=" + url.QueryEscape(fakePassword+"&"), want: "x=****%26"},
		{name: "short value untouched", in: "abc abc", want: "abc abc"},
		{name: "empty", in: "", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := m.String(tt.in); got != tt.want {
				t.Fatalf("String(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
	// Encodings of a secret are masked too.
	m.addSecret("p@ss word/1+")
	for _, enc := range []string{url.QueryEscape("p@ss word/1+"), url.PathEscape("p@ss word/1+"), base64.StdEncoding.EncodeToString([]byte("p@ss word/1+"))} {
		if got := m.String("v " + enc + " v"); got != "v **** v" {
			t.Errorf("encoding %q: %q", enc, got)
		}
	}
}

func TestMasker_Header(t *testing.T) {
	t.Parallel()
	m := newMasker()
	m.addHeader("X-Test-Key")
	m.addSecret(fakeToken)
	h := http.Header{
		"Authorization":   {"Bearer " + fakeToken},
		"Set-Cookie":      {"a=1", "b=2"},
		"X-Test-Key":      {"v"},
		"X-Csrf-Token":    {"t"},
		"X-Session-Id":    {"s"},
		"Content-Type":    {"text/html"},
		"Location":        {"/next?code=abc&x=1"},
		"X-Debug-Context": {"user " + fakeToken},
	}
	got := m.Header(h)
	want := map[string]string{
		"authorization": "****", "set-cookie": "****, ****", "x-test-key": "****", "x-csrf-token": "****",
		"x-session-id": "****", "content-type": "text/html", "location": "/next?code=****&x=1", "x-debug-context": "user ****",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("headers: %v", got)
	}
}

func TestMasker_Any(t *testing.T) {
	t.Parallel()
	m := newMasker()
	m.addSecret(fakeSession)
	got := m.Any(map[string]any{
		"steps":   []any{map[string]any{"path": "/a?session=" + fakeSession, "identity": "alice"}},
		"apiKey":  "k",
		"count":   3,
		"strings": []string{fakeSession},
	})
	s := strings.ReplaceAll(strings.ReplaceAll(stringify(got), " ", ""), "\n", "")
	if strings.Contains(s, fakeSession) || !strings.Contains(s, "alice") || !strings.Contains(s, `"apiKey":"****"`) {
		t.Fatalf("masked: %s", s)
	}
}

func stringify(v any) string {
	data, _ := json.Marshal(v)
	return string(data)
}

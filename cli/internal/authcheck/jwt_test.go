package authcheck

import (
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"
)

func TestParseJWT(t *testing.T) {
	t.Parallel()
	tok := issue(t, map[string]any{"sub": "alice", "exp": 1700000000})
	parsed, ok := parseJWT(tok)
	if !ok || parsed.header["kid"] != "k1" || parsed.claims["sub"] != "alice" {
		t.Fatalf("parse: %+v %v", parsed, ok)
	}
	if exp, ok := parsed.expiry(); !ok || !exp.Equal(time.Unix(1700000000, 0)) {
		t.Fatalf("expiry %v %v", exp, ok)
	}
	for _, bad := range []string{"", "opaque-token", "a.b", "a.b.c", "eyJhbGciOiJSUzI1NiJ9.notbase64!.x", b64.EncodeToString([]byte(`{"typ":"JWT"}`)) + ".e30.x"} {
		if _, ok := parseJWT(bad); ok {
			t.Errorf("parseJWT(%q) accepted", bad)
		}
	}
}

func TestForgedTokens(t *testing.T) {
	t.Parallel()
	tok := issue(t, map[string]any{"sub": "alice"})
	parsed, _ := parseJWT(tok)
	payload := strings.Split(tok, ".")[1]
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	none, _ := parsed.algNone()
	stripped, _ := parsed.stripped()
	rs, _ := parsed.signedRS256(key)
	hs, _ := parsed.signedHS256([]byte("0123456789abcdef0123456789abcdef"))
	tests := []struct {
		name, tok, alg string
		signed         bool
	}{
		{name: "alg none", tok: none, alg: "none"},
		{name: "stripped", tok: stripped, alg: "RS256"},
		{name: "foreign RS256", tok: rs, alg: "RS256", signed: true},
		{name: "foreign HS256", tok: hs, alg: "HS256", signed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			parts := strings.Split(tt.tok, ".")
			if len(parts) != 3 || parts[1] != payload || (parts[2] != "") == !tt.signed {
				t.Fatalf("token %q", tt.tok)
			}
			got, ok := parseJWT(tt.tok)
			if !ok || got.header["alg"] != tt.alg || got.header["kid"] != "k1" {
				t.Fatalf("header %+v", got)
			}
			if tt.tok == tok {
				t.Fatal("the forged token equals the original")
			}
		})
	}
	if _, err := parsed.signedHS256(nil); err == nil {
		t.Fatal("an empty secret must fail")
	}
}

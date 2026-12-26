package authcheck

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var b64 = base64.RawURLEncoding

// token is a parsed JWT (JWS compact serialization). Only what the checks need: the header, the payload
// segment as the identity provider wrote it (so the claims of a forged token are the real ones) and the
// expiry.
type token struct {
	header  map[string]any
	payload string // base64url segment, unchanged
	claims  map[string]any
}

// parseJWT parses a compact JWS. ok is false for anything else (opaque tokens, JWE).
func parseJWT(s string) (*token, bool) {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return nil, false
	}
	h, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, false
	}
	var header map[string]any
	if json.Unmarshal(h, &header) != nil {
		return nil, false
	}
	if alg, _ := header["alg"].(string); alg == "" {
		return nil, false
	}
	p, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, false
	}
	var claims map[string]any
	if json.Unmarshal(p, &claims) != nil {
		return nil, false
	}
	return &token{header: header, payload: parts[1], claims: claims}, true
}

// expiry returns the token's exp claim.
func (t *token) expiry() (time.Time, bool) {
	exp, ok := t.claims["exp"].(float64)
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(int64(exp), 0), true
}

// headerWith returns the encoded header with alg replaced (every other header field is kept, so the only
// difference to the real token is the algorithm and the signature).
func (t *token) headerWith(alg string) (string, error) {
	h := make(map[string]any, len(t.header))
	for k, v := range t.header {
		h[k] = v
	}
	h["alg"] = alg
	b, err := json.Marshal(h)
	if err != nil {
		return "", fmt.Errorf("encode JWT header: %w", err)
	}
	return b64.EncodeToString(b), nil
}

// algNone is the token with "alg": "none" and no signature.
func (t *token) algNone() (string, error) {
	h, err := t.headerWith("none")
	if err != nil {
		return "", err
	}
	return h + "." + t.payload + ".", nil
}

// stripped is the token with its own header and no signature.
func (t *token) stripped() (string, error) {
	alg, _ := t.header["alg"].(string)
	h, err := t.headerWith(alg)
	if err != nil {
		return "", err
	}
	return h + "." + t.payload + ".", nil
}

// signedRS256 is the token re-signed with a key the target has never seen.
func (t *token) signedRS256(key *rsa.PrivateKey) (string, error) {
	h, err := t.headerWith("RS256")
	if err != nil {
		return "", err
	}
	input := h + "." + t.payload
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", fmt.Errorf("sign RS256: %w", err)
	}
	return input + "." + b64.EncodeToString(sig), nil
}

// signedHS256 is the token re-signed with HMAC-SHA256 and a secret the target has never seen.
func (t *token) signedHS256(secret []byte) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("sign HS256: empty secret")
	}
	h, err := t.headerWith("HS256")
	if err != nil {
		return "", err
	}
	input := h + "." + t.payload
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(input))
	return input + "." + b64.EncodeToString(mac.Sum(nil)), nil
}

package dast

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP as authenticator apps use it: HMAC-SHA-1
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

// totpStep is the time step of RFC 6238 codes.
const totpStep = 30 * time.Second

// parseTOTPSeed decodes a base32 TOTP seed (spaces, dashes and padding ignored, case-insensitive).
func parseTOTPSeed(seed string) ([]byte, error) {
	s := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(seed))
	if s == "" {
		return nil, errors.New("the TOTP seed is empty")
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil || len(key) < 10 {
		return nil, errors.New("the TOTP seed must be base32 of at least 80 bits")
	}
	return key, nil
}

// totp returns the RFC 6238 code of key at t: HMAC-SHA-1, 6 digits, 30 second steps.
func totp(key []byte, t time.Time) string {
	counter := uint64(t.Unix()) / uint64(totpStep/time.Second) //nolint:gosec // Unix time after 1970
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", code%1_000_000)
}

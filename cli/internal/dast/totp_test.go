package dast

import (
	"testing"
	"time"
)

// RFC 6238 appendix B (SHA-1 seed "12345678901234567890"), the last 6 of the 8 digits.
func TestTOTP(t *testing.T) {
	t.Parallel()
	key, err := parseTOTPSeed("GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ")
	if err != nil {
		t.Fatal(err)
	}
	for unix, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		if got := totp(key, time.Unix(unix, 0)); got != want {
			t.Errorf("totp(%d) = %s, want %s", unix, got, want)
		}
	}
	if _, err := parseTOTPSeed("jbswy3dpehpk3pxp"); err != nil {
		t.Fatalf("lower case seed: %v", err)
	}
	for _, bad := range []string{"", "not base32!", "GEZD"} {
		if _, err := parseTOTPSeed(bad); err == nil {
			t.Errorf("parseTOTPSeed(%q) must fail", bad)
		}
	}
}

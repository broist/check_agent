package auth

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA1 key "12345678901234567890"; the 8-digit
// reference codes modulo 10^6 are the 6-digit codes.
func TestTOTPCodeRFC6238Vectors(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	for _, tc := range []struct {
		unix int64
		want string
	}{
		{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"},
		{1234567890, "005924"}, {2000000000, "279037"}, {20000000000, "353130"},
	} {
		got, err := TOTPCode(secret, TOTPStep(time.Unix(tc.unix, 0)))
		if err != nil || got != tc.want {
			t.Errorf("t=%d: got %q (%v), want %q", tc.unix, got, err, tc.want)
		}
	}
}

func TestVerifyTOTPWindowAndReplay(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil || len(secret) != 32 {
		t.Fatalf("secret %q, %v", secret, err)
	}
	now := time.Unix(1_800_000_000, 0)
	step := TOTPStep(now)
	code, _ := TOTPCode(secret, step)

	matched, ok := VerifyTOTP(secret, code, now, 0)
	if !ok || matched != step {
		t.Fatalf("current code rejected: %d %v", matched, ok)
	}
	if _, ok := VerifyTOTP(secret, code, now, matched); ok {
		t.Fatal("replayed code accepted")
	}
	previous, _ := TOTPCode(secret, step-1)
	if _, ok := VerifyTOTP(secret, previous, now, 0); !ok {
		t.Fatal("previous step (clock skew) rejected")
	}
	if _, ok := VerifyTOTP(secret, previous, now, step); ok {
		t.Fatal("code older than the last used step accepted")
	}
	old, _ := TOTPCode(secret, step-2)
	if _, ok := VerifyTOTP(secret, old, now, 0); ok {
		t.Fatal("code two steps old accepted")
	}
	spaced := code[:3] + " " + code[3:]
	if _, ok := VerifyTOTP(secret, spaced, now, 0); !ok {
		t.Fatal("code with a space rejected")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "12345x"} {
		if _, ok := VerifyTOTP(secret, bad, now, 0); ok {
			t.Fatalf("malformed code %q accepted", bad)
		}
	}
	if _, ok := VerifyTOTP("not base32!", code, now, 0); ok {
		t.Fatal("invalid secret accepted")
	}
}

func TestTOTPURIAndFormatting(t *testing.T) {
	uri := TOTPURI("Monitorozo", "admin@monitor.example", "ABCDEFGHIJKLMNOP")
	for _, part := range []string{"otpauth://totp/Monitorozo:admin@monitor.example?", "secret=ABCDEFGHIJKLMNOP", "issuer=Monitorozo", "digits=6", "period=30"} {
		if !strings.Contains(uri, part) {
			t.Errorf("uri %q misses %q", uri, part)
		}
	}
	if got := FormatTOTPSecret("ABCDEFGHIJ"); got != "ABCD EFGH IJ" {
		t.Fatalf("got %q", got)
	}
}

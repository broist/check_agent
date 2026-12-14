package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 TOTP is defined over HMAC-SHA1; authenticator apps expect it.
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP parameters (RFC 6238): 30 second steps, 6 digits, HMAC-SHA1 — the
// defaults every authenticator app understands without extra parameters.
const (
	TOTPPeriod = 30
	TOTPDigits = 6
	// Accepted clock skew in steps on either side of the current one.
	TOTPSkew = 1
)

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret returns a new random 160-bit secret in base32 (no padding).
func GenerateTOTPSecret() (string, error) {
	data := make([]byte, 20)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return totpEncoding.EncodeToString(data), nil
}

// TOTPStep is the time step number of the given moment.
func TOTPStep(now time.Time) int64 {
	return now.Unix() / TOTPPeriod
}

// TOTPCode computes the code of one time step.
func TOTPCode(secret string, step int64) (string, error) {
	key, err := totpEncoding.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(key) == 0 {
		return "", fmt.Errorf("invalid TOTP secret")
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%1_000_000), nil
}

// VerifyTOTP checks a code against the steps around now. It only accepts a
// step newer than lastStep, so a code that has already been used (or an
// older one) is rejected even within its validity window. On success it
// returns the matched step, which the caller must store as the new lastStep.
func VerifyTOTP(secret, code string, now time.Time, lastStep int64) (int64, bool) {
	code = strings.Join(strings.Fields(code), "")
	if len(code) != TOTPDigits {
		return 0, false
	}
	for _, r := range code {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	current := TOTPStep(now)
	matched, found := int64(0), false
	for step := current - TOTPSkew; step <= current+TOTPSkew; step++ {
		expected, err := TOTPCode(secret, step)
		if err != nil {
			return 0, false
		}
		// Every candidate is compared, so the timing does not tell which one matched.
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 && step > lastStep && !found {
			matched, found = step, true
		}
	}
	return matched, found
}

// TOTPURI is the otpauth:// link an authenticator app imports (from a QR code).
func TOTPURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	query := url.Values{}
	query.Set("secret", secret)
	query.Set("issuer", issuer)
	query.Set("algorithm", "SHA1")
	query.Set("digits", fmt.Sprint(TOTPDigits))
	query.Set("period", fmt.Sprint(TOTPPeriod))
	return "otpauth://totp/" + label + "?" + query.Encode()
}

// FormatTOTPSecret groups the secret by four characters for manual entry.
func FormatTOTPSecret(secret string) string {
	var groups []string
	for len(secret) > 4 {
		groups = append(groups, secret[:4])
		secret = secret[4:]
	}
	return strings.Join(append(groups, secret), " ")
}

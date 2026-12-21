package model

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"time"
	"unicode/utf8"
)

const (
	MaxAppHealthChecks  = 8
	MaxAppHealthItems   = 32
	MaxAppHealthKeyLen  = 40
	MaxAppHealthLabel   = 80
	MaxAppHealthMessage = 300 // characters, as in the application contract
	MaxAppHealthError   = 512
	MaxAppHealthMetaLen = 128
	AppHealthOK         = "ok"
	AppHealthWarning    = "warning"
	AppHealthCritical   = "critical"
	maxAppHealthAge     = 1e9
)

// AppHealthStatus is the latest result of one application health endpoint
// (e.g. AcuSoft GET /api/monitor/health). Error is set when the endpoint
// could not be read (network, HTTP status, invalid JSON); the other
// application fields are then empty.
type AppHealthStatus struct {
	Name        string          `json:"name"`
	URL         string          `json:"url"`
	CheckedAt   time.Time       `json:"checked_at"`
	ResponseMS  float64         `json:"response_ms"`
	StatusCode  int             `json:"status_code"`
	Error       string          `json:"error,omitempty"`
	App         string          `json:"app,omitempty"`
	Version     string          `json:"version,omitempty"`
	Instance    string          `json:"instance,omitempty"`
	GeneratedAt *time.Time      `json:"generated_at,omitempty"`
	Status      string          `json:"status,omitempty"`
	Checks      []AppHealthItem `json:"checks,omitempty"`
}

// AppHealthItem is one entry of the application's checks[] list.
type AppHealthItem struct {
	Key        string   `json:"key"`
	Label      string   `json:"label"`
	Status     string   `json:"status"`
	Message    string   `json:"message"`
	AgeSeconds *float64 `json:"age_seconds,omitempty"`
}

// ValidAppHealthStatus reports whether value is one of ok, warning, critical.
func ValidAppHealthStatus(value string) bool {
	return value == AppHealthOK || value == AppHealthWarning || value == AppHealthCritical
}

// ValidAppHealthKey accepts the stable check slugs ([a-z0-9_]{1,40}).
func ValidAppHealthKey(value string) bool {
	if value == "" || len(value) > MaxAppHealthKeyLen {
		return false
	}
	for _, r := range value {
		if !(r == '_' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// ValidAppHealthText accepts printable UTF-8 without control characters and
// at most limit characters.
func ValidAppHealthText(value string, limit int) bool {
	return utf8.ValidString(value) && utf8.RuneCountInString(value) <= limit &&
		len(value) <= 4*limit && printable(value)
}

func (s AppHealthStatus) Validate() error {
	if !validCheckName(s.Name) {
		return errors.New("invalid application health check name")
	}
	parsed, err := url.ParseRequestURI(s.URL)
	if err != nil || parsed.Host == "" || len(s.URL) > 2048 ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("application health URL must be a redacted http(s) URL")
	}
	if s.CheckedAt.IsZero() || !validRate(s.ResponseMS) || s.StatusCode < 0 || s.StatusCode > 999 {
		return errors.New("invalid application health timing or status code")
	}
	if !ValidAppHealthText(s.Error, MaxAppHealthError) {
		return errors.New("invalid application health error")
	}
	for _, value := range []string{s.App, s.Version, s.Instance} {
		if !ValidAppHealthText(value, MaxAppHealthMetaLen) {
			return errors.New("invalid application health metadata")
		}
	}
	if s.Error != "" {
		if s.Status != "" || len(s.Checks) > 0 {
			return errors.New("a failed application health result must not carry checks")
		}
		return nil
	}
	if !ValidAppHealthStatus(s.Status) {
		return errors.New("invalid application health status")
	}
	if len(s.Checks) > MaxAppHealthItems {
		return fmt.Errorf("too many application health checks: maximum is %d", MaxAppHealthItems)
	}
	seen := make(map[string]bool, len(s.Checks))
	for _, item := range s.Checks {
		if !ValidAppHealthKey(item.Key) || seen[item.Key] {
			return errors.New("invalid or duplicate application health check key")
		}
		seen[item.Key] = true
		if !ValidAppHealthStatus(item.Status) || !ValidAppHealthText(item.Label, MaxAppHealthLabel) ||
			!ValidAppHealthText(item.Message, MaxAppHealthMessage) {
			return errors.New("invalid application health check entry")
		}
		if item.AgeSeconds != nil && (math.IsNaN(*item.AgeSeconds) || math.IsInf(*item.AgeSeconds, 0) ||
			*item.AgeSeconds < 0 || *item.AgeSeconds > maxAppHealthAge) {
			return errors.New("invalid application health check age")
		}
	}
	return nil
}

// Item returns the check entry with the given key.
func (s AppHealthStatus) Item(key string) (AppHealthItem, bool) {
	for _, item := range s.Checks {
		if item.Key == key {
			return item, true
		}
	}
	return AppHealthItem{}, false
}

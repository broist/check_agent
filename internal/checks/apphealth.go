package checks

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/broist/check_agent/internal/config"
	"github.com/broist/check_agent/internal/model"
)

// MaxAppHealthBody bounds the application health response body.
const MaxAppHealthBody = 256 << 10

// AppHealth polls the configured application health endpoints on their own
// interval in the background and keeps the latest result of each, so a slow
// application never delays the regular report cycle. Every report carries
// the cached results; the server evaluates a result once (by CheckedAt).
type AppHealth struct {
	checks []config.AppHealthCheck
	client func(config.AppHealthCheck) *http.Client
	now    func() time.Time

	mu     sync.Mutex
	latest []model.AppHealthStatus
	ready  []bool
}

func NewAppHealth(cfg config.Agent) *AppHealth {
	return &AppHealth{
		checks: cfg.AppHealth, client: appHealthClient, now: time.Now,
		latest: make([]model.AppHealthStatus, len(cfg.AppHealth)),
		ready:  make([]bool, len(cfg.AppHealth)),
	}
}

// RefreshAll polls every endpoint once, in parallel. The agent calls it
// before its first report, so a restart never sends a report without the
// application health section (which would resolve open alerts).
func (a *AppHealth) RefreshAll(ctx context.Context) {
	var wait sync.WaitGroup
	for index := range a.checks {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			a.Refresh(ctx, index)
		}(index)
	}
	wait.Wait()
}

// Run polls every endpoint on its interval until ctx is cancelled (the
// first poll is RefreshAll's).
func (a *AppHealth) Run(ctx context.Context) {
	var wait sync.WaitGroup
	for index := range a.checks {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			ticker := time.NewTicker(a.checks[index].Interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					a.Refresh(ctx, index)
				}
			}
		}(index)
	}
	wait.Wait()
}

// Refresh polls one endpoint and stores the result.
func (a *AppHealth) Refresh(ctx context.Context, index int) {
	definition := a.checks[index]
	status := a.poll(ctx, definition)
	// Error texts include transport and header details: keep them printable
	// so the report always passes server-side validation.
	status.Error = cleanText(status.Error, model.MaxAppHealthError)
	if ctx.Err() != nil {
		return
	}
	a.mu.Lock()
	a.latest[index], a.ready[index] = status, true
	a.mu.Unlock()
}

// Latest returns the newest result of every endpoint polled at least once.
func (a *AppHealth) Latest() []model.AppHealthStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	var result []model.AppHealthStatus
	for index, status := range a.latest {
		if !a.ready[index] {
			continue
		}
		status.Checks = append([]model.AppHealthItem(nil), status.Checks...)
		result = append(result, status)
	}
	return result
}

func appHealthClient(definition config.AppHealthCheck) *http.Client {
	transport := &http.Transport{
		Proxy:                  http.ProxyFromEnvironment,
		DialContext:            (&net.Dialer{Timeout: definition.Timeout}).DialContext,
		TLSHandshakeTimeout:    definition.Timeout,
		ResponseHeaderTimeout:  definition.Timeout,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{Transport: transport, Timeout: definition.Timeout,
		CheckRedirect: sameHostRedirect}
}

// sameHostRedirect follows at most three redirects, only to the same host
// and never from HTTPS to HTTP, so the bearer token cannot leak elsewhere.
func sameHostRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return errors.New("túl sok átirányítás")
	}
	first := via[0].URL
	if !strings.EqualFold(request.URL.Host, first.Host) {
		return errors.New("más kiszolgálóra irányít át")
	}
	if first.Scheme == "https" && request.URL.Scheme != "https" {
		return errors.New("HTTPS-ről HTTP-re irányít át")
	}
	return nil
}

func (a *AppHealth) poll(ctx context.Context, definition config.AppHealthCheck) model.AppHealthStatus {
	safeURL := sanitizedURL(definition.URL)
	status := model.AppHealthStatus{Name: definition.Name, URL: safeURL, CheckedAt: a.now().UTC()}
	checkCtx, cancel := context.WithTimeout(ctx, definition.Timeout)
	defer cancel()
	client := a.client(definition)
	defer client.CloseIdleConnections()
	request, err := http.NewRequestWithContext(checkCtx, http.MethodGet, definition.URL, nil)
	if err != nil {
		status.Error = appHealthError("érvénytelen kérés", err, definition, safeURL)
		return status
	}
	request.Header.Set("Authorization", "Bearer "+definition.Token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "monitorozo-agent")
	started := time.Now()
	response, err := client.Do(request)
	status.ResponseMS = float64(time.Since(started).Microseconds()) / 1000
	if err != nil {
		status.Error = appHealthError("nem érhető el", err, definition, safeURL)
		return status
	}
	defer response.Body.Close()
	status.StatusCode = response.StatusCode
	switch {
	case response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden:
		status.Error = fmt.Sprintf("a token érvénytelen vagy hiányzik (HTTP %d) – ellenőrizd a %s értékét az agent.env-ben és az alkalmazás beállítását", response.StatusCode, definition.TokenEnv)
		return status
	case response.StatusCode == http.StatusNotFound:
		status.Error = "a végpont nem található, vagy az alkalmazásban nincs beállítva a figyelési token (HTTP 404)"
		return status
	case response.StatusCode != http.StatusOK:
		status.Error = fmt.Sprintf("váratlan HTTP-válasz: %d", response.StatusCode)
		return status
	}
	if mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type")); err != nil ||
		(mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json")) {
		status.Error = "a válasz nem JSON (Content-Type: " + truncateUTF8(response.Header.Get("Content-Type"), 80) + ")"
		return status
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxAppHealthBody+1))
	if err != nil {
		status.Error = appHealthError("a válasz nem olvasható", err, definition, safeURL)
		return status
	}
	if len(body) > MaxAppHealthBody {
		status.Error = fmt.Sprintf("a válasz nagyobb, mint %d KiB", MaxAppHealthBody>>10)
		return status
	}
	parsed, err := ParseAppHealth(body)
	if err != nil {
		status.Error = truncateUTF8("érvénytelen állapotjelentés: "+err.Error(), model.MaxAppHealthError)
		return status
	}
	status.App, status.Version, status.Instance = parsed.App, parsed.Version, parsed.Instance
	status.GeneratedAt, status.Status, status.Checks = parsed.GeneratedAt, parsed.Status, parsed.Checks
	return status
}

// appHealthError describes a transport failure without the token and with
// a redacted URL.
func appHealthError(prefix string, err error, definition config.AppHealthCheck, safeURL string) string {
	message := cleanHTTPError(err, definition.URL, safeURL)
	if definition.Token != "" {
		message = strings.ReplaceAll(message, definition.Token, "[token]")
	}
	return truncateUTF8(prefix+": "+message, model.MaxAppHealthError)
}

type appHealthPayload struct {
	App         *string                 `json:"app"`
	Version     *string                 `json:"version"`
	Instance    *string                 `json:"instance"`
	GeneratedAt *string                 `json:"generated_at"`
	Status      *string                 `json:"status"`
	Checks      *[]appHealthItemPayload `json:"checks"`
}

type appHealthItemPayload struct {
	Key        *string  `json:"key"`
	Label      *string  `json:"label"`
	Status     *string  `json:"status"`
	Message    *string  `json:"message"`
	AgeSeconds *float64 `json:"age_seconds"`
}

// ParseAppHealth validates an application health response: exactly one JSON
// object with the contract's fields and types (unknown fields are ignored
// for forward compatibility), known statuses, unique check keys and bounded
// texts. Over-long messages are shortened and line breaks replaced, so the
// result always passes report validation.
func ParseAppHealth(body []byte) (model.AppHealthStatus, error) {
	var result model.AppHealthStatus
	if !utf8.Valid(body) {
		return result, errors.New("a válasz nem érvényes UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	var payload appHealthPayload
	if err := decoder.Decode(&payload); err != nil {
		return result, fmt.Errorf("hibás JSON (%s)", truncateUTF8(err.Error(), 120))
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return result, errors.New("a JSON-objektum után további adat van")
	}
	switch {
	case payload.App == nil || payload.Status == nil || payload.Checks == nil:
		return result, errors.New("hiányzik az app, a status vagy a checks mező")
	case !model.ValidAppHealthStatus(*payload.Status):
		return result, fmt.Errorf("ismeretlen összesített állapot: %q", truncateUTF8(*payload.Status, 20))
	case len(*payload.Checks) > model.MaxAppHealthItems:
		return result, fmt.Errorf("túl sok ellenőrzés (legfeljebb %d)", model.MaxAppHealthItems)
	}
	result.App = cleanText(*payload.App, model.MaxAppHealthMetaLen)
	if result.App == "" {
		return result, errors.New("üres az app mező")
	}
	if payload.Version != nil {
		result.Version = cleanText(*payload.Version, model.MaxAppHealthMetaLen)
	}
	if payload.Instance != nil {
		result.Instance = cleanText(*payload.Instance, model.MaxAppHealthMetaLen)
	}
	if payload.GeneratedAt != nil && *payload.GeneratedAt != "" {
		generated, err := time.Parse(time.RFC3339, *payload.GeneratedAt)
		if err != nil {
			return result, errors.New("a generated_at nem RFC 3339 időpont")
		}
		generated = generated.UTC()
		result.GeneratedAt = &generated
	}
	result.Status = *payload.Status
	seen := make(map[string]bool, len(*payload.Checks))
	for _, raw := range *payload.Checks {
		if raw.Key == nil || raw.Status == nil || raw.Message == nil {
			return model.AppHealthStatus{}, errors.New("egy ellenőrzésből hiányzik a key, a status vagy a message")
		}
		if !model.ValidAppHealthKey(*raw.Key) {
			return model.AppHealthStatus{}, fmt.Errorf("érvénytelen ellenőrzéskulcs: %q", truncateUTF8(*raw.Key, 48))
		}
		if seen[*raw.Key] {
			return model.AppHealthStatus{}, fmt.Errorf("ismétlődő ellenőrzéskulcs: %s", *raw.Key)
		}
		seen[*raw.Key] = true
		if !model.ValidAppHealthStatus(*raw.Status) {
			return model.AppHealthStatus{}, fmt.Errorf("ismeretlen állapot a(z) %s ellenőrzésnél: %q", *raw.Key, truncateUTF8(*raw.Status, 20))
		}
		item := model.AppHealthItem{Key: *raw.Key, Status: *raw.Status,
			Message: cleanText(*raw.Message, model.MaxAppHealthMessage)}
		if raw.Label != nil {
			item.Label = cleanText(*raw.Label, model.MaxAppHealthLabel)
		}
		if item.Label == "" {
			item.Label = item.Key
		}
		if raw.AgeSeconds != nil {
			if *raw.AgeSeconds < 0 || *raw.AgeSeconds > 1e9 {
				return model.AppHealthStatus{}, fmt.Errorf("érvénytelen age_seconds a(z) %s ellenőrzésnél", *raw.Key)
			}
			age := *raw.AgeSeconds
			item.AgeSeconds = &age
		}
		result.Checks = append(result.Checks, item)
	}
	return result, nil
}

// cleanText replaces control characters with spaces, trims, and shortens to
// at most limit characters.
func cleanText(value string, limit int) string {
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, value)
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) <= limit {
		return value
	}
	runes := []rune(value)
	return strings.TrimSpace(string(runes[:limit-1])) + "…"
}

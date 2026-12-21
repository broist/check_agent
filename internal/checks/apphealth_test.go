package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/broist/check_agent/internal/config"
	"github.com/broist/check_agent/internal/model"
)

const sampleHealth = `{
  "app": "acusoft",
  "version": "1.15.0",
  "instance": "AcuWall Kft.",
  "generated_at": "2026-12-21T10:00:00+01:00",
  "status": "critical",
  "future_field": {"ignored": true},
  "checks": [
    {"key": "database", "label": "Adatbázis", "status": "ok", "message": "Elérhető (3 ms)"},
    {"key": "queue", "label": "Háttérsor", "status": "critical", "message": "A háttérsor 12 perce nem dolgozott fel feladatot", "age_seconds": 720},
    {"key": "errors", "label": "Alkalmazáshibák", "status": "warning", "message": "2 új hibacsoport\naz elmúlt 15 percben"}
  ]
}`

func TestParseAppHealthContract(t *testing.T) {
	status, err := ParseAppHealth([]byte(sampleHealth))
	if err != nil {
		t.Fatal(err)
	}
	if status.App != "acusoft" || status.Version != "1.15.0" || status.Status != "critical" ||
		len(status.Checks) != 3 || status.GeneratedAt == nil ||
		!status.GeneratedAt.Equal(time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("unexpected parse result: %+v", status)
	}
	queue, _ := status.Item("queue")
	if queue.AgeSeconds == nil || *queue.AgeSeconds != 720 || queue.Label != "Háttérsor" {
		t.Fatalf("queue entry: %+v", queue)
	}
	errorsItem, _ := status.Item("errors")
	if strings.ContainsAny(errorsItem.Message, "\r\n") {
		t.Fatalf("line break kept: %q", errorsItem.Message)
	}
	long := strings.Repeat("é", 400)
	status, err = ParseAppHealth([]byte(`{"app":"acusoft","status":"ok","checks":[{"key":"x","label":"X","status":"ok","message":"` + long + `"}]}`))
	if err != nil || len([]rune(status.Checks[0].Message)) != model.MaxAppHealthMessage {
		t.Fatalf("long message not shortened: %v", err)
	}
	status.Name, status.URL, status.CheckedAt = "acusoft", "https://cloud.example.test/api/monitor/health", time.Now()
	if err := status.Validate(); err != nil {
		t.Fatalf("parsed result fails report validation: %v", err)
	}
}

func TestParseAppHealthRejectsInvalidResponses(t *testing.T) {
	for name, body := range map[string]string{
		"not json":         `<html>Bejelentkezés</html>`,
		"array":            `[]`,
		"null":             `null`,
		"trailing data":    `{"app":"a","status":"ok","checks":[]} {}`,
		"missing checks":   `{"app":"a","status":"ok"}`,
		"missing app":      `{"status":"ok","checks":[]}`,
		"unknown status":   `{"app":"a","status":"down","checks":[]}`,
		"wrong type":       `{"app":"a","status":"ok","checks":[{"key":"x","status":"ok","message":5}]}`,
		"bad key":          `{"app":"a","status":"ok","checks":[{"key":"Queue!","status":"ok","message":""}]}`,
		"duplicate key":    `{"app":"a","status":"ok","checks":[{"key":"q","status":"ok","message":""},{"key":"q","status":"ok","message":""}]}`,
		"item status":      `{"app":"a","status":"ok","checks":[{"key":"q","status":"unknown","message":""}]}`,
		"missing message":  `{"app":"a","status":"ok","checks":[{"key":"q","status":"ok"}]}`,
		"negative age":     `{"app":"a","status":"ok","checks":[{"key":"q","status":"ok","message":"","age_seconds":-1}]}`,
		"bad generated_at": `{"app":"a","status":"ok","generated_at":"tegnap","checks":[]}`,
		"invalid utf8":     "{\"app\":\"\xff\",\"status\":\"ok\",\"checks\":[]}",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseAppHealth([]byte(body)); err == nil {
				t.Fatal("invalid response accepted")
			}
		})
	}
	var many strings.Builder
	many.WriteString(`{"app":"a","status":"ok","checks":[`)
	for i := 0; i <= model.MaxAppHealthItems; i++ {
		if i > 0 {
			many.WriteString(",")
		}
		many.WriteString(`{"key":"k` + strconv.Itoa(i) + `","status":"ok","message":""}`)
	}
	many.WriteString("]}")
	if _, err := ParseAppHealth([]byte(many.String())); err == nil {
		t.Fatal("too many checks accepted")
	}
}

const testAppToken = "health-token-0123456789abcdef"

func appHealthFixture(t *testing.T, handler http.HandlerFunc) (*AppHealth, *httptest.Server) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	definition := config.AppHealthCheck{Name: "acusoft", URL: server.URL + "/api/monitor/health",
		TokenEnv: "MONITOROZO_APP_HEALTH_TOKEN", Token: testAppToken, Interval: time.Minute, Timeout: 2 * time.Second}
	checker := NewAppHealth(config.Agent{AppHealth: []config.AppHealthCheck{definition}})
	checker.client = func(config.AppHealthCheck) *http.Client {
		client := server.Client()
		client.Timeout = 2 * time.Second
		client.CheckRedirect = sameHostRedirect
		return client
	}
	return checker, server
}

func pollOnce(t *testing.T, checker *AppHealth) model.AppHealthStatus {
	t.Helper()
	if latest := checker.Latest(); len(latest) != 0 {
		t.Fatalf("result before the first poll: %+v", latest)
	}
	checker.RefreshAll(context.Background())
	latest := checker.Latest()
	if len(latest) != 1 {
		t.Fatalf("expected one result, got %+v", latest)
	}
	if strings.Contains(latest[0].Error, testAppToken) {
		t.Fatal("error leaks the token")
	}
	return latest[0]
}

func TestAppHealthPollSendsBearerTokenAndParses(t *testing.T) {
	checker, _ := appHealthFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testAppToken || r.URL.Path != "/api/monitor/health" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(sampleHealth))
	})
	status := pollOnce(t, checker)
	if status.Error != "" || status.StatusCode != 200 || len(status.Checks) != 3 || status.Status != "critical" {
		t.Fatalf("unexpected result: %+v", status)
	}
	if err := status.Validate(); err != nil {
		t.Fatalf("result fails report validation: %v", err)
	}
}

func TestAppHealthEndpointFailures(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{"unauthorized", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusUnauthorized) }, "HTTP 401"},
		{"not configured", func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) }, "HTTP 404"},
		{"server error", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "x", http.StatusBadGateway) }, "502"},
		{"control characters in header", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain;\tcharset=utf-8")
			_, _ = w.Write([]byte("x"))
		}, "nem JSON"},
		{"html", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html></html>"))
		}, "nem JSON"},
		{"invalid json", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"app":"acusoft","status":"ok"`))
		}, "érvénytelen állapotjelentés"},
		{"too large", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"app":"` + strings.Repeat("a", MaxAppHealthBody) + `"}`))
		}, "nagyobb"},
		{"redirect elsewhere", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example.test/steal", http.StatusFound)
		}, "más kiszolgálóra"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			checker, _ := appHealthFixture(t, test.handler)
			status := pollOnce(t, checker)
			if !strings.Contains(status.Error, test.want) || len(status.Checks) != 0 {
				t.Fatalf("error=%q, want substring %q", status.Error, test.want)
			}
			if err := status.Validate(); err != nil {
				t.Fatalf("failure result fails report validation: %v", err)
			}
		})
	}
}

func TestAppHealthUnreachable(t *testing.T) {
	checker, server := appHealthFixture(t, func(http.ResponseWriter, *http.Request) {})
	server.Close()
	status := pollOnce(t, checker)
	if !strings.HasPrefix(status.Error, "nem érhető el") || status.StatusCode != 0 {
		t.Fatalf("unexpected result: %+v", status)
	}
}

func TestSameHostRedirectPolicy(t *testing.T) {
	first, _ := http.NewRequest(http.MethodGet, "https://app.example.test/api/monitor/health", nil)
	for target, allowed := range map[string]bool{
		"https://app.example.test/api/monitor/health/": true,
		"https://other.example.test/":                  false,
		"http://app.example.test/":                     false,
	} {
		next, _ := http.NewRequest(http.MethodGet, target, nil)
		if err := sameHostRedirect(next, []*http.Request{first}); (err == nil) != allowed {
			t.Fatalf("%s: allowed=%v err=%v", target, allowed, err)
		}
	}
}

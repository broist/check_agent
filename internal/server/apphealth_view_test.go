package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/broist/check_agent/internal/model"
)

func TestDashboardShowsApplicationHealth(t *testing.T) {
	app, _, cookie, _ := notificationServer(t)
	now := time.Now().UTC()
	generated := now.Add(-time.Minute)
	age := 720.0
	report := model.Report{AgentID: "node@01", Hostname: "prod-01", Timestamp: now, Sequence: 1,
		AppHealth: []model.AppHealthStatus{{Name: "acusoft", URL: "https://cloud.example.test/api/monitor/health",
			CheckedAt: now, StatusCode: 200, App: "acusoft", Version: "1.15.0", Instance: "AcuWall Kft.",
			GeneratedAt: &generated, Status: "critical", Checks: []model.AppHealthItem{
				{Key: "database", Label: "Adatbázis", Status: "ok", Message: "Elérhető (3 ms)"},
				{Key: "queue", Label: "Háttérsor", Status: "critical", Message: "A háttérsor <12> perce áll", AgeSeconds: &age},
			}}}}
	if err := report.Validate(now, time.Minute, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := app.store.SaveReport(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/api/v1/dashboard?agent=node@01", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	body := response.Body.String()
	for _, want := range []string{"AcuWall Kft.", "acusoft 1.15.0", "Háttérsor", "A háttérsor &lt;12&gt; perce áll",
		`class="app-health bad"`, "12 perc"} {
		if !strings.Contains(body, want) {
			t.Fatalf("dashboard misses %q (status %d)", want, response.Code)
		}
	}
	// A failing endpoint shows the reason.
	report.Sequence, report.Timestamp = 2, now.Add(time.Second)
	report.AppHealth[0] = model.AppHealthStatus{Name: "acusoft", URL: report.AppHealth[0].URL, CheckedAt: now,
		StatusCode: 401, Error: "a token érvénytelen vagy hiányzik (HTTP 401)"}
	if err := app.store.SaveReport(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if body := response.Body.String(); !strings.Contains(body, "Az állapotjelentés nem érhető el: a token érvénytelen") {
		t.Fatal("dashboard misses the endpoint failure")
	}
}

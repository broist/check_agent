package model

import (
	"strings"
	"testing"
	"time"
)

func TestAppHealthStatusValidate(t *testing.T) {
	valid := func() AppHealthStatus {
		return AppHealthStatus{Name: "acusoft", URL: "https://cloud.example.test/api/monitor/health",
			CheckedAt: time.Now(), StatusCode: 200, App: "acusoft", Status: "warning",
			Checks: []AppHealthItem{{Key: "queue", Label: "Háttérsor", Status: "warning", Message: "lassú"}}}
	}
	if err := valid().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*AppHealthStatus){
		"query in URL":     func(s *AppHealthStatus) { s.URL += "?token=x" },
		"no checked_at":    func(s *AppHealthStatus) { s.CheckedAt = time.Time{} },
		"status":           func(s *AppHealthStatus) { s.Status = "down" },
		"key":              func(s *AppHealthStatus) { s.Checks[0].Key = "Queue" },
		"duplicate":        func(s *AppHealthStatus) { s.Checks = append(s.Checks, s.Checks[0]) },
		"message":          func(s *AppHealthStatus) { s.Checks[0].Message = strings.Repeat("x", 301) },
		"control char":     func(s *AppHealthStatus) { s.Checks[0].Label = "a\nb" },
		"error and checks": func(s *AppHealthStatus) { s.Error = "nem érhető el" },
	} {
		t.Run(name, func(t *testing.T) {
			status := valid()
			mutate(&status)
			if err := status.Validate(); err == nil {
				t.Fatal("invalid status accepted")
			}
		})
	}
	report := Report{AgentID: "node-01", Sequence: 1, Timestamp: time.Now(), AppHealth: []AppHealthStatus{valid(), valid()}}
	if err := report.Validate(time.Now(), time.Minute, time.Hour); err == nil {
		t.Fatal("duplicate application health names accepted")
	}
}

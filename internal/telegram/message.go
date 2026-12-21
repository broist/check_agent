package telegram

import (
	"strings"
	"time"
	_ "time/tzdata" // Europe/Budapest on hosts without a zoneinfo database

	"github.com/broist/check_agent/internal/alerts"
	"github.com/broist/check_agent/internal/email"
	"github.com/broist/check_agent/internal/storage"
)

var budapest = loadBudapest()

func loadBudapest() *time.Location {
	location, err := time.LoadLocation("Europe/Budapest")
	if err != nil {
		return time.UTC
	}
	return location
}

// FormatAlert builds the short plain-text Telegram message of an alert
// (severity emoji, machine, rule description, Budapest time, dashboard link).
func FormatAlert(alert storage.Alert, dashboardURL string) string {
	description := alerts.Describe(alert)
	if alert.Target == "" {
		alert.Target = alert.Resource
	}
	state, emoji := "KRITIKUS", "🔴"
	if alert.Severity == "warning" {
		state, emoji = "FIGYELMEZTETÉS", "🟠"
	}
	when := alert.StartedAt
	switch {
	case alert.RuleKey == "test_telegram":
		state, emoji = "TESZT", "🧪"
	case alert.State == "resolved":
		state, emoji = "HELYREÁLLT", "✅"
		if alert.ResolvedAt != nil {
			when = *alert.ResolvedAt
		}
	}
	var text strings.Builder
	text.WriteString(emoji + " " + state + " · " + email.ServerName(alert) + "\n")
	text.WriteString(description.Title + "\n")
	if alert.RuleKey != "test_telegram" && alert.Target != "" {
		text.WriteString(alert.Target + "\n")
	}
	text.WriteString(description.Measurement + "\n")
	label := "Kezdete"
	if alert.State == "resolved" {
		label = "Helyreállt"
	}
	if !when.IsZero() {
		text.WriteString(label + ": " + when.In(budapest).Format("2006. 01. 02. 15:04") + "\n")
	}
	if alert.State == "resolved" && alert.ResolvedAt != nil {
		text.WriteString("Időtartam: " + alert.ResolvedAt.Sub(alert.StartedAt).Round(time.Second).String() + "\n")
	}
	text.WriteString(dashboardURL)
	return text.String()
}

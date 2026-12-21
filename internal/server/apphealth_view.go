package server

import (
	"fmt"
	"math"
	"time"

	"github.com/broist/check_agent/internal/model"
)

// appView is the detail-panel block of one application health endpoint.
type appView struct {
	model.AppHealthStatus
	Level, LevelLabel  string
	Checked, Generated string
	Items              []appItemView
}

type appItemView struct {
	model.AppHealthItem
	Level, StatusLabel, Age string
}

func appLevel(status string) string {
	switch status {
	case model.AppHealthCritical:
		return "bad"
	case model.AppHealthWarning:
		return "warn"
	default:
		return "ok"
	}
}

func appStatusLabel(status string) string {
	switch status {
	case model.AppHealthCritical:
		return "kritikus"
	case model.AppHealthWarning:
		return "figyelmeztetés"
	default:
		return "rendben"
	}
}

func appAge(seconds float64) string {
	value := time.Duration(math.Round(seconds)) * time.Second
	if value < time.Minute {
		return fmt.Sprintf("%d mp", int(value.Seconds()))
	}
	return formatHungarianDuration(value)
}

// appHealthView builds the application blocks and card leaves of a machine
// from the latest report. It shows the current result; alerts are debounced
// separately (app_health_failure_count).
func appHealthView(view *serverView, now time.Time) {
	for _, status := range view.AppHealth {
		item := appView{AppHealthStatus: status, Checked: clock(status.CheckedAt, now)}
		if status.GeneratedAt != nil {
			item.Generated = clock(*status.GeneratedAt, now)
		}
		switch {
		case status.Error != "":
			item.Level, item.LevelLabel = "bad", "nem érhető el"
		default:
			item.Level, item.LevelLabel = appLevel(status.Status), appStatusLabel(status.Status)
		}
		for _, check := range status.Checks {
			entry := appItemView{AppHealthItem: check, Level: appLevel(check.Status), StatusLabel: appStatusLabel(check.Status)}
			if check.AgeSeconds != nil {
				entry.Age = appAge(*check.AgeSeconds)
			}
			item.Items = append(item.Items, entry)
		}
		view.Apps = append(view.Apps, item)
		leaf := leafView{Class: "svc", Text: status.Name, Small: status.Version,
			Title: status.URL + " · " + item.LevelLabel}
		switch item.Level {
		case "bad":
			leaf.Class = "bad"
			view.Broken++
		case "warn":
			leaf.Class = "warn"
			view.ServicesUp++
		default:
			view.ServicesUp++
		}
		view.ServiceLeaves = append(view.ServiceLeaves, leaf)
	}
}

package alerts

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/broist/check_agent/internal/config"
	"github.com/broist/check_agent/internal/model"
	"github.com/broist/check_agent/internal/storage"
)

func appHealthEngine(t *testing.T) (*Engine, *storage.Store) {
	t.Helper()
	store := newTestStore(t)
	return New(store, config.Server{DiskWarningThreshold: 85, DiskCriticalThreshold: 95,
		CPUAlertThreshold: 90, MemoryAlertThreshold: 90, AgentOfflineAfter: 2 * time.Minute}), store
}

func appReport(checkedAt time.Time, status model.AppHealthStatus) model.Report {
	status.Name, status.URL, status.CheckedAt = "acusoft", "https://cloud.example.test/api/monitor/health", checkedAt
	return model.Report{AgentID: "node-01", Hostname: "prod-01", AppHealth: []model.AppHealthStatus{status}}
}

func queueStatus(state, message string) model.AppHealthStatus {
	return model.AppHealthStatus{App: "acusoft", Version: "1.15.0", Status: state, StatusCode: 200,
		Checks: []model.AppHealthItem{
			{Key: "database", Label: "Adatbázis", Status: "ok", Message: "Elérhető (3 ms)"},
			{Key: "queue", Label: "Háttérsor", Status: state, Message: message},
		}}
}

func TestAppHealthDebouncesRepeatedReportsOfTheSamePoll(t *testing.T) {
	engine, store := appHealthEngine(t)
	ctx := context.Background()
	start := time.Now().UTC()
	poll := start
	critical := queueStatus("critical", "A háttérsor 12 perce nem dolgozott fel feladatot")
	// The agent repeats its cached result in every report until the next
	// poll: six reports of one poll must not fire the alert.
	for i := 0; i < 6; i++ {
		if err := engine.EvaluateReport(ctx, appReport(poll, critical), start.Add(time.Duration(i)*10*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	active, _ := store.ActiveAlerts(ctx)
	alert := findAlert(active, RuleAppHealth, "acusoft/queue")
	if alert == nil || alert.State != "pending" || len(active) != 1 {
		t.Fatalf("expected one pending queue alert, got %+v", active)
	}
	// A blip that is ok at the next poll resolves silently.
	if err := engine.EvaluateReport(ctx, appReport(poll.Add(time.Minute), queueStatus("ok", "Fut")), start.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if active, _ := store.ActiveAlerts(ctx); len(active) != 0 {
		t.Fatalf("blip not resolved: %+v", active)
	}
	if pending, _ := store.PendingNotifications(ctx, 10); len(pending) != 0 {
		t.Fatalf("a single blip produced notifications: %+v", pending)
	}
	// Two consecutive non-ok polls fire, with the mapped severity.
	for i := 2; i <= 3; i++ {
		if err := engine.EvaluateReport(ctx, appReport(poll.Add(time.Duration(i)*time.Minute), critical), start.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	active, _ = store.ActiveAlerts(ctx)
	alert = findAlert(active, RuleAppHealth, "acusoft/queue")
	if alert == nil || alert.State != "firing" || alert.Severity != "critical" {
		t.Fatalf("expected firing critical queue alert, got %+v", active)
	}
	described := Describe(WithReport(*alert, appReport(poll, critical)))
	if !strings.Contains(described.Title, "AcuSoft") || !strings.Contains(described.Measurement, "Háttérsor") ||
		!strings.Contains(described.Measurement, "12 perce") || !strings.Contains(described.Action, "queue") {
		t.Fatalf("description: %+v", described)
	}
	pending, _ := store.PendingNotifications(ctx, 10)
	if len(pending) != 1 {
		t.Fatalf("expected one notification, got %+v", pending)
	}
	_ = store.MarkAlertNotification(ctx, pending[0].ID, "sent", start)
	// Recovery at the next ok poll.
	if err := engine.EvaluateReport(ctx, appReport(poll.Add(4*time.Minute), queueStatus("ok", "Fut")), start.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if active, _ := store.ActiveAlerts(ctx); len(active) != 0 {
		t.Fatalf("not recovered: %+v", active)
	}
	pending, _ = store.PendingNotifications(ctx, 10)
	if len(pending) != 1 || pending[0].State != "resolved" {
		t.Fatalf("expected recovery notification, got %+v", pending)
	}
}

func TestAppHealthWarningSeverityAndEscalation(t *testing.T) {
	engine, store := appHealthEngine(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for i := 0; i < 2; i++ {
		_ = engine.EvaluateReport(ctx, appReport(now.Add(time.Duration(i)*time.Minute), queueStatus("warning", "Lassú")), now.Add(time.Duration(i)*time.Minute))
	}
	active, _ := store.ActiveAlerts(ctx)
	if alert := findAlert(active, RuleAppHealth, "acusoft/queue"); alert == nil || alert.Severity != "warning" || alert.State != "firing" {
		t.Fatalf("expected firing warning, got %+v", active)
	}
	_ = engine.EvaluateReport(ctx, appReport(now.Add(2*time.Minute), queueStatus("critical", "Áll")), now.Add(2*time.Minute))
	active, _ = store.ActiveAlerts(ctx)
	if alert := findAlert(active, RuleAppHealth, "acusoft/queue"); alert == nil || alert.Severity != "critical" {
		t.Fatalf("expected escalation, got %+v", active)
	}
}

func TestAppHealthUnreachableAlertKeepsCheckAlerts(t *testing.T) {
	engine, store := appHealthEngine(t)
	ctx := context.Background()
	now := time.Now().UTC()
	critical := queueStatus("critical", "Áll")
	for i := 0; i < 2; i++ {
		_ = engine.EvaluateReport(ctx, appReport(now.Add(time.Duration(i)*time.Minute), critical), now.Add(time.Duration(i)*time.Minute))
	}
	failed := model.AppHealthStatus{StatusCode: 401, Error: "a token érvénytelen vagy hiányzik (HTTP 401)"}
	for i := 2; i < 4; i++ {
		if err := engine.EvaluateReport(ctx, appReport(now.Add(time.Duration(i)*time.Minute), failed), now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	active, _ := store.ActiveAlerts(ctx)
	unreachable := findAlert(active, RuleAppHealthUnreachable, "acusoft")
	if unreachable == nil || unreachable.State != "firing" || unreachable.Severity != "critical" {
		t.Fatalf("expected firing unreachable alert, got %+v", active)
	}
	if queue := findAlert(active, RuleAppHealth, "acusoft/queue"); queue == nil || queue.State != "firing" {
		t.Fatalf("check alert must keep its state while the endpoint fails, got %+v", active)
	}
	described := Describe(WithReport(*unreachable, appReport(now, failed)))
	if described.Title != "Az AcuSoft állapotjelentése nem érhető el" || !strings.Contains(described.Measurement, "HTTP 401") ||
		!strings.Contains(described.Measurement, "cloud.example.test") {
		t.Fatalf("description: %+v", described)
	}
	// A fresh ok result resolves both.
	_ = engine.EvaluateReport(ctx, appReport(now.Add(5*time.Minute), queueStatus("ok", "Fut")), now.Add(5*time.Minute))
	if active, _ := store.ActiveAlerts(ctx); len(active) != 0 {
		t.Fatalf("expected recovery, got %+v", active)
	}
}

func TestAppHealthKeyRemovalAndRestartSafety(t *testing.T) {
	engine, store := appHealthEngine(t)
	ctx := context.Background()
	now := time.Now().UTC()
	critical := queueStatus("critical", "Áll")
	_ = engine.EvaluateReport(ctx, appReport(now, critical), now)
	// A restarted server sees the same poll again: the pending alert must
	// not advance to firing on a result it already counted.
	restarted := New(store, engine.cfg)
	_ = restarted.EvaluateReport(ctx, appReport(now, critical), now.Add(10*time.Second))
	active, _ := store.ActiveAlerts(ctx)
	if alert := findAlert(active, RuleAppHealth, "acusoft/queue"); alert == nil || alert.State != "pending" {
		t.Fatalf("restart advanced the alert: %+v", active)
	}
	// The application stops reporting the key: the alert resolves.
	withoutQueue := queueStatus("ok", "")
	withoutQueue.Checks = withoutQueue.Checks[:1]
	_ = restarted.EvaluateReport(ctx, appReport(now.Add(time.Minute), withoutQueue), now.Add(time.Minute))
	if active, _ := store.ActiveAlerts(ctx); len(active) != 0 {
		t.Fatalf("alert of a removed key not resolved: %+v", active)
	}
	// The endpoint is removed from the agent configuration: alerts resolve.
	_ = restarted.EvaluateReport(ctx, appReport(now.Add(2*time.Minute), critical), now.Add(2*time.Minute))
	_ = restarted.EvaluateReport(ctx, model.Report{AgentID: "node-01"}, now.Add(3*time.Minute))
	if active, _ := store.ActiveAlerts(ctx); len(active) != 0 {
		t.Fatalf("alerts of a removed endpoint not resolved: %+v", active)
	}
}

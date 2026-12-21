package alerts

import (
	"context"
	"strings"

	"github.com/broist/check_agent/internal/model"
	"github.com/broist/check_agent/internal/storage"
)

const (
	// RuleAppHealth is one application check entry (resource "<name>/<key>").
	RuleAppHealth = "app_health"
	// RuleAppHealthUnreachable is the endpoint itself (resource "<name>").
	RuleAppHealthUnreachable = "app_health_unreachable"
)

// AppHealthResource is the alert resource of one application check entry.
func AppHealthResource(name, key string) string { return name + "/" + key }

// appHealthOwner reports whether an alert belongs to the named endpoint.
func appHealthOwner(alert storage.Alert, name string) bool {
	switch alert.RuleKey {
	case RuleAppHealthUnreachable:
		return alert.Resource == name
	case RuleAppHealth:
		return strings.HasPrefix(alert.Resource, name+"/")
	}
	return false
}

// appHealthFresh reports whether status is a new poll result that has not
// been evaluated yet. Reports repeat the agent's cached result until the
// next poll, so counting consecutive failures per report would page on a
// single blip. After a server restart the first sighting is treated as
// already evaluated when the endpoint has open alerts, so a pending alert
// is not advanced by a result it has already counted.
func (e *Engine) appHealthFresh(agentID string, status model.AppHealthStatus, active []storage.Alert) bool {
	key := agentID + "\x00" + status.Name
	e.appMu.Lock()
	defer e.appMu.Unlock()
	last, known := e.appSeen[key]
	if known && !status.CheckedAt.After(last) {
		return false
	}
	e.appSeen[key] = status.CheckedAt
	if !known {
		for _, alert := range active {
			if alert.AgentID == agentID && appHealthOwner(alert, status.Name) {
				return false
			}
		}
	}
	return true
}

// appHealthRules evaluates the fresh application health results of a
// report. Results already evaluated produce no rules; their open alerts are
// added to seen so they keep their state. While the endpoint is failing the
// per-check alerts are kept as they are (their state is unknown).
func (e *Engine) appHealthRules(ctx context.Context, report model.Report, seen map[string]bool) ([]storage.RuleEvaluation, error) {
	if len(report.AppHealth) == 0 {
		return nil, nil
	}
	active, err := e.store.ActiveAlerts(ctx)
	if err != nil {
		return nil, err
	}
	keep := func(name string, rules ...string) {
		for _, alert := range active {
			if alert.AgentID != report.AgentID || !appHealthOwner(alert, name) {
				continue
			}
			for _, rule := range rules {
				if alert.RuleKey == rule {
					seen[ruleKey(alert.RuleKey, alert.Resource)] = true
				}
			}
		}
	}
	var rules []storage.RuleEvaluation
	for _, status := range report.AppHealth {
		if !e.appHealthFresh(report.AgentID, status, active) {
			keep(status.Name, RuleAppHealth, RuleAppHealthUnreachable)
			continue
		}
		rules = append(rules, storage.RuleEvaluation{
			AgentID: report.AgentID, RuleKey: RuleAppHealthUnreachable, Resource: status.Name,
			Severity: "critical", Value: float64(status.StatusCode), Threshold: 200,
			Violated: status.Error != "", Consecutive: e.cfg.AppHealthFailureCount,
		})
		if status.Error != "" {
			keep(status.Name, RuleAppHealth)
			continue
		}
		for _, item := range status.Checks {
			severity, value := "warning", 0.0
			switch item.Status {
			case model.AppHealthWarning:
				value = 1
			case model.AppHealthCritical:
				severity, value = "critical", 2
			}
			rules = append(rules, storage.RuleEvaluation{
				AgentID: report.AgentID, RuleKey: RuleAppHealth,
				Resource: AppHealthResource(status.Name, item.Key), Severity: severity,
				Value: value, Threshold: 1, Violated: item.Status != model.AppHealthOK,
				Consecutive: e.cfg.AppHealthFailureCount,
			})
		}
	}
	return rules, nil
}

// appHealthResolvable decides whether an open app health alert that got no
// evaluation in this report can be resolved: the endpoint was removed from
// the agent configuration, or (for a check entry) a fresh, successful
// result no longer lists the key.
func appHealthResolvable(alert storage.Alert, report model.Report) bool {
	for _, status := range report.AppHealth {
		if appHealthOwner(alert, status.Name) {
			return alert.RuleKey == RuleAppHealth && status.Error == ""
		}
	}
	return true
}

// appHealthContext fills the display fields of an app health alert from the
// latest report: the check label and message, or the endpoint URL and the
// failure reason.
func appHealthContext(a storage.Alert, report model.Report) storage.Alert {
	for _, status := range report.AppHealth {
		if !appHealthOwner(a, status.Name) {
			continue
		}
		a.Application = status.App
		if a.RuleKey == RuleAppHealthUnreachable {
			a.Target, a.Detail = status.URL, status.Error
			return a
		}
		key := strings.TrimPrefix(a.Resource, status.Name+"/")
		if item, ok := status.Item(key); ok {
			a.Target = item.Label
			a.Detail = labelAppHealthStatus(item.Status) + " · " + item.Message
		}
		return a
	}
	return a
}

func labelAppHealthStatus(value string) string {
	switch value {
	case model.AppHealthOK:
		return "rendben"
	case model.AppHealthWarning:
		return "figyelmeztetés"
	case model.AppHealthCritical:
		return "kritikus"
	}
	return value
}

// appHealthAction gives a hint for the well-known AcuSoft check keys; the
// key set is open-ended, unknown keys get the generic advice.
func appHealthAction(resource string) string {
	key := resource
	if slash := strings.LastIndex(resource, "/"); slash >= 0 {
		key = resource[slash+1:]
	}
	const generic = "A gépen, az AcuSoft könyvtárában nézd meg a konténerek állapotát (docker compose ps) és az alkalmazás naplóját (docker compose logs app --tail 200, storage/logs/laravel.log)."
	switch key {
	case "database":
		return "Az adatbázis nem érhető el vagy lassú. A gépen: docker compose ps, docker compose logs postgres --tail 100; ellenőrizd a lemezhelyet (df -h). " + generic
	case "cache":
		return "A gyorsítótár (Redis) nem érhető el. A gépen: docker compose ps, docker compose logs redis --tail 100. " + generic
	case "queue", "failed_jobs":
		return "A háttérsor nem dolgozik vagy sok feladat hibára futott. A gépen: docker compose logs queue --tail 100, a hibás feladatok: docker compose exec app php artisan queue:failed. Szükség esetén indítsd újra a sorfeldolgozót: docker compose restart queue."
	case "scheduler":
		return "Az ütemező (scheduler) nem fut. A gépen: docker compose logs scheduler --tail 100, majd docker compose restart scheduler."
	case "office_sandbox":
		return "Az irodai dokumentumokat kezelő elkülönített konténer (office-sandbox) nem működik. A gépen: docker compose logs office-sandbox --tail 100, majd docker compose restart office-sandbox."
	case "reverb":
		return "A valós idejű kapcsolat (Reverb) nem működik. A gépen: docker compose logs reverb --tail 100, majd docker compose restart reverb."
	case "errors":
		return "Új alkalmazáshibák jelentek meg. Nézd meg az AcuSoft hibanaplóját (storage/logs/laravel.log) a jelzett időszakban."
	}
	return generic
}

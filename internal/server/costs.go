package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/broist/check_agent/internal/awsapi"
	"github.com/broist/check_agent/internal/awscost"
	"github.com/broist/check_agent/internal/mnb"
	"github.com/broist/check_agent/internal/storage"
)

const (
	costCurrency = "USD"
	// How often the loop checks whether a refresh is due (the schedule
	// itself is persisted, so restarts do not cause extra billed requests).
	costTick = 10 * time.Minute
	// A failed refresh is retried after this, not after the full interval.
	costRetryAfter = time.Hour
	// Manual refreshes ("Frissítés most") at most this often.
	costManualGap = 15 * time.Minute
	// Days of MNB rates fetched before the first shown month, so the first
	// month has a valid rate even when it starts on a holiday.
	rateLeadDays = 12
)

// costService holds the Cost Explorer and MNB clients. The clients are
// templates: every refresh copies them so request counting stays per run.
type costService struct {
	mu   sync.Mutex // one refresh at a time
	api  awscost.Client
	mnb  mnb.Client
	last string // last MNB error (not fatal, shown on the page)
	lmu  sync.Mutex
}

func (c *costService) rateError() string {
	c.lmu.Lock()
	defer c.lmu.Unlock()
	return c.last
}

func (c *costService) setRateError(message string) {
	c.lmu.Lock()
	c.last = message
	c.lmu.Unlock()
}

func (s *Server) costsEnabled() bool {
	return s.cfg.Costs.Enabled && s.costs.api.Credentials.Valid()
}

func (s *Server) runCosts(ctx context.Context) {
	// refresh_interval 0: manual only, no background requests at all.
	if !s.costsEnabled() || s.cfg.Costs.RefreshInterval <= 0 {
		return
	}
	check := func() {
		if _, err := s.refreshCosts(ctx, time.Now(), false); err != nil && ctx.Err() == nil &&
			!errors.Is(err, errCostsNotDue) {
			s.logger.Error("aws cost refresh failed", "error", err)
		}
	}
	check()
	ticker := time.NewTicker(costTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			check()
		}
	}
}

var (
	errCostsNotDue  = errors.New("cost refresh not due")
	errCostsBusy    = errors.New("cost refresh already running")
	errCostsTooSoon = errors.New("cost refresh too soon")
)

// refreshCosts reads Cost Explorer and MNB and stores the result. Without
// force it only runs when the persisted schedule says it is due. It returns
// the number of billed Cost Explorer requests made.
func (s *Server) refreshCosts(ctx context.Context, now time.Time, force bool) (int, error) {
	if !s.costs.mu.TryLock() {
		return 0, errCostsBusy
	}
	defer s.costs.mu.Unlock()
	now = now.UTC()
	stateCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	state, err := s.store.CostRefreshState(stateCtx)
	cancel()
	if err != nil {
		return 0, err
	}
	if force {
		if now.Sub(state.AttemptedAt) < costManualGap {
			return 0, errCostsTooSoon
		}
	} else if s.cfg.Costs.RefreshInterval <= 0 || !costRefreshDue(state, now, s.cfg.Costs.RefreshInterval) {
		return 0, errCostsNotDue
	}

	runCtx, cancelRun := context.WithTimeout(ctx, 3*time.Minute)
	defer cancelRun()
	client := s.costs.api
	client.Calls = 0
	refreshErr := s.collectCosts(runCtx, &client, now)
	message := ""
	if refreshErr != nil {
		message = costErrorText(refreshErr)
	}
	recordCtx, cancelRecord := context.WithTimeout(ctx, 10*time.Second)
	defer cancelRecord()
	if err := s.store.RecordCostRefresh(recordCtx, now, message, client.Calls); err != nil {
		s.logger.Error("record cost refresh failed", "error", err)
	}
	s.refreshRates(runCtx, now)
	if refreshErr == nil {
		s.logger.Info("aws costs refreshed", "requests", client.Calls)
		s.checkBudget(runCtx, now)
	}
	return client.Calls, refreshErr
}

func costRefreshDue(state storage.CostRefresh, now time.Time, interval time.Duration) bool {
	if state.AttemptedAt.IsZero() {
		return true
	}
	if state.Error != "" {
		return now.Sub(state.AttemptedAt) >= min(costRetryAfter, interval)
	}
	return now.Sub(state.AttemptedAt) >= interval
}

// costRange is the queried period: the first day of the oldest shown month
// up to (exclusive) tomorrow.
func costRange(now time.Time, months int) (time.Time, time.Time) {
	now = now.UTC()
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -(months - 1), 0)
	end := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1)
	return first, end
}

func (s *Server) collectCosts(ctx context.Context, client *awscost.Client, now time.Time) error {
	from, to := costRange(now, s.cfg.Costs.Months)
	records, statuses, err := client.MonthlyByTwo(ctx, from, to, "SERVICE", "RECORD_TYPE", nil)
	if err != nil {
		return err
	}
	usage, _, err := client.MonthlyByTwo(ctx, from, to, "SERVICE", "USAGE_TYPE", awscost.UsageOnly())
	if err != nil {
		return err
	}
	current := now.Format("2006-01")
	months := make([]storage.CostMonth, 0, len(statuses))
	for _, status := range statuses {
		months = append(months, storage.CostMonth{Month: status.Month, Estimated: status.Estimated})
	}
	lines := make([]storage.CostLine, 0, len(records))
	monthToDate := 0.0
	for _, line := range records {
		lines = append(lines, storage.CostLine{Month: line.Month, Service: line.Keys[0],
			RecordType: line.Keys[1], Amount: line.Amount})
		if line.Month == current {
			monthToDate += line.Amount
		}
	}
	items := make([]storage.CostUsage, 0, len(usage))
	for _, line := range usage {
		items = append(items, storage.CostUsage{Month: line.Month, Service: line.Keys[0],
			UsageType: line.Keys[1], Amount: line.Amount})
	}
	// Forecast the rest of the month (from tomorrow) and add what is already
	// spent: the AWS console's "forecasted month-end cost".
	nextMonth := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, 1, 0)
	remainder, forecastErr := client.Forecast(ctx, to, nextMonth)
	switch {
	case forecastErr == nil:
		total := monthToDate + remainder
		setForecast(&months, current, &total)
	case errors.Is(forecastErr, awscost.ErrNoForecast):
		if !to.Before(nextMonth) { // last day: the month-to-date is the total
			total := monthToDate
			setForecast(&months, current, &total)
		}
	default:
		s.logger.Warn("aws cost forecast failed", "error", forecastErr)
	}
	storeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return s.store.ReplaceCostMonths(storeCtx, months, lines, items, now)
}

func setForecast(months *[]storage.CostMonth, month string, value *float64) {
	for index := range *months {
		if (*months)[index].Month == month {
			(*months)[index].Forecast = value
			return
		}
	}
	*months = append(*months, storage.CostMonth{Month: month, Estimated: true, Forecast: value})
}

// refreshRates loads the MNB USD rates of the shown period. Failures only
// leave the stored rates in use.
func (s *Server) refreshRates(ctx context.Context, now time.Time) {
	from, _ := costRange(now, s.cfg.Costs.Months)
	rates, err := s.costs.mnb.Rates(ctx, costCurrency, from.AddDate(0, 0, -rateLeadDays), now)
	if err == nil && len(rates) == 0 {
		err = errors.New("az MNB nem adott árfolyamot")
	}
	if err != nil {
		s.costs.setRateError(err.Error())
		s.logger.Warn("mnb exchange rates failed", "error", err)
		return
	}
	stored := make([]storage.ExchangeRate, 0, len(rates))
	for _, rate := range rates {
		stored = append(stored, storage.ExchangeRate{Date: rate.Date, HUF: rate.HUF})
	}
	saveCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.store.SaveExchangeRates(saveCtx, costCurrency, stored); err != nil {
		s.costs.setRateError(err.Error())
		s.logger.Error("save exchange rates failed", "error", err)
		return
	}
	s.costs.setRateError("")
}

func costErrorText(err error) string {
	switch code := awsapi.ErrorCode(err); {
	case awsapi.IsAccessDenied(err):
		return "Hozzáférés megtagadva: az IAM-szabályzatból hiányzik a ce:GetCostAndUsage / ce:GetCostForecast jog, vagy a kulcs érvénytelen. (" + err.Error() + ")"
	case code == "DataUnavailableException":
		return "A Cost Explorer még nem ad adatot. Nyisd meg egyszer a konzolban (Billing → Cost Explorer); az első bekapcsolás után kb. 24 óra kell. (" + err.Error() + ")"
	case code == "LimitExceededException" || code == "ThrottlingException":
		return "Az AWS átmenetileg korlátozza a lekérdezéseket, később újra próbálkozik. (" + err.Error() + ")"
	}
	return err.Error()
}

// checkBudget emails once per month and level when the month's cost or its
// forecast reaches the configured budget.
func (s *Server) checkBudget(ctx context.Context, now time.Time) {
	budget := s.cfg.Costs.MonthlyBudgetUSD
	if budget <= 0 || !s.cfg.SMTP.Enabled {
		return
	}
	month := now.UTC().Format("2006-01")
	snapshot, err := s.store.Costs(ctx, month)
	if err != nil {
		s.logger.Error("load costs for budget failed", "error", err)
		return
	}
	spent, forecast := 0.0, 0.0
	for _, line := range snapshot.Lines {
		if line.Month == month {
			spent += line.Amount
		}
	}
	for _, status := range snapshot.Months {
		if status.Month == month && status.Forecast != nil {
			forecast = *status.Forecast
		}
	}
	level, value, severity := "", 0.0, ""
	switch {
	case spent >= budget:
		level, value, severity = "exceeded", spent, "critical"
	case forecast >= budget:
		level, value, severity = "forecast", forecast, "warning"
	default:
		return
	}
	if sent, err := s.store.BudgetNoticeSent(ctx, month, level); err != nil || sent {
		if err != nil {
			s.logger.Error("budget notice lookup failed", "error", err)
		}
		return
	}
	prefs, err := s.notificationPreferences(ctx)
	if err != nil {
		s.logger.Error("load notification preferences failed", "error", err)
		return
	}
	if !prefs.Enabled || (severity == "warning" && !prefs.Warnings) {
		return
	}
	alert := storage.Alert{
		AgentID: "aws", Hostname: "AWS-fiók", RuleKey: "aws_budget_" + level, Resource: month,
		Target: hungarianMonth(month), Severity: severity, State: "firing",
		Value: value, Threshold: budget, StartedAt: now.UTC(),
	}
	if err := s.mailer.SendTo(alert, strings.TrimRight(s.cfg.PublicURL, "/")+"/koltsegek", prefs.Recipient); err != nil {
		s.logger.Error("budget email failed", "error", err)
		return
	}
	if err := s.store.MarkBudgetNotice(ctx, month, level, value, budget, now); err != nil {
		s.logger.Error("mark budget notice failed", "error", err)
	}
}

// costsPage renders /koltsegek.
func (s *Server) costsPage(w http.ResponseWriter, r *http.Request) {
	session, _ := s.sessions.Get(r)
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	now := time.Now()
	if s.costsNow != nil {
		now = s.costsNow()
	}
	view, err := s.costsView(ctx, now, r.URL.Query().Get("honap"))
	if err != nil {
		s.logger.Error("build costs view failed", "error", err)
		http.Error(w, "A költségadatok nem tölthetők be.", http.StatusInternalServerError)
		return
	}
	view.CSRF = session.CSRF
	view.Notice = costNotice(r.URL.Query().Get("frissites"))
	s.render(w, "costs", view)
}

// refreshCostsNow handles the "Frissítés most" button.
func (s *Server) refreshCostsNow(w http.ResponseWriter, r *http.Request) {
	session, ok := s.sessions.Get(r)
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if !ok || !s.validOrigin(r) || r.ParseForm() != nil ||
		subtle.ConstantTimeCompare([]byte(session.CSRF), []byte(r.FormValue("csrf_token"))) != 1 {
		http.Error(w, "érvénytelen CSRF token", http.StatusForbidden)
		return
	}
	result := "ok"
	if !s.costsEnabled() {
		result = "ki"
	} else if _, err := s.refreshCosts(r.Context(), time.Now(), true); err != nil {
		switch {
		case errors.Is(err, errCostsTooSoon):
			result = "korai"
		case errors.Is(err, errCostsBusy):
			result = "fut"
		default:
			result = "hiba"
			s.logger.Error("manual aws cost refresh failed", "error", err)
		}
	}
	target := "/koltsegek?frissites=" + result
	if month := r.FormValue("honap"); validMonth(month) {
		target += "&honap=" + month
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func costNotice(code string) *pageNotice {
	switch code {
	case "ok":
		return &pageNotice{Class: "ok", Text: "A költségadatok frissültek."}
	case "korai":
		return &pageNotice{Class: "warn", Text: fmt.Sprintf("Kézi frissítés legfeljebb %d percenként lehet (minden lekérdezés díjköteles).", int(costManualGap.Minutes()))}
	case "fut":
		return &pageNotice{Class: "warn", Text: "Egy frissítés éppen fut, nézz vissza egy perc múlva."}
	case "hiba":
		return &pageNotice{Class: "bad", Text: "A frissítés nem sikerült, a részleteket lent látod."}
	case "ki":
		return &pageNotice{Class: "warn", Text: "A költséglekérdezés nincs bekapcsolva."}
	}
	return nil
}

type pageNotice struct{ Class, Text string }

func validMonth(value string) bool {
	_, err := time.Parse("2006-01", value)
	return err == nil && len(value) == 7
}

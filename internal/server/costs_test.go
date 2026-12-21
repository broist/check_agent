package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/broist/check_agent/internal/awscost"
	"github.com/broist/check_agent/internal/config"
	"github.com/broist/check_agent/internal/lightsail"
	"github.com/broist/check_agent/internal/mnb"
	"github.com/broist/check_agent/internal/storage"
)

// fakeAWSCosts answers GetCostAndUsage / GetCostForecast like Cost Explorer.
type fakeAWSCosts struct {
	mu       sync.Mutex
	calls    map[string]int
	filters  []string
	services string // JSON of the SERVICE x RECORD_TYPE groups of the current month
}

func (f *fakeAWSCosts) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIATEST/") ||
			!strings.Contains(r.Header.Get("Authorization"), "/us-east-1/ce/aws4_request") {
			t.Errorf("request not signed for ce/us-east-1: %q", r.Header.Get("Authorization"))
		}
		operation := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "AWSInsightsIndexService.")
		f.mu.Lock()
		f.calls[operation]++
		f.mu.Unlock()
		var input map[string]any
		_ = json.Unmarshal(body, &input)
		switch operation {
		case "GetCostAndUsage":
			groups := input["GroupBy"].([]any)
			second := groups[1].(map[string]any)["Key"]
			if filter, ok := input["Filter"]; ok {
				encoded, _ := json.Marshal(filter)
				f.mu.Lock()
				f.filters = append(f.filters, string(encoded))
				f.mu.Unlock()
			}
			if second == "RECORD_TYPE" {
				// Two pages: October+November, then December.
				if input["NextPageToken"] == nil {
					_, _ = io.WriteString(w, `{"ResultsByTime":[
						{"TimePeriod":{"Start":"2026-10-01"},"Estimated":false,"Groups":[
							{"Keys":["Amazon Lightsail","Usage"],"Metrics":{"UnblendedCost":{"Amount":"30.0","Unit":"USD"}}},
							{"Keys":["Amazon Route 53","Usage"],"Metrics":{"UnblendedCost":{"Amount":"0.5","Unit":"USD"}}}]},
						{"TimePeriod":{"Start":"2026-11-01"},"Estimated":false,"Groups":[
							{"Keys":["Amazon Lightsail","Usage"],"Metrics":{"UnblendedCost":{"Amount":"33.5","Unit":"USD"}}},
							{"Keys":["Amazon Lightsail","Credit"],"Metrics":{"UnblendedCost":{"Amount":"-5","Unit":"USD"}}},
							{"Keys":["Amazon Route 53","Usage"],"Metrics":{"UnblendedCost":{"Amount":"0.5","Unit":"USD"}}}]}],
						"NextPageToken":"p2"}`)
					return
				}
				_, _ = io.WriteString(w, `{"ResultsByTime":[{"TimePeriod":{"Start":"2026-12-01"},"Estimated":true,"Groups":`+f.services+`}]}`)
				return
			}
			_, _ = io.WriteString(w, `{"ResultsByTime":[
				{"TimePeriod":{"Start":"2026-11-01"},"Groups":[
					{"Keys":["Amazon Lightsail","EUN1-BundleUsage:2.0"],"Metrics":{"UnblendedCost":{"Amount":"31","Unit":"USD"}}},
					{"Keys":["Amazon Lightsail","EUN1-LS:SnapshotUsage"],"Metrics":{"UnblendedCost":{"Amount":"2.5","Unit":"USD"}}}]},
				{"TimePeriod":{"Start":"2026-12-01"},"Groups":[
					{"Keys":["AWS Cost Explorer","USE1-APIRequest"],"Metrics":{"UnblendedCost":{"Amount":"0.03","Unit":"USD"}}}]}]}`)
		case "GetCostForecast":
			_, _ = io.WriteString(w, `{"Total":{"Amount":"29.0","Unit":"USD"}}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"__type":"UnknownOperationException","message":"no"}`)
		}
	}
}

const mnbResponse = `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><GetExchangeRatesResponse xmlns="http://www.mnb.hu/webservices/"><GetExchangeRatesResult>&lt;MNBExchangeRates&gt;&lt;Day date="2026-12-01"&gt;&lt;Rate unit="1" curr="USD"&gt;337,46000&lt;/Rate&gt;&lt;/Day&gt;&lt;Day date="2026-11-27"&gt;&lt;Rate unit="1" curr="USD"&gt;340,00&lt;/Rate&gt;&lt;/Day&gt;&lt;Day date="2026-10-31"&gt;&lt;Rate unit="1" curr="USD"&gt;350,00000&lt;/Rate&gt;&lt;/Day&gt;&lt;/MNBExchangeRates&gt;</GetExchangeRatesResult></GetExchangeRatesResponse></s:Body></s:Envelope>`

func costServer(t *testing.T, budget float64) (*Server, *recipientMailer, *http.Cookie, string, *fakeAWSCosts) {
	t.Helper()
	app, mailer, cookie, csrf := notificationServer(t)
	fake := &fakeAWSCosts{calls: map[string]int{}, services: `[
		{"Keys":["Amazon Lightsail","Usage"],"Metrics":{"UnblendedCost":{"Amount":"12.25","Unit":"USD"}}},
		{"Keys":["AWS Cost Explorer","Usage"],"Metrics":{"UnblendedCost":{"Amount":"0.03","Unit":"USD"}}}]`}
	ce := httptest.NewServer(fake.handler(t))
	t.Cleanup(ce.Close)
	rates := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("SOAPAction") == "" {
			t.Error("MNB request without SOAPAction")
		}
		_, _ = io.WriteString(w, mnbResponse)
	}))
	t.Cleanup(rates.Close)
	app.cfg.Costs = config.Costs{Enabled: true, RefreshInterval: 12 * time.Hour, Months: 3, MonthlyBudgetUSD: budget}
	app.costs.api = awscost.Client{Endpoint: ce.URL + "/",
		Credentials: lightsail.Credentials{AccessKeyID: "AKIATEST", SecretAccessKey: "secret"}}
	app.costs.mnb = mnb.Client{Endpoint: rates.URL}
	if err := app.store.SaveNotificationPreferences(context.Background(), storage.NotificationPreferences{
		Enabled: true, Recipient: "ops@example.com", Warnings: true, Recovery: true}); err != nil {
		t.Fatal(err)
	}
	return app, mailer, cookie, csrf, fake
}

func TestCostsPageShowsAllServicesInUSDAndHUF(t *testing.T) {
	app, _, cookie, _, fake := costServer(t, 0)
	if page := getPage(app, cookie, "/koltsegek"); !strings.Contains(page, "Még nincs költségadat") {
		t.Fatal("empty state missing before the first refresh")
	}
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	app.costsNow = func() time.Time { return now.Add(2 * time.Hour) }
	calls, err := app.refreshCosts(context.Background(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 4 || fake.calls["GetCostAndUsage"] != 3 || fake.calls["GetCostForecast"] != 1 {
		t.Fatalf("billed calls = %d, by operation %v", calls, fake.calls)
	}
	if len(fake.filters) != 1 || !strings.Contains(fake.filters[0], `"Not"`) || !strings.Contains(fake.filters[0], "Credit") {
		t.Fatalf("usage-type query must exclude credits/tax: %v", fake.filters)
	}

	// The persisted schedule prevents a second (billed) run after a restart.
	if _, err := app.refreshCosts(context.Background(), now.Add(time.Hour), false); err != errCostsNotDue {
		t.Fatalf("second refresh = %v, want not due", err)
	}

	page := getPage(app, cookie, "/koltsegek")
	for _, want := range []string{
		"AWS-költségek", "Amazon Lightsail", "Amazon Route 53", "AWS Cost Explorer",
		"12,28 USD",                      // December so far (12.25 + 0.03)
		"41,28 USD",                      // forecast: 12.28 so far + 29 remainder
		"4 144 Ft",                       // 12.28 USD at 337.46 (latest rate, current month)
		"337,46 Ft/USD",                  // current-month rate
		"340,00 Ft/USD",                  // November: rate valid on Nov 30 (published Nov 27)
		"350,00 Ft/USD",                  // October: rate of Oct 31
		"Jóváírás (credit)", "−5,00 USD", // credit row
	} {
		if !strings.Contains(page, want) {
			t.Errorf("costs page misses %q", want)
		}
	}
	if !strings.Contains(page, `<em class="tag new">új</em>`) {
		t.Error("AWS Cost Explorer appeared this month and must be tagged new")
	}
	if !strings.Contains(page, "ebben a hónapban nincs") {
		t.Error("Route 53 has no cost in December and must be tagged")
	}
	if strings.Contains(page, `style="`) {
		t.Error("inline styles break the CSP")
	}

	november := getPage(app, cookie, "/koltsegek?honap=2026-11")
	for _, want := range []string{"2026. november részletesen", "Gépcsomag (példány óradíja)", "EUN1-BundleUsage:2.0",
		"Pillanatkép-tárhely", "29,00 USD", "Lezárt hónap."} {
		if !strings.Contains(november, want) {
			t.Errorf("November page misses %q", want)
		}
	}
	// November: 33.5 + 0.5 - 5 = 29 USD; the forecast cards are only for the current month.
	if strings.Contains(november, "VÁRHATÓ HÓ VÉGÉN") {
		t.Error("forecast shown for a closed month")
	}
}

func TestCostRefreshReplacesWholeMonths(t *testing.T) {
	app, _, cookie, _, fake := costServer(t, 0)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if _, err := app.refreshCosts(context.Background(), now, false); err != nil {
		t.Fatal(err)
	}
	// The Cost Explorer usage is gone from December (e.g. a cancelled
	// service): the next refresh must drop it, not keep the old amount.
	fake.services = `[{"Keys":["Amazon Lightsail","Usage"],"Metrics":{"UnblendedCost":{"Amount":"14","Unit":"USD"}}}]`
	if _, err := app.refreshCosts(context.Background(), now.Add(13*time.Hour), false); err != nil {
		t.Fatal(err)
	}
	snapshot, err := app.store.Costs(context.Background(), "2026-12")
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Lines) != 1 || snapshot.Lines[0].Service != "Amazon Lightsail" || snapshot.Lines[0].Amount != 14 {
		t.Fatalf("December lines = %+v", snapshot.Lines)
	}
	state, _ := app.store.CostRefreshState(context.Background())
	if state.Requests != 8 {
		t.Fatalf("request counter = %d, want 8", state.Requests)
	}
	if page := getPage(app, cookie, "/koltsegek"); !strings.Contains(page, "8 db ≈ 0,08 USD") {
		t.Error("the page must show the billed request count")
	}
}

func TestManualCostRefreshIsRateLimitedAndCSRFProtected(t *testing.T) {
	app, _, cookie, csrf, fake := costServer(t, 0)
	post := func(token string) *httptest.ResponseRecorder {
		form := url.Values{"csrf_token": {token}, "honap": {"2026-11"}}
		request := httptest.NewRequest("POST", "/api/v1/costs/refresh", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "http://example.test")
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	if response := post("wrong"); response.Code != http.StatusForbidden {
		t.Fatalf("wrong CSRF = %d", response.Code)
	}
	if response := post(csrf); response.Header().Get("Location") != "/koltsegek?frissites=ok&honap=2026-11" {
		t.Fatalf("first manual refresh redirect = %q", response.Header().Get("Location"))
	}
	if response := post(csrf); response.Header().Get("Location") != "/koltsegek?frissites=korai&honap=2026-11" {
		t.Fatalf("second manual refresh redirect = %q", response.Header().Get("Location"))
	}
	if fake.calls["GetCostForecast"] != 1 {
		t.Fatalf("rate limited refresh still called AWS: %v", fake.calls)
	}
}

func TestBudgetEmailOncePerMonthAndLevel(t *testing.T) {
	app, mailer, cookie, _, fake := costServer(t, 40)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if _, err := app.refreshCosts(context.Background(), now, false); err != nil {
		t.Fatal(err)
	}
	// Forecast 41.28 >= 40: one warning email.
	if mailer.calls != 1 || mailer.recipient != "ops@example.com" {
		t.Fatalf("budget forecast email calls=%d recipient=%q", mailer.calls, mailer.recipient)
	}
	if _, err := app.refreshCosts(context.Background(), now.Add(13*time.Hour), false); err != nil {
		t.Fatal(err)
	}
	if mailer.calls != 1 {
		t.Fatalf("forecast email repeated: %d", mailer.calls)
	}
	// Spending reaches the budget: one more (critical) email.
	fake.services = `[{"Keys":["Amazon Lightsail","Usage"],"Metrics":{"UnblendedCost":{"Amount":"40.5","Unit":"USD"}}}]`
	if _, err := app.refreshCosts(context.Background(), now.Add(26*time.Hour), false); err != nil {
		t.Fatal(err)
	}
	if mailer.calls != 2 {
		t.Fatalf("exceeded email calls = %d, want 2", mailer.calls)
	}
	page := getPage(app, cookie, "/koltsegek")
	if !strings.Contains(page, "Havi keret: 40,00 USD") || !strings.Contains(page, "A keret elfogyott") {
		t.Error("budget card missing")
	}
}

func TestCostErrorsAreExplained(t *testing.T) {
	app, _, cookie, _ := notificationServer(t)
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"__type":"AccessDeniedException","Message":"not authorized to perform: ce:GetCostAndUsage"}`)
	}))
	defer denied.Close()
	rates := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer rates.Close()
	app.cfg.Costs = config.Costs{Enabled: true, RefreshInterval: 12 * time.Hour, Months: 12}
	app.costs.api = awscost.Client{Endpoint: denied.URL + "/",
		Credentials: lightsail.Credentials{AccessKeyID: "AKIATEST", SecretAccessKey: "secret"}}
	app.costs.mnb = mnb.Client{Endpoint: rates.URL}
	now := time.Now()
	if _, err := app.refreshCosts(context.Background(), now, false); err == nil {
		t.Fatal("access denied must fail the refresh")
	}
	page := getPage(app, cookie, "/koltsegek")
	for _, want := range []string{"Hozzáférés megtagadva", "ce:GetCostAndUsage", "Az MNB-árfolyam most nem frissült"} {
		if !strings.Contains(page, want) {
			t.Errorf("error page misses %q", want)
		}
	}
	// A failed attempt is retried after an hour, not after the full interval.
	state, _ := app.store.CostRefreshState(context.Background())
	if costRefreshDue(state, now.Add(30*time.Minute), time.Duration(12)*time.Hour) ||
		!costRefreshDue(state, now.Add(61*time.Minute), 12*time.Hour) {
		t.Error("retry schedule after a failure is wrong")
	}
}

func TestCostsPageWithoutCredentials(t *testing.T) {
	app, _, cookie, _ := notificationServer(t)
	app.cfg.Costs = config.Costs{Enabled: true, RefreshInterval: 12 * time.Hour, Months: 12}
	if page := getPage(app, cookie, "/koltsegek"); !strings.Contains(page, "Nincs beállítva AWS-kulcs") {
		t.Error("missing credentials explanation")
	}
	if page := getPage(app, cookie, "/"); !strings.Contains(page, `href="/koltsegek"`) {
		t.Error("dashboard navigation lacks the costs link")
	}
}

func TestRateForUsesMonthEndRate(t *testing.T) {
	day := func(value string) time.Time { parsed, _ := time.Parse("2006-01-02", value); return parsed }
	rates := []storage.ExchangeRate{{Date: day("2026-10-30"), HUF: 350}, {Date: day("2026-11-27"), HUF: 340}, {Date: day("2026-12-01"), HUF: 337}}
	now := day("2026-12-01").Add(10 * time.Hour)
	for month, want := range map[string]float64{"2026-10": 350, "2026-11": 340, "2026-12": 337} {
		if rate, _, ok := rateFor(rates, month, now); !ok || rate != want {
			t.Errorf("rateFor(%s) = %v %v, want %v", month, rate, ok, want)
		}
	}
	if _, _, ok := rateFor(rates, "2026-08", now); ok {
		t.Error("no rate may be invented for months before the first stored rate")
	}
}

func TestFormatting(t *testing.T) {
	for value, want := range map[float64]string{1234.5: "1 234,50 USD", -5: "−5,00 USD", 0.001: "0,00 USD", -0.001: "0,00 USD"} {
		if got := formatUSD(value); got != want {
			t.Errorf("formatUSD(%v) = %q, want %q", value, got, want)
		}
	}
	if got := formatHUF(1234567.4); got != "1 234 567 Ft" {
		t.Errorf("formatHUF = %q", got)
	}
	for raw, want := range map[string]string{"EUN1-BundleUsage:2.0": "Gépcsomag (példány óradíja)",
		"EUN1-LS:SnapshotUsage": "Pillanatkép-tárhely", "EUN1-DataXfer-Out-Bytes": "Kimenő adatforgalom", "Valami": ""} {
		if got := usageLabel(raw); got != want {
			t.Errorf("usageLabel(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestManualOnlyCostsNeverQueryInTheBackground(t *testing.T) {
	app, _, cookie, _, fake := costServer(t, 0)
	app.cfg.Costs.RefreshInterval = 0
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { app.runCosts(ctx); close(done) }()
	select {
	case <-done: // returns at once: no ticker, no request
	case <-time.After(2 * time.Second):
		t.Fatal("runCosts must not start a loop in manual mode")
	}
	cancel()
	if _, err := app.refreshCosts(context.Background(), time.Now(), false); err != errCostsNotDue {
		t.Fatalf("scheduled refresh in manual mode = %v", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("manual mode called AWS: %v", fake.calls)
	}
	page := getPage(app, cookie, "/koltsegek")
	if !strings.Contains(page, "nyomd meg a „Frissítés most” gombot") || strings.Contains(page, "hamarosan lefut") {
		t.Error("empty manual page must point to the button")
	}
	if _, err := app.refreshCosts(context.Background(), time.Now(), true); err != nil {
		t.Fatal(err)
	}
	if page := getPage(app, cookie, "/koltsegek"); !strings.Contains(page, "Frissítés csak kézzel") || strings.Contains(page, "következő:") {
		t.Error("footer must say manual only")
	}
}

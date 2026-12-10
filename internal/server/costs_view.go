package server

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/broist/check_agent/internal/awscost"
	"github.com/broist/check_agent/internal/storage"
)

// Amounts below half a cent are shown as zero (Cost Explorer returns
// fractions like 0.0000004 for free-tier usage).
const costEpsilon = 0.005

// Number of services that get their own chart colour; the rest is "egyéb".
const chartServices = 6

type costsView struct {
	CSRF   string
	Notice *pageNotice

	Enabled        bool
	Manual         bool // no scheduled refresh, button only
	DisabledReason string
	Empty          bool

	Updated, Next, Interval string
	Error, RateError        string
	Requests                int
	RequestCost             string

	Months      []costMonthCol // chronological (chart, month picker)
	TableMonths []costMonthCol // newest first (table columns)
	Rows        []costRow      // services (usage), largest first
	Adjust      []costRow      // credits, refunds, tax
	Totals      []costCell
	Chart       []costBar
	Legend      []costLegend
	Selected    costDetail
	Budget      *costBudget
	Machines    *costMachines
	Backups     *costBackups
}

type costMonthCol struct {
	Key, Label, Short, URL string
	Estimated, Current, On bool
	Rate, RateDate         string
	HasRate                bool
}

type costCell struct {
	USD, HUF string
	Zero     bool
}

type costRow struct {
	Name, Color  string
	Cells        []costCell
	Total        costCell
	Badge, Class string
}

type costBar struct {
	Label, Total string
	Current, On  bool
	URL          string
	Segments     []costSegment
}

type costSegment struct {
	Color, Title string
	Y, Height    float64
}

type costLegend struct{ Name, Color string }

type costDetail struct {
	Key, Label            string
	Current, Estimated    bool
	USD, HUF              string
	Forecast, ForecastHUF string
	HasForecast           bool
	Delta, DeltaClass     string
	DeltaBasis            string
	Rate, RateDate        string
	HasRate               bool
	Services              []costServiceDetail
	Adjust                []costCellNamed
	Empty                 bool
}

type costServiceDetail struct {
	Name, Color, USD, HUF, Share string
	Percent                      float64
	Items                        []costItem
}

type costItem struct{ Label, Raw, USD, HUF string }

type costCellNamed struct{ Name, USD, HUF string }

type costBudget struct {
	USD, HUF                  string
	SpentPercent, ForecastPct float64
	SpentText, ForecastText   string
	Level, Status             string
	ForecastLevel             string
}

type costMachines struct {
	Total, TotalHUF string
	Actual, Month   string
	HasActual       bool
	Items           []costMachine
	Error           string
}

type costMachine struct{ Name, Bundle, State, USD string }

func (s *Server) costsView(ctx context.Context, now time.Time, selected string) (costsView, error) {
	view := costsView{Enabled: s.costsEnabled(), Manual: s.cfg.Costs.RefreshInterval <= 0}
	if !view.Manual {
		view.Interval = formatHungarianDuration(s.cfg.Costs.RefreshInterval)
	}
	if !view.Enabled {
		view.DisabledReason = "Nincs beállítva AWS-kulcs (AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY a server.env-ben)."
		if !s.cfg.Costs.Enabled {
			view.DisabledReason = "A költséglap ki van kapcsolva (costs.enabled: false)."
		}
		return view, nil
	}
	state, err := s.store.CostRefreshState(ctx)
	if err != nil {
		return view, err
	}
	if !state.SucceededAt.IsZero() {
		view.Updated = clock(state.SucceededAt, now)
	}
	if !state.AttemptedAt.IsZero() && !view.Manual {
		next := state.AttemptedAt.Add(s.cfg.Costs.RefreshInterval)
		if state.Error != "" {
			next = state.AttemptedAt.Add(min(costRetryAfter, s.cfg.Costs.RefreshInterval))
		}
		view.Next = next.Local().Format("01-02 15:04")
	}
	view.Error, view.Requests = state.Error, state.Requests
	view.RequestCost = formatUSD(float64(state.Requests) * 0.01)
	view.RateError = s.costs.rateError()

	now = now.UTC()
	from, _ := costRange(now, s.cfg.Costs.Months)
	snapshot, err := s.store.Costs(ctx, from.Format("2006-01"))
	if err != nil {
		return view, err
	}
	rates, err := s.store.ExchangeRates(ctx, costCurrency)
	if err != nil {
		return view, err
	}
	view.Machines = s.costMachines(now, snapshot, rates)
	view.Backups = s.costBackups(ctx, now)
	if len(snapshot.Months) == 0 {
		view.Empty = true
		return view, nil
	}
	buildCosts(&view, snapshot, rates, now, selected, s.cfg.Costs.MonthlyBudgetUSD)
	return view, nil
}

// buildCosts fills the table, chart, month detail and budget from the stored
// snapshot. Services are whatever Cost Explorer returned, so new services
// appear and cancelled ones fall to zero without any configuration.
func buildCosts(view *costsView, snapshot storage.CostSnapshot, rates []storage.ExchangeRate, now time.Time, selected string, budget float64) {
	current := now.Format("2006-01")
	monthIndex := map[string]int{}
	monthRates := make([]float64, len(snapshot.Months))
	for index, month := range snapshot.Months {
		monthIndex[month.Month] = index
		col := costMonthCol{Key: month.Month, Label: hungarianMonth(month.Month), Short: shortMonth(month.Month),
			Estimated: month.Estimated, Current: month.Month == current,
			URL: "/koltsegek?honap=" + url.QueryEscape(month.Month)}
		if rate, date, ok := rateFor(rates, month.Month, now); ok {
			monthRates[index] = rate
			col.HasRate, col.Rate, col.RateDate = true, formatRate(rate), date.Format("2006.01.02.")
		}
		view.Months = append(view.Months, col)
	}
	if _, ok := monthIndex[selected]; !ok {
		selected = snapshot.Months[len(snapshot.Months)-1].Month
		if _, ok := monthIndex[current]; ok {
			selected = current
		}
	}
	view.Months[monthIndex[selected]].On = true

	months := len(snapshot.Months)
	usage := map[string][]float64{}
	adjust := map[string][]float64{}
	totals := make([]float64, months)
	for _, line := range snapshot.Lines {
		index, ok := monthIndex[line.Month]
		if !ok {
			continue
		}
		totals[index] += line.Amount
		target := usage
		key := line.Service
		switch line.RecordType {
		case awscost.RecordCredit, awscost.RecordRefund, awscost.RecordTax:
			target, key = adjust, line.RecordType
		}
		if target[key] == nil {
			target[key] = make([]float64, months)
		}
		target[key][index] += line.Amount
	}

	services := make([]string, 0, len(usage))
	sums := map[string]float64{}
	for name, values := range usage {
		for _, value := range values {
			sums[name] += value
		}
		if math.Abs(sums[name]) >= costEpsilon {
			services = append(services, name)
		}
	}
	sort.Slice(services, func(i, j int) bool {
		if sums[services[i]] != sums[services[j]] {
			return sums[services[i]] > sums[services[j]]
		}
		return services[i] < services[j]
	})
	colors := map[string]string{}
	for index, name := range services {
		colors[name] = "c6"
		if index < chartServices {
			colors[name] = fmt.Sprintf("c%d", index)
			view.Legend = append(view.Legend, costLegend{Name: name, Color: colors[name]})
		}
	}
	if len(services) > chartServices {
		view.Legend = append(view.Legend, costLegend{Name: "egyéb", Color: "c6"})
	}

	cell := func(value float64, index int) costCell {
		return makeCell(value, monthRates[index])
	}
	rowTotal := func(values []float64) costCell {
		usd, huf, complete := 0.0, 0.0, true
		for index, value := range values {
			usd += value
			if monthRates[index] == 0 {
				complete = complete && math.Abs(value) < costEpsilon
			}
			huf += value * monthRates[index]
		}
		result := costCell{USD: formatUSD(usd), Zero: math.Abs(usd) < costEpsilon}
		if complete {
			result.HUF = formatHUF(huf)
		}
		return result
	}
	last := months - 1
	for _, name := range services {
		values := usage[name]
		row := costRow{Name: name, Color: colors[name], Total: rowTotal(values)}
		for index, value := range values {
			row.Cells = append(row.Cells, cell(value, index))
		}
		row.Badge, row.Class = serviceBadge(values, last)
		view.Rows = append(view.Rows, row)
	}
	for _, kind := range []string{awscost.RecordCredit, awscost.RecordRefund, awscost.RecordTax} {
		values, ok := adjust[kind]
		if !ok || rowTotal(values).Zero {
			continue
		}
		row := costRow{Name: recordLabel(kind), Total: rowTotal(values)}
		for index, value := range values {
			row.Cells = append(row.Cells, cell(value, index))
		}
		view.Adjust = append(view.Adjust, row)
	}
	for index, total := range totals {
		view.Totals = append(view.Totals, cell(total, index))
	}

	// Chart: usage per service per month, stacked; credits/tax are not bars.
	maxStack := 0.0
	stacks := make([]float64, months)
	for _, name := range services {
		for index, value := range usage[name] {
			if value > 0 {
				stacks[index] += value
			}
		}
	}
	for _, value := range stacks {
		maxStack = max(maxStack, value)
	}
	for index, month := range snapshot.Months {
		bar := costBar{Label: shortMonth(month.Month), Total: formatUSD(totals[index]),
			Current: month.Month == current, On: month.Month == selected, URL: view.Months[index].URL}
		if maxStack > 0 {
			y := 100.0
			for _, name := range services {
				value := usage[name][index]
				if value < costEpsilon {
					continue
				}
				height := value / maxStack * 100
				y -= height
				bar.Segments = append(bar.Segments, costSegment{Color: colors[name], Y: y, Height: height,
					Title: name + ": " + formatUSD(value)})
			}
		}
		view.Chart = append(view.Chart, bar)
	}

	view.Selected = monthDetail(snapshot, selected, monthIndex, monthRates, totals, usage, adjust, services, colors, view.Months, current)
	if budget > 0 {
		view.Budget = budgetView(budget, snapshot, current, monthIndex, totals, monthRates)
	}

	// The table lists the newest month first (the chart stays chronological).
	view.TableMonths = reversed(view.Months)
	for index := range view.Rows {
		view.Rows[index].Cells = reversed(view.Rows[index].Cells)
	}
	for index := range view.Adjust {
		view.Adjust[index].Cells = reversed(view.Adjust[index].Cells)
	}
	view.Totals = reversed(view.Totals)
}

func reversed[T any](values []T) []T {
	result := make([]T, len(values))
	for index, value := range values {
		result[len(values)-1-index] = value
	}
	return result
}

func monthDetail(snapshot storage.CostSnapshot, month string, monthIndex map[string]int, monthRates, totals []float64,
	usage, adjust map[string][]float64, services []string, colors map[string]string, cols []costMonthCol, current string) costDetail {
	index := monthIndex[month]
	status := snapshot.Months[index]
	rate := monthRates[index]
	detail := costDetail{Key: month, Label: hungarianMonth(month), Current: month == current,
		Estimated: status.Estimated, USD: formatUSD(totals[index]), HUF: hufOrDash(totals[index], rate),
		HasRate: cols[index].HasRate, Rate: cols[index].Rate, RateDate: cols[index].RateDate}
	compare := totals[index]
	if detail.Current && status.Forecast != nil {
		detail.HasForecast = true
		detail.Forecast, detail.ForecastHUF = formatUSD(*status.Forecast), hufOrDash(*status.Forecast, rate)
		compare = *status.Forecast
		detail.DeltaBasis = "a várható hó végi összeg az előző hónaphoz képest"
	} else {
		detail.DeltaBasis = "az előző hónaphoz képest"
	}
	if index > 0 && !(detail.Current && status.Forecast == nil) {
		previous := totals[index-1]
		if math.Abs(previous) >= costEpsilon {
			change := (compare - previous) / math.Abs(previous) * 100
			detail.Delta = fmt.Sprintf("%+.0f%%", change)
			detail.DeltaClass = "ok"
			if change > 10 {
				detail.DeltaClass = "bad"
			} else if change > 0 {
				detail.DeltaClass = "warn"
			}
		}
	}
	usageTotal := 0.0
	for _, name := range services {
		if value := usage[name][index]; value > 0 {
			usageTotal += value
		}
	}
	items := map[string][]storage.CostUsage{}
	for _, item := range snapshot.Usage {
		if item.Month == month && math.Abs(item.Amount) >= costEpsilon {
			items[item.Service] = append(items[item.Service], item)
		}
	}
	for _, name := range services {
		value := usage[name][index]
		if math.Abs(value) < costEpsilon {
			continue
		}
		service := costServiceDetail{Name: name, Color: colors[name], USD: formatUSD(value), HUF: hufOrDash(value, rate)}
		if usageTotal > 0 && value > 0 {
			service.Percent = value / usageTotal * 100
			service.Share = fmt.Sprintf("%.0f%%", service.Percent)
		}
		list := items[name]
		sort.Slice(list, func(i, j int) bool { return list[i].Amount > list[j].Amount })
		for _, item := range list {
			service.Items = append(service.Items, costItem{Label: usageLabel(item.UsageType), Raw: item.UsageType,
				USD: formatUSD(item.Amount), HUF: hufOrDash(item.Amount, rate)})
		}
		detail.Services = append(detail.Services, service)
	}
	sort.SliceStable(detail.Services, func(i, j int) bool { return detail.Services[i].Percent > detail.Services[j].Percent })
	for _, kind := range []string{awscost.RecordCredit, awscost.RecordRefund, awscost.RecordTax} {
		if values, ok := adjust[kind]; ok && math.Abs(values[index]) >= costEpsilon {
			detail.Adjust = append(detail.Adjust, costCellNamed{Name: recordLabel(kind),
				USD: formatUSD(values[index]), HUF: hufOrDash(values[index], rate)})
		}
	}
	detail.Empty = len(detail.Services) == 0 && len(detail.Adjust) == 0
	return detail
}

func budgetView(budget float64, snapshot storage.CostSnapshot, current string, monthIndex map[string]int, totals, monthRates []float64) *costBudget {
	result := &costBudget{USD: formatUSD(budget), Level: "ok"}
	index, ok := monthIndex[current]
	rate := 0.0
	if ok {
		rate = monthRates[index]
	}
	result.HUF = hufOrDash(budget, rate)
	spent, forecast := 0.0, 0.0
	if ok {
		spent = totals[index]
		forecast = spent
		if value := snapshot.Months[index].Forecast; value != nil {
			forecast = *value
		}
	}
	result.SpentPercent = clampPercent(spent / budget * 100)
	result.ForecastPct = clampPercent(forecast / budget * 100)
	result.SpentText = fmt.Sprintf("%s (%.0f%%)", formatUSD(spent), spent/budget*100)
	result.ForecastText = fmt.Sprintf("%s (%.0f%%)", formatUSD(forecast), forecast/budget*100)
	result.ForecastLevel = levelFor(forecast/budget*100, 80, 100)
	switch {
	case spent >= budget:
		result.Level, result.Status = "bad", "A keret elfogyott ebben a hónapban."
	case forecast >= budget:
		result.Level, result.Status = "warn", "A hó végére várhatóan túllépi a keretet."
	default:
		result.Status = "A kereten belül."
	}
	return result
}

// costMachines lists the Lightsail instances with their bundle list price,
// as a cross-check of the bill.
func (s *Server) costMachines(now time.Time, snapshot storage.CostSnapshot, rates []storage.ExchangeRate) *costMachines {
	if !s.lightsail.Enabled() {
		return nil
	}
	machines, updated, err := s.lightsail.State()
	result := &costMachines{}
	if updated.IsZero() {
		if err != nil {
			result.Error = "A Lightsail-adatok nem olvashatók: " + lightsailError(err)
		} else {
			result.Error = "A Lightsail-adatok betöltése folyamatban."
		}
		return result
	}
	total := 0.0
	for _, machine := range machines {
		item := costMachine{Name: machine.Instance.Name, State: instanceState(machine.Instance.State.Name), USD: "—"}
		if machine.Bundle != nil {
			item.Bundle = machine.Bundle.Name
			if machine.Bundle.Price > 0 {
				item.USD = formatUSD(machine.Bundle.Price)
				if machine.Instance.State.Name != "stopped" {
					total += machine.Bundle.Price
				}
			}
		}
		result.Items = append(result.Items, item)
	}
	result.Total = formatUSD(total)
	if rate, _, ok := rateFor(rates, now.Format("2006-01"), now); ok {
		result.TotalHUF = formatHUF(total * rate)
	}
	// Compare with the last closed month's Lightsail usage.
	previous := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -1, 0).Format("2006-01")
	actual, found := 0.0, false
	for _, line := range snapshot.Lines {
		if line.Month == previous && line.Service == "Amazon Lightsail" {
			switch line.RecordType {
			case awscost.RecordCredit, awscost.RecordRefund, awscost.RecordTax:
				continue
			}
			actual += line.Amount
			found = true
		}
	}
	if found {
		result.HasActual, result.Actual, result.Month = true, formatUSD(actual), hungarianMonth(previous)
	}
	return result
}

// rateFor returns the MNB rate used for a month: the rate valid on the
// month's last day for closed months (the AWS invoice's performance date),
// and the latest rate for the current month.
func rateFor(rates []storage.ExchangeRate, month string, now time.Time) (float64, time.Time, bool) {
	start, err := time.Parse("2006-01", month)
	if err != nil {
		return 0, time.Time{}, false
	}
	day := start.AddDate(0, 1, -1)
	if today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC); day.After(today) {
		day = today
	}
	index := sort.Search(len(rates), func(i int) bool { return rates[i].Date.After(day) }) - 1
	if index < 0 {
		return 0, time.Time{}, false
	}
	// A rate older than two weeks is not "valid on" the day (missing data).
	if day.Sub(rates[index].Date) > 14*24*time.Hour {
		return 0, time.Time{}, false
	}
	return rates[index].HUF, rates[index].Date, true
}

func serviceBadge(values []float64, last int) (string, string) {
	if last < 1 {
		return "", ""
	}
	now, before := values[last], values[last-1]
	if math.Abs(now) >= costEpsilon && math.Abs(before) < costEpsilon {
		earlier := false
		for _, value := range values[:last-1] {
			if math.Abs(value) >= costEpsilon {
				earlier = true
				break
			}
		}
		if !earlier {
			return "új", "new"
		}
		return "újra", "new"
	}
	if math.Abs(now) < costEpsilon && math.Abs(before) >= costEpsilon {
		return "ebben a hónapban nincs", "gone"
	}
	return "", ""
}

func makeCell(value, rate float64) costCell {
	zero := math.Abs(value) < costEpsilon
	result := costCell{USD: formatUSD(value), Zero: zero}
	if zero {
		result.USD = "–"
		return result
	}
	result.HUF = hufOrDash(value, rate)
	return result
}

func hufOrDash(value, rate float64) string {
	if rate <= 0 {
		return "—" + nbsp + "Ft"
	}
	return formatHUF(value * rate)
}

func recordLabel(kind string) string {
	switch kind {
	case awscost.RecordCredit:
		return "Jóváírás (credit)"
	case awscost.RecordRefund:
		return "Visszatérítés"
	case awscost.RecordTax:
		return "Adó"
	}
	return kind
}

// usageLabel translates the common AWS usage type names.
func usageLabel(usageType string) string {
	name := usageType
	if index := strings.IndexByte(name, '-'); index > 0 && index <= 5 && strings.ToUpper(name[:index]) == name[:index] {
		name = name[index+1:] // drop the region prefix (EUN1-, USE1-, ...)
	}
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "bundleusage"):
		return "Gépcsomag (példány óradíja)"
	case strings.Contains(lower, "snapshot"):
		return "Pillanatkép-tárhely"
	case strings.Contains(lower, "dataxfer-out"), strings.Contains(lower, "datatransfer-out"):
		return "Kimenő adatforgalom"
	case strings.Contains(lower, "dataxfer-in"), strings.Contains(lower, "datatransfer-in"):
		return "Bejövő adatforgalom"
	case strings.Contains(lower, "idleaddress"), strings.Contains(lower, "staticip"):
		return "Statikus IP (nem csatolt)"
	case strings.Contains(lower, "publicipv4"):
		return "Nyilvános IPv4-cím"
	case strings.Contains(lower, "loadbalancer"):
		return "Terheléselosztó"
	case strings.Contains(lower, "blockstorage"), strings.Contains(lower, "volumeusage"), strings.Contains(lower, "ebs:"):
		return "Kiegészítő lemez"
	case strings.Contains(lower, "database"):
		return "Adatbázis"
	case strings.Contains(lower, "apirequest"), strings.Contains(lower, "api request"):
		return "API-lekérdezések"
	case strings.Contains(lower, "dns-queries"):
		return "DNS-lekérdezések"
	case strings.Contains(lower, "hostedzone"):
		return "DNS-zóna"
	case strings.Contains(lower, "timedstorage"):
		return "Tárhely"
	case strings.Contains(lower, "requests"):
		return "Kérések"
	case strings.Contains(lower, "recipients"), strings.Contains(lower, "message"):
		return "Kiküldött e-mailek"
	}
	return ""
}

var hungarianMonths = [...]string{"január", "február", "március", "április", "május", "június",
	"július", "augusztus", "szeptember", "október", "november", "december"}

var hungarianShortMonths = [...]string{"jan.", "febr.", "márc.", "ápr.", "máj.", "jún.",
	"júl.", "aug.", "szept.", "okt.", "nov.", "dec."}

func hungarianMonth(month string) string {
	parsed, err := time.Parse("2006-01", month)
	if err != nil {
		return month
	}
	return fmt.Sprintf("%d. %s", parsed.Year(), hungarianMonths[parsed.Month()-1])
}

func shortMonth(month string) string {
	parsed, err := time.Parse("2006-01", month)
	if err != nil {
		return month
	}
	return fmt.Sprintf("%02d %s", parsed.Year()%100, hungarianShortMonths[parsed.Month()-1])
}

// nbsp keeps amounts and their unit on one line.
const nbsp = " "

// formatUSD: "1 234,56 USD" (Hungarian separators).
func formatUSD(value float64) string {
	return formatGrouped(value, 2) + nbsp + "USD"
}

// formatHUF: "12 345 Ft".
func formatHUF(value float64) string {
	return formatGrouped(value, 0) + nbsp + "Ft"
}

func formatRate(value float64) string {
	return formatGrouped(value, 2) + nbsp + "Ft/USD"
}

func formatGrouped(value float64, decimals int) string {
	sign := ""
	if value < 0 && math.Abs(value) >= 0.5*math.Pow10(-decimals) {
		sign = "−"
	}
	text := fmt.Sprintf("%.*f", decimals, math.Abs(value))
	whole, fraction, _ := strings.Cut(text, ".")
	var grouped strings.Builder
	for index, digit := range whole {
		if index > 0 && (len(whole)-index)%3 == 0 {
			grouped.WriteRune(' ')
		}
		grouped.WriteRune(digit)
	}
	if fraction != "" {
		return sign + grouped.String() + "," + fraction
	}
	return sign + grouped.String()
}

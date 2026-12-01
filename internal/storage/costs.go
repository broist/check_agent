package storage

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// CostLine is one monthly amount of a service and record type (USD).
type CostLine struct {
	Month      string
	Service    string
	RecordType string
	Amount     float64
}

// CostUsage is one monthly amount of a service's usage type (USD).
type CostUsage struct {
	Month     string
	Service   string
	UsageType string
	Amount    float64
}

// CostMonth is the status of one stored month.
type CostMonth struct {
	Month     string
	Estimated bool
	Forecast  *float64
	FetchedAt time.Time
}

// CostSnapshot is everything stored from Cost Explorer since a month.
type CostSnapshot struct {
	Months []CostMonth
	Lines  []CostLine
	Usage  []CostUsage
}

// ExchangeRate is a stored MNB rate.
type ExchangeRate struct {
	Date time.Time
	HUF  float64
}

// CostRefresh is the state of the last Cost Explorer refresh.
type CostRefresh struct {
	AttemptedAt time.Time
	SucceededAt time.Time
	Error       string
	Requests    int
}

// ReplaceCostMonths stores a Cost Explorer result. Every month listed in
// months is replaced as a whole, so services that no longer have costs in a
// month disappear from it; months not listed are kept (older history).
func (s *Store) ReplaceCostMonths(ctx context.Context, months []CostMonth, lines []CostLine, usage []CostUsage, fetchedAt time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stamp := fetchedAt.UTC().Format(time.RFC3339Nano)
	for _, month := range months {
		for _, query := range []string{"DELETE FROM cost_lines WHERE month=?", "DELETE FROM cost_usage WHERE month=?"} {
			if _, err := tx.ExecContext(ctx, query, month.Month); err != nil {
				return err
			}
		}
		var forecast any
		if month.Forecast != nil {
			forecast = *month.Forecast
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cost_months(month, estimated, forecast, fetched_at)
			VALUES(?, ?, ?, ?) ON CONFLICT(month) DO UPDATE SET estimated=excluded.estimated,
			forecast=excluded.forecast, fetched_at=excluded.fetched_at`,
			month.Month, boolInt(month.Estimated), forecast, stamp); err != nil {
			return err
		}
	}
	for _, line := range lines {
		if _, err := tx.ExecContext(ctx, `INSERT INTO cost_lines(month, service, record_type, amount)
			VALUES(?, ?, ?, ?) ON CONFLICT(month, service, record_type) DO UPDATE SET amount=amount+excluded.amount`,
			line.Month, line.Service, line.RecordType, line.Amount); err != nil {
			return err
		}
	}
	for _, item := range usage {
		if _, err := tx.ExecContext(ctx, `INSERT INTO cost_usage(month, service, usage_type, amount)
			VALUES(?, ?, ?, ?) ON CONFLICT(month, service, usage_type) DO UPDATE SET amount=amount+excluded.amount`,
			item.Month, item.Service, item.UsageType, item.Amount); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Costs returns the stored months from fromMonth (YYYY-MM) on.
func (s *Store) Costs(ctx context.Context, fromMonth string) (CostSnapshot, error) {
	var snapshot CostSnapshot
	rows, err := s.db.QueryContext(ctx, `SELECT month, estimated, forecast, fetched_at
		FROM cost_months WHERE month >= ? ORDER BY month`, fromMonth)
	if err != nil {
		return snapshot, err
	}
	for rows.Next() {
		var month CostMonth
		var estimated int
		var forecast sql.NullFloat64
		var fetched string
		if err := rows.Scan(&month.Month, &estimated, &forecast, &fetched); err != nil {
			rows.Close()
			return snapshot, err
		}
		month.Estimated = estimated != 0
		if forecast.Valid {
			value := forecast.Float64
			month.Forecast = &value
		}
		month.FetchedAt, _ = time.Parse(time.RFC3339Nano, fetched)
		snapshot.Months = append(snapshot.Months, month)
	}
	if err := closeRows(rows); err != nil {
		return snapshot, err
	}
	rows, err = s.db.QueryContext(ctx, `SELECT month, service, record_type, amount
		FROM cost_lines WHERE month >= ? ORDER BY month, service, record_type`, fromMonth)
	if err != nil {
		return snapshot, err
	}
	for rows.Next() {
		var line CostLine
		if err := rows.Scan(&line.Month, &line.Service, &line.RecordType, &line.Amount); err != nil {
			rows.Close()
			return snapshot, err
		}
		snapshot.Lines = append(snapshot.Lines, line)
	}
	if err := closeRows(rows); err != nil {
		return snapshot, err
	}
	rows, err = s.db.QueryContext(ctx, `SELECT month, service, usage_type, amount
		FROM cost_usage WHERE month >= ? ORDER BY month, service, amount DESC`, fromMonth)
	if err != nil {
		return snapshot, err
	}
	for rows.Next() {
		var item CostUsage
		if err := rows.Scan(&item.Month, &item.Service, &item.UsageType, &item.Amount); err != nil {
			rows.Close()
			return snapshot, err
		}
		snapshot.Usage = append(snapshot.Usage, item)
	}
	return snapshot, closeRows(rows)
}

// SaveExchangeRates upserts MNB rates.
func (s *Store) SaveExchangeRates(ctx context.Context, currency string, rates []ExchangeRate) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, rate := range rates {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exchange_rates(currency, rate_date, rate) VALUES(?, ?, ?)
			ON CONFLICT(currency, rate_date) DO UPDATE SET rate=excluded.rate`,
			currency, rate.Date.Format("2006-01-02"), rate.HUF); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ExchangeRates returns the stored rates of currency, oldest first.
func (s *Store) ExchangeRates(ctx context.Context, currency string) ([]ExchangeRate, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT rate_date, rate FROM exchange_rates
		WHERE currency=? ORDER BY rate_date`, currency)
	if err != nil {
		return nil, err
	}
	var rates []ExchangeRate
	for rows.Next() {
		var date string
		var rate ExchangeRate
		if err := rows.Scan(&date, &rate.HUF); err != nil {
			rows.Close()
			return nil, err
		}
		if rate.Date, err = time.Parse("2006-01-02", date); err != nil {
			rows.Close()
			return nil, err
		}
		rates = append(rates, rate)
	}
	return rates, closeRows(rows)
}

// CostRefreshState returns the last refresh (zero value when none yet).
func (s *Store) CostRefreshState(ctx context.Context) (CostRefresh, error) {
	var state CostRefresh
	var attempted string
	var succeeded sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT attempted_at, succeeded_at, error, requests
		FROM cost_refresh WHERE id=1`).Scan(&attempted, &succeeded, &state.Error, &state.Requests)
	if errors.Is(err, sql.ErrNoRows) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	state.AttemptedAt, _ = time.Parse(time.RFC3339Nano, attempted)
	if succeeded.Valid {
		state.SucceededAt, _ = time.Parse(time.RFC3339Nano, succeeded.String)
	}
	return state, nil
}

// RecordCostRefresh stores the outcome of a refresh attempt. requests is the
// number of billed Cost Explorer calls it made (added to the running total).
func (s *Store) RecordCostRefresh(ctx context.Context, at time.Time, refreshErr string, requests int) error {
	stamp := at.UTC().Format(time.RFC3339Nano)
	var succeeded any
	if refreshErr == "" {
		succeeded = stamp
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cost_refresh(id, attempted_at, succeeded_at, error, requests)
		VALUES(1, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET attempted_at=excluded.attempted_at,
		succeeded_at=COALESCE(excluded.succeeded_at, cost_refresh.succeeded_at),
		error=excluded.error, requests=cost_refresh.requests+excluded.requests`,
		stamp, succeeded, refreshErr, requests)
	return err
}

// BudgetNoticeSent reports whether the budget email of month/level went out.
func (s *Store) BudgetNoticeSent(ctx context.Context, month, level string) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cost_budget_notices WHERE month=? AND level=?`,
		month, level).Scan(&count)
	return count > 0, err
}

// MarkBudgetNotice records a sent budget email.
func (s *Store) MarkBudgetNotice(ctx context.Context, month, level string, amount, budget float64, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO cost_budget_notices(month, level, amount, budget, sent_at)
		VALUES(?, ?, ?, ?, ?)`, month, level, amount, budget, at.UTC().Format(time.RFC3339Nano))
	return err
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func closeRows(rows *sql.Rows) error {
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	return rows.Close()
}

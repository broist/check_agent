// Package awscost reads the AWS account's costs from the Cost Explorer API:
// monthly amounts per service and record type, the usage types behind them
// and the AWS forecast for the current month. Every Cost Explorer request is
// billed (0.01 USD), so the caller decides how often to refresh.
package awscost

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/broist/check_agent/internal/awsapi"
)

const (
	// Cost Explorer has a single global endpoint, signed for us-east-1.
	endpoint     = "https://ce.us-east-1.amazonaws.com/"
	signRegion   = "us-east-1"
	targetPrefix = "AWSInsightsIndexService."
	maxPages     = 20
	dateLayout   = "2006-01-02"
	// Metric is the cost basis: what the invoice shows before credits/tax
	// lines, which come back as their own record types.
	Metric = "UnblendedCost"
)

// Client calls the Cost Explorer API.
type Client struct {
	Credentials awsapi.Credentials
	Endpoint    string // tests
	HTTPClient  *http.Client
	Now         func() time.Time
	// Calls counts billed requests (for the log and the page footer).
	Calls int
}

func (c *Client) api() *awsapi.JSONClient {
	url := c.Endpoint
	if url == "" {
		url = endpoint
	}
	return &awsapi.JSONClient{Service: "ce", Region: signRegion, TargetPrefix: targetPrefix,
		Endpoint: url, Credentials: c.Credentials, HTTPClient: c.HTTPClient, Now: c.Now}
}

func (c *Client) call(ctx context.Context, operation string, input, output any) error {
	c.Calls++
	return c.api().Call(ctx, operation, input, output)
}

// Line is one cost amount of a month: Keys are the group values in GroupBy
// order (e.g. service and record type).
type Line struct {
	Month  string // YYYY-MM
	Keys   [2]string
	Amount float64
	Unit   string
}

// MonthStatus tells whether AWS still considers a month's figures estimated.
type MonthStatus struct {
	Month     string
	Estimated bool
}

type metricValue struct {
	Amount string `json:"Amount"`
	Unit   string `json:"Unit"`
}

type costResponse struct {
	ResultsByTime []struct {
		TimePeriod struct {
			Start string `json:"Start"`
		} `json:"TimePeriod"`
		Groups []struct {
			Keys    []string               `json:"Keys"`
			Metrics map[string]metricValue `json:"Metrics"`
		} `json:"Groups"`
		Estimated bool `json:"Estimated"`
	} `json:"ResultsByTime"`
	NextPageToken string `json:"NextPageToken"`
}

// MonthlyByTwo returns the monthly cost of [from, to) grouped by two
// dimensions (e.g. SERVICE and RECORD_TYPE). from must be the first day of a
// month; to is exclusive. filter is an optional Cost Explorer Expression.
func (c *Client) MonthlyByTwo(ctx context.Context, from, to time.Time, first, second string, filter map[string]any) ([]Line, []MonthStatus, error) {
	var lines []Line
	statuses := map[string]bool{}
	var order []string
	token := ""
	for page := 0; page < maxPages; page++ {
		input := map[string]any{
			"TimePeriod":  map[string]string{"Start": from.Format(dateLayout), "End": to.Format(dateLayout)},
			"Granularity": "MONTHLY",
			"Metrics":     []string{Metric},
			"GroupBy": []map[string]string{
				{"Type": "DIMENSION", "Key": first},
				{"Type": "DIMENSION", "Key": second},
			},
		}
		if filter != nil {
			input["Filter"] = filter
		}
		if token != "" {
			input["NextPageToken"] = token
		}
		var output costResponse
		if err := c.call(ctx, "GetCostAndUsage", input, &output); err != nil {
			return nil, nil, err
		}
		for _, result := range output.ResultsByTime {
			month, err := monthOf(result.TimePeriod.Start)
			if err != nil {
				return nil, nil, err
			}
			if _, seen := statuses[month]; !seen {
				order = append(order, month)
			}
			statuses[month] = statuses[month] || result.Estimated
			for _, group := range result.Groups {
				value, ok := group.Metrics[Metric]
				if !ok {
					continue
				}
				amount, err := strconv.ParseFloat(value.Amount, 64)
				if err != nil {
					return nil, nil, fmt.Errorf("ce: amount %q: %w", value.Amount, err)
				}
				line := Line{Month: month, Amount: amount, Unit: value.Unit}
				for index := 0; index < len(group.Keys) && index < 2; index++ {
					line.Keys[index] = group.Keys[index]
				}
				lines = append(lines, line)
			}
		}
		if output.NextPageToken == "" {
			break
		}
		token = output.NextPageToken
	}
	months := make([]MonthStatus, 0, len(order))
	for _, month := range order {
		months = append(months, MonthStatus{Month: month, Estimated: statuses[month]})
	}
	return lines, months, nil
}

// ErrNoForecast means AWS cannot forecast yet (too little history) or the
// month has no remaining days.
var ErrNoForecast = errors.New("ce: no forecast available")

// Forecast returns the forecast unblended cost of [from, to).
func (c *Client) Forecast(ctx context.Context, from, to time.Time) (float64, error) {
	if !from.Before(to) {
		return 0, ErrNoForecast
	}
	var output struct {
		Total metricValue `json:"Total"`
	}
	err := c.call(ctx, "GetCostForecast", map[string]any{
		"TimePeriod":  map[string]string{"Start": from.Format(dateLayout), "End": to.Format(dateLayout)},
		"Metric":      "UNBLENDED_COST",
		"Granularity": "MONTHLY",
	}, &output)
	if err != nil {
		if code := awsapi.ErrorCode(err); code == "DataUnavailableException" {
			return 0, ErrNoForecast
		}
		return 0, err
	}
	amount, err := strconv.ParseFloat(output.Total.Amount, 64)
	if err != nil {
		return 0, fmt.Errorf("ce: forecast amount %q: %w", output.Total.Amount, err)
	}
	return amount, nil
}

func monthOf(date string) (string, error) {
	parsed, err := time.Parse(dateLayout, date)
	if err != nil {
		return "", fmt.Errorf("ce: period start %q: %w", date, err)
	}
	return parsed.Format("2006-01"), nil
}

// Record types that are not usage: they are shown as their own rows.
const (
	RecordCredit = "Credit"
	RecordRefund = "Refund"
	RecordTax    = "Tax"
)

// UsageOnly is a filter that drops credits, refunds and tax, so a usage
// type breakdown adds up to the service's usage cost.
func UsageOnly() map[string]any {
	return map[string]any{"Not": map[string]any{"Dimensions": map[string]any{
		"Key": "RECORD_TYPE", "Values": []string{RecordCredit, RecordRefund, RecordTax},
	}}}
}

// Package mnb reads the official exchange rates of the Magyar Nemzeti Bank
// (Hungarian central bank) from its public SOAP service.
//
// The service only answers SOAP calls over plain HTTP (the HTTPS endpoint
// returns 404 for POST), so every rate is sanity-checked before use.
package mnb

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	endpoint   = "http://www.mnb.hu/arfolyamok.asmx"
	soapAction = "http://www.mnb.hu/webservices/MNBArfolyamServiceSoap/GetExchangeRates"
	dateLayout = "2006-01-02"
	maxBody    = 4 << 20
)

// Rate is the HUF value of one unit of a currency, valid from Date until the
// next published rate.
type Rate struct {
	Date time.Time
	HUF  float64
}

// Client reads MNB rates.
type Client struct {
	Endpoint   string // tests
	HTTPClient *http.Client
}

// Sane bounds of HUF per USD/EUR; anything outside is rejected as corrupt.
const (
	minRate = 50
	maxRate = 2000
)

// Rates returns the published rates of currency (e.g. "USD") between from
// and to (inclusive), oldest first.
func (c *Client) Rates(ctx context.Context, currency string, from, to time.Time) ([]Rate, error) {
	if len(currency) != 3 || strings.Trim(currency, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return nil, fmt.Errorf("mnb: invalid currency %q", currency)
	}
	body := `<?xml version="1.0" encoding="utf-8"?>` +
		`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:web="http://www.mnb.hu/webservices/">` +
		`<soap:Body><web:GetExchangeRates>` +
		`<web:startDate>` + from.Format(dateLayout) + `</web:startDate>` +
		`<web:endDate>` + to.Format(dateLayout) + `</web:endDate>` +
		`<web:currencyNames>` + currency + `</web:currencyNames>` +
		`</web:GetExchangeRates></soap:Body></soap:Envelope>`
	url := c.Endpoint
	if url == "" {
		url = endpoint
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", `"`+soapAction+`"`)
	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("mnb: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, fmt.Errorf("mnb: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mnb: HTTP %d", resp.StatusCode)
	}
	return parseResponse(data, currency)
}

func parseResponse(data []byte, currency string) ([]Rate, error) {
	var envelope struct {
		Result string `xml:"Body>GetExchangeRatesResponse>GetExchangeRatesResult"`
	}
	if err := xml.Unmarshal(data, &envelope); err != nil {
		return nil, fmt.Errorf("mnb: envelope: %w", err)
	}
	if strings.TrimSpace(envelope.Result) == "" {
		return nil, errors.New("mnb: empty result")
	}
	var document struct {
		Days []struct {
			Date  string `xml:"date,attr"`
			Rates []struct {
				Unit     string `xml:"unit,attr"`
				Currency string `xml:"curr,attr"`
				Value    string `xml:",chardata"`
			} `xml:"Rate"`
		} `xml:"Day"`
	}
	if err := xml.NewDecoder(bytes.NewReader([]byte(envelope.Result))).Decode(&document); err != nil {
		return nil, fmt.Errorf("mnb: rates: %w", err)
	}
	var rates []Rate
	for _, day := range document.Days {
		date, err := time.Parse(dateLayout, day.Date)
		if err != nil {
			return nil, fmt.Errorf("mnb: date %q: %w", day.Date, err)
		}
		for _, rate := range day.Rates {
			if rate.Currency != currency {
				continue
			}
			value, err := strconv.ParseFloat(strings.ReplaceAll(strings.TrimSpace(rate.Value), ",", "."), 64)
			if err != nil {
				return nil, fmt.Errorf("mnb: rate %q: %w", rate.Value, err)
			}
			unit := 1.0
			if rate.Unit != "" {
				if unit, err = strconv.ParseFloat(rate.Unit, 64); err != nil || unit <= 0 {
					return nil, fmt.Errorf("mnb: unit %q", rate.Unit)
				}
			}
			value /= unit
			if value < minRate || value > maxRate {
				return nil, fmt.Errorf("mnb: implausible %s rate %.4f on %s", currency, value, day.Date)
			}
			rates = append(rates, Rate{Date: date, HUF: value})
		}
	}
	sort.Slice(rates, func(i, j int) bool { return rates[i].Date.Before(rates[j].Date) })
	return rates, nil
}

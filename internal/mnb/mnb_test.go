package mnb

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const sample = `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><GetExchangeRatesResponse xmlns="http://www.mnb.hu/webservices/" xmlns:i="http://www.w3.org/2001/XMLSchema-instance"><GetExchangeRatesResult>&lt;MNBExchangeRates&gt;&lt;Day date="2026-12-01"&gt;&lt;Rate unit="1" curr="USD"&gt;337,46000&lt;/Rate&gt;&lt;/Day&gt;&lt;Day date="2026-11-27"&gt;&lt;Rate unit="1" curr="USD"&gt;337,26&lt;/Rate&gt;&lt;/Day&gt;&lt;/MNBExchangeRates&gt;</GetExchangeRatesResult></GetExchangeRatesResponse></s:Body></s:Envelope>`

func TestRatesParsesTheRealResponseFormat(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "<web:startDate>2026-11-20</web:startDate>") ||
			!strings.Contains(string(body), "<web:currencyNames>USD</web:currencyNames>") ||
			!strings.HasSuffix(r.Header.Get("SOAPAction"), `GetExchangeRates"`) {
			t.Errorf("unexpected request %s / %s", body, r.Header.Get("SOAPAction"))
		}
		_, _ = io.WriteString(w, sample)
	}))
	defer server.Close()
	day := func(value string) time.Time { parsed, _ := time.Parse("2006-01-02", value); return parsed }
	rates, err := (&Client{Endpoint: server.URL}).Rates(context.Background(), "USD", day("2026-11-20"), day("2026-12-01"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rates) != 2 || !rates[0].Date.Equal(day("2026-11-27")) || rates[0].HUF != 337.26 || rates[1].HUF != 337.46 {
		t.Fatalf("rates = %+v", rates)
	}
}

func TestRatesRejectsImplausibleValues(t *testing.T) {
	bad := strings.Replace(sample, "337,46000", "3,37", 1)
	if _, err := parseResponse([]byte(bad), "USD"); err == nil {
		t.Fatal("a 3.37 HUF/USD rate must be rejected")
	}
	if _, err := (&Client{}).Rates(context.Background(), "usd'", time.Now(), time.Now()); err == nil {
		t.Fatal("invalid currency must be rejected before any request")
	}
}

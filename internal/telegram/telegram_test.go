package telegram

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/broist/check_agent/internal/storage"
)

const testToken = "123456789:AAFakeTokenForTestsOnly_abcdefghijk"

func fakeAPI(t *testing.T, handler http.HandlerFunc) (*Client, *[]time.Duration) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	var waits []time.Duration
	client := &Client{BaseURL: server.URL, HTTP: server.Client(), Backoff: time.Second,
		sleep: func(_ context.Context, wait time.Duration) error { waits = append(waits, wait); return nil }}
	return client, &waits
}

func TestSendMessageRetriesAndHonoursRetryAfter(t *testing.T) {
	var calls atomic.Int32
	client, waits := fakeAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bot"+testToken+"/sendMessage" {
			t.Errorf("path %q", r.URL.Path)
		}
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		if payload["chat_id"] != "-100123" || payload["text"] != "szia" {
			t.Errorf("payload %+v", payload)
		}
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 7","parameters":{"retry_after":7}}`))
		case 2:
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"ok":false,"error_code":502,"description":"Bad Gateway"}`))
		default:
			_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
		}
	})
	if err := client.SendMessage(context.Background(), testToken, "-100123", "szia"); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 || len(*waits) != 2 || (*waits)[0] != 7*time.Second || (*waits)[1] != 2*time.Second {
		t.Fatalf("calls=%d waits=%v", calls.Load(), *waits)
	}
}

func TestSendMessageStopsOnPermanentErrorsAndRedacts(t *testing.T) {
	var calls atomic.Int32
	client, _ := fakeAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`))
	})
	err := client.SendMessage(context.Background(), testToken, "42", "x")
	if err == nil || calls.Load() != 1 || !strings.Contains(err.Error(), "chat not found") {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
	// Transport errors carry the request URL: it must be redacted.
	unreachable := &Client{BaseURL: "http://127.0.0.1:1", Attempts: 2,
		sleep: func(context.Context, time.Duration) error { return nil }}
	err = unreachable.SendMessage(context.Background(), testToken, "42", "x")
	if err == nil || strings.Contains(err.Error(), testToken) || strings.Contains(err.Error(), "AAFake") {
		t.Fatalf("transport error not redacted: %v", err)
	}
	if !strings.Contains(err.Error(), "bot[token]") {
		t.Fatalf("expected the redacted URL in the error: %v", err)
	}
}

func TestValidationAndRedact(t *testing.T) {
	if !ValidToken(testToken) || ValidToken("123:short") || ValidToken(testToken+"\n") {
		t.Fatal("token validation")
	}
	for value, ok := range map[string]bool{"123456789": true, "-1001234567890": true, "@my_channel": true, "abc": false, "12 3": false, "": false} {
		if ValidChatID(value) != ok {
			t.Fatalf("chat id %q", value)
		}
	}
	text := Redact(`Post "https://api.telegram.org/bot` + testToken + `/sendMessage": dial tcp: timeout; token ` + testToken)
	if strings.Contains(text, "AAFake") || !strings.Contains(text, "bot[token]/sendMessage") {
		t.Fatalf("redact: %s", text)
	}
	if _, err := (&Client{}).RecentChats(context.Background(), "nope"); err == nil {
		t.Fatal("invalid token accepted")
	}
}

func TestRecentChatsListsUniqueChats(t *testing.T) {
	client, _ := fakeAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/getUpdates") {
			t.Errorf("path %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":[
			{"update_id":1,"message":{"chat":{"id":111,"type":"private","first_name":"Ist","last_name":"Ván","username":"istvan"}}},
			{"update_id":2,"message":{"chat":{"id":111,"type":"private","first_name":"Ist","last_name":"Ván","username":"istvan"}}},
			{"update_id":3,"my_chat_member":{"chat":{"id":-100222,"type":"supergroup","title":"Üzemeltetés <b>"}}},
			{"update_id":4,"channel_post":{"chat":{"id":-100333,"type":"channel","title":"Riasztások"}}}
		]}`))
	})
	chats, err := client.RecentChats(context.Background(), testToken)
	if err != nil {
		t.Fatal(err)
	}
	if len(chats) != 3 || chats[0].ID != 111 || chats[0].Title != "Ist Ván (@istvan)" || chats[1].Title != "Üzemeltetés <b>" {
		t.Fatalf("chats: %+v", chats)
	}
}

func TestRecentChatsWebhookConflict(t *testing.T) {
	client, _ := fakeAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"ok":false,"error_code":409,"description":"Conflict: can't use getUpdates method while webhook is active"}`))
	})
	_, err := client.RecentChats(context.Background(), testToken)
	apiErr, ok := err.(*APIError)
	if !ok || apiErr.Code != http.StatusConflict {
		t.Fatalf("err=%v", err)
	}
}

func TestFormatAlert(t *testing.T) {
	started := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	alert := storage.Alert{AgentID: "prod-01", Hostname: "ip-172-26-1-1", DisplayName: "AcuSoft éles",
		RuleKey: "disk_critical", Resource: "/", Severity: "critical", State: "firing",
		Value: 97, Threshold: 95, StartedAt: started}
	text := FormatAlert(alert, "https://monitor.acuwall.hu/")
	for _, want := range []string{"🔴 KRITIKUS · AcuSoft éles (ip-172-26-1-1)", "Megtelt vagy telítődő tárhely",
		"Kezdete: 2026. 12. 21. 10:00", "https://monitor.acuwall.hu/"} {
		if !strings.Contains(text, want) {
			t.Fatalf("message misses %q:\n%s", want, text)
		}
	}
	resolved := started.Add(90 * time.Minute)
	alert.State, alert.ResolvedAt, alert.Severity = "resolved", &resolved, "warning"
	text = FormatAlert(alert, "https://monitor.acuwall.hu/")
	if !strings.HasPrefix(text, "✅ HELYREÁLLT") || !strings.Contains(text, "Helyreállt: 2026. 12. 21. 11:30") ||
		!strings.Contains(text, "Időtartam: 1h30m0s") {
		t.Fatalf("recovery message:\n%s", text)
	}
	alert = storage.Alert{AgentID: "prod-01", RuleKey: "app_health", Resource: "acusoft/queue",
		Severity: "warning", State: "firing", StartedAt: started, Target: "Háttérsor", Detail: "figyelmeztetés · lassú"}
	if text := FormatAlert(alert, "https://monitor.acuwall.hu/"); !strings.HasPrefix(text, "🟠 FIGYELMEZTETÉS") ||
		!strings.Contains(text, "Háttérsor") || !strings.Contains(text, "lassú") {
		t.Fatalf("app health message:\n%s", text)
	}
}

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/broist/check_agent/internal/auth"
	"github.com/broist/check_agent/internal/storage"
	"github.com/broist/check_agent/internal/telegram"
)

const fakeBotToken = "123456789:AAFakeTokenForTestsOnly_abcdefghijk"

type fakeTelegram struct {
	mu       sync.Mutex
	tokens   []string
	chats    []string
	texts    []string
	sendErr  error
	chatList []telegram.Chat
}

func (f *fakeTelegram) SendMessage(_ context.Context, token, chatID, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens, f.chats, f.texts = append(f.tokens, token), append(f.chats, chatID), append(f.texts, text)
	return f.sendErr
}

func (f *fakeTelegram) RecentChats(_ context.Context, token string) ([]telegram.Chat, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens = append(f.tokens, token)
	return f.chatList, nil
}

func (f *fakeTelegram) sent() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.texts)
}

func postTelegram(app *Server, cookie *http.Cookie, csrf, path, origin string, values url.Values) *httptest.ResponseRecorder {
	values.Set("csrf_token", csrf)
	request := httptest.NewRequest("POST", path, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", origin)
	if cookie != nil {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	return response
}

func TestTelegramSettingsSecurityEncryptionAndNoEcho(t *testing.T) {
	app, _, cookie, csrf := notificationServer(t)
	fake := &fakeTelegram{}
	app.telegram = fake
	path := "/api/v1/notifications/telegram"
	valid := func() url.Values {
		return url.Values{"enabled": {"on"}, "bot_token": {fakeBotToken}, "chat_id": {"-1001234567890"}, "recovery": {"on"}}
	}
	for _, test := range []struct {
		name, token, origin string
		cookie              *http.Cookie
		values              url.Values
		status              int
	}{
		{"login required", csrf, "http://example.test", nil, valid(), 303},
		{"csrf", "bad", "http://example.test", cookie, valid(), 403},
		{"origin", csrf, "http://evil.test", cookie, valid(), 403},
		{"bad token", csrf, "http://example.test", cookie, url.Values{"bot_token": {"not-a-token"}}, 422},
		{"bad chat", csrf, "http://example.test", cookie, url.Values{"chat_id": {"12; DROP"}}, 422},
		{"enabled without token", csrf, "http://example.test", cookie, url.Values{"enabled": {"on"}, "chat_id": {"1"}}, 422},
		{"valid", csrf, "http://example.test", cookie, valid(), 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := postTelegram(app, test.cookie, test.token, path, test.origin, test.values)
			if response.Code != test.status {
				t.Fatalf("status %d: %s", response.Code, response.Body.String())
			}
			if strings.Contains(response.Body.String(), "AAFake") {
				t.Fatal("response echoes the token")
			}
		})
	}
	settings, err := app.store.TelegramSettings(context.Background())
	if err != nil || !settings.Enabled || settings.ChatID != "-1001234567890" || settings.SealedToken == "" ||
		strings.Contains(settings.SealedToken, "AAFake") {
		t.Fatalf("stored settings: %+v, %v", settings, err)
	}
	plain, err := auth.Unseal(app.cfg.SessionSecret, telegramSealPurpose, settings.SealedToken)
	if err != nil || plain != fakeBotToken {
		t.Fatalf("token round trip failed: %v", err)
	}
	if _, err := auth.Unseal(strings.Repeat("x", 32), telegramSealPurpose, settings.SealedToken); !errors.Is(err, auth.ErrUnseal) {
		t.Fatal("token decrypted with another session secret")
	}
	// Saving without a token keeps the stored one; the page never shows it.
	if response := postTelegram(app, cookie, csrf, path, "http://example.test",
		url.Values{"enabled": {"on"}, "chat_id": {"42"}}); response.Code != 200 {
		t.Fatalf("save without token: %d %s", response.Code, response.Body.String())
	}
	request := httptest.NewRequest("GET", "/", nil)
	request.AddCookie(cookie)
	page := httptest.NewRecorder()
	app.Handler().ServeHTTP(page, request)
	body := page.Body.String()
	if page.Code != 200 || strings.Contains(body, "AAFake") || strings.Contains(body, settings.SealedToken) ||
		!strings.Contains(body, "Beállítva.") || !strings.Contains(body, `value="42"`) {
		t.Fatalf("settings page: %d, token state missing or token leaked", page.Code)
	}
}

func TestTelegramChatLookupAndTestMessageUseStoredToken(t *testing.T) {
	app, _, cookie, csrf := notificationServer(t)
	fake := &fakeTelegram{chatList: []telegram.Chat{{ID: 111, Type: "private", Title: "István"}}}
	app.telegram = fake
	if response := postTelegram(app, cookie, csrf, "/api/v1/notifications/telegram/chats", "http://example.test", url.Values{}); response.Code != 422 {
		t.Fatalf("lookup without token: %d", response.Code)
	}
	if response := postTelegram(app, cookie, csrf, "/api/v1/notifications/telegram", "http://example.test",
		url.Values{"bot_token": {fakeBotToken}}); response.Code != 200 {
		t.Fatalf("save: %d %s", response.Code, response.Body.String())
	}
	response := postTelegram(app, cookie, csrf, "/api/v1/notifications/telegram/chats", "http://example.test", url.Values{})
	var result struct {
		Message string          `json:"message"`
		Chats   []telegram.Chat `json:"chats"`
	}
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &result) != nil || len(result.Chats) != 1 || result.Chats[0].ID != 111 {
		t.Fatalf("lookup: %d %s", response.Code, response.Body.String())
	}
	response = postTelegram(app, cookie, csrf, "/api/v1/notifications/telegram/test", "http://example.test", url.Values{"chat_id": {"111"}})
	if response.Code != 200 || fake.sent() != 1 || fake.tokens[len(fake.tokens)-1] != fakeBotToken || fake.chats[0] != "111" ||
		!strings.Contains(fake.texts[0], "TESZT") {
		t.Fatalf("test message: %d %s", response.Code, response.Body.String())
	}
	fake.sendErr = &telegram.APIError{Code: 400, Description: "Bad Request: chat not found"}
	response = postTelegram(app, cookie, csrf, "/api/v1/notifications/telegram/test", "http://example.test", url.Values{"chat_id": {"999"}})
	if response.Code != 502 || !strings.Contains(response.Body.String(), "chat not found") {
		t.Fatalf("failed test message: %d %s", response.Code, response.Body.String())
	}
	if response := postTelegram(app, cookie, csrf, "/api/v1/notifications/telegram/test", "http://evil.test", url.Values{"chat_id": {"111"}}); response.Code != 403 {
		t.Fatalf("test message origin check: %d", response.Code)
	}
}

func TestTelegramDeliveryIsIndependentOfEmail(t *testing.T) {
	app, mailer, _, _ := notificationServer(t)
	fake := &fakeTelegram{}
	app.telegram = fake
	ctx := context.Background()
	sealed, err := auth.Seal(app.cfg.SessionSecret, telegramSealPurpose, fakeBotToken)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.store.SaveTelegramSettings(ctx, storage.TelegramSettings{Enabled: true, SealedToken: sealed,
		ChatID: "42", Recovery: true}, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := app.store.SaveNotificationPreferences(ctx, storage.NotificationPreferences{Enabled: true,
		Recipient: "ops@example.com", Recovery: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.store.ApplyRule(ctx, storage.RuleEvaluation{AgentID: "node@01", RuleKey: "agent_offline",
		Severity: "critical", Value: 300, Threshold: 120, Violated: true}, time.Now()); err != nil {
		t.Fatal(err)
	}
	// Email fails: the alert stays pending for an email retry, Telegram is
	// queued exactly once.
	mailer.fail = true
	app.processNotifications(ctx)
	app.processNotifications(ctx)
	if len(app.telegramQueue) != 1 || mailer.calls != 2 {
		t.Fatalf("queue=%d email calls=%d", len(app.telegramQueue), mailer.calls)
	}
	job := <-app.telegramQueue
	if job.token != fakeBotToken || job.chatID != "42" || !strings.Contains(job.text, "🔴 KRITIKUS") {
		t.Fatalf("job: chat=%s text=%q", job.chatID, job.text)
	}
	pending, _ := app.store.PendingNotifications(ctx, 10)
	if len(pending) != 1 {
		t.Fatalf("email failure must keep the notification pending, got %+v", pending)
	}
	// Email disabled: Telegram alone delivers, and the alert is marked sent.
	if err := app.store.SaveNotificationPreferences(ctx, storage.NotificationPreferences{Recipient: "ops@example.com"}); err != nil {
		t.Fatal(err)
	}
	app.processNotifications(ctx)
	if pending, _ := app.store.PendingNotifications(ctx, 10); len(pending) != 0 {
		t.Fatalf("telegram-only delivery not marked: %+v", pending)
	}
	if len(app.telegramQueue) != 0 {
		t.Fatal("the transition already queued must not be queued again")
	}
	// The worker sends queued jobs and survives a failure.
	fake.sendErr = errors.New(`Post "https://api.telegram.org/bot[token]/sendMessage": timeout`)
	workerCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { app.runTelegram(workerCtx); close(done) }()
	app.telegramQueue <- job
	deadline := time.Now().Add(2 * time.Second)
	for fake.sent() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if fake.sent() != 1 {
		t.Fatal("worker did not send the queued message")
	}
}

func TestTelegramWarningAndRecoveryPreferences(t *testing.T) {
	app, _, _, _ := notificationServer(t)
	app.telegram = &fakeTelegram{}
	ctx := context.Background()
	sealed, _ := auth.Seal(app.cfg.SessionSecret, telegramSealPurpose, fakeBotToken)
	_ = app.store.SaveTelegramSettings(ctx, storage.TelegramSettings{Enabled: true, SealedToken: sealed, ChatID: "42"}, false, time.Now())
	_ = app.store.SaveNotificationPreferences(ctx, storage.NotificationPreferences{Recipient: "ops@example.com"})
	if _, err := app.store.ApplyRule(ctx, storage.RuleEvaluation{AgentID: "node@01", RuleKey: "disk_warning",
		Resource: "/", Severity: "warning", Value: 90, Threshold: 85, Violated: true}, time.Now()); err != nil {
		t.Fatal(err)
	}
	app.processNotifications(ctx)
	if len(app.telegramQueue) != 0 {
		t.Fatal("warning sent although Telegram warnings are off")
	}
	if pending, _ := app.store.PendingNotifications(ctx, 10); len(pending) != 0 {
		t.Fatalf("suppressed warning still pending: %+v", pending)
	}
}

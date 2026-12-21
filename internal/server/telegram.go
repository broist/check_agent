package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/broist/check_agent/internal/auth"
	"github.com/broist/check_agent/internal/storage"
	"github.com/broist/check_agent/internal/telegram"
)

const (
	telegramSealPurpose = "telegram-bot-token"
	telegramQueueSize   = 64
	telegramSendTimeout = 2 * time.Minute
)

// TelegramAPI is the Bot API used by the server (replaced in tests).
type TelegramAPI interface {
	SendMessage(ctx context.Context, token, chatID, text string) error
	RecentChats(ctx context.Context, token string) ([]telegram.Chat, error)
}

// telegramView is the Telegram section of the settings page. The token is
// never sent to the browser, only whether one is stored.
type telegramView struct {
	Enabled, TokenSet, Warnings, Recovery bool
	ChatID                                string
}

type telegramJob struct {
	alertID       int64
	token, chatID string
	text          string
}

// telegramDispatch remembers which alert transitions were already handed to
// the Telegram worker, so an email retry of the same transition does not
// send the Telegram message again.
type telegramDispatch struct {
	mu   sync.Mutex
	sent map[string]bool
}

func (d *telegramDispatch) once(key string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sent == nil || len(d.sent) > 1000 {
		d.sent = make(map[string]bool)
	}
	if d.sent[key] {
		return false
	}
	d.sent[key] = true
	return true
}

func (d *telegramDispatch) forget(key string) {
	d.mu.Lock()
	delete(d.sent, key)
	d.mu.Unlock()
}

func telegramKey(alert storage.Alert) string {
	return fmt.Sprintf("%d/%s/%s", alert.ID, alert.State, alert.Severity)
}

// telegramTarget returns the decrypted token and chat ID when the Telegram
// channel is enabled and complete.
func (s *Server) telegramTarget(ctx context.Context) (storage.TelegramSettings, string, bool) {
	settings, err := s.store.TelegramSettings(ctx)
	if err != nil {
		s.logger.Error("load telegram settings failed", "error", err)
		return settings, "", false
	}
	if !settings.Enabled || settings.SealedToken == "" || settings.ChatID == "" {
		return settings, "", false
	}
	token, err := auth.Unseal(s.cfg.SessionSecret, telegramSealPurpose, settings.SealedToken)
	if err != nil {
		s.logger.Error("telegram bot token cannot be decrypted; enter it again on the notifications page", "error", err)
		return settings, "", false
	}
	return settings, token, true
}

// queueTelegram hands a message to the background worker without blocking:
// a full queue drops the message (logged), it never delays email or alerts.
func (s *Server) queueTelegram(alert storage.Alert, token, chatID string) {
	if !s.telegramSent.once(telegramKey(alert)) {
		return
	}
	job := telegramJob{alertID: alert.ID, token: token, chatID: chatID,
		text: telegram.FormatAlert(alert, s.cfg.PublicURL)}
	select {
	case s.telegramQueue <- job:
	default:
		s.logger.Error("telegram queue full; message dropped", "alert_id", alert.ID)
	}
}

// runTelegram sends queued messages one by one (with the client's retries).
func (s *Server) runTelegram(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-s.telegramQueue:
			sendCtx, cancel := context.WithTimeout(ctx, telegramSendTimeout)
			err := s.telegram.SendMessage(sendCtx, job.token, job.chatID, job.text)
			cancel()
			if err != nil && ctx.Err() == nil {
				s.logger.Error("telegram notification failed", "error", telegram.Redact(err.Error()), "alert_id", job.alertID)
			}
		}
	}
}

func (s *Server) telegramView(ctx context.Context) (telegramView, error) {
	settings, err := s.store.TelegramSettings(ctx)
	if err != nil {
		return telegramView{}, err
	}
	return telegramView{Enabled: settings.Enabled, TokenSet: settings.SealedToken != "",
		Warnings: settings.Warnings, Recovery: settings.Recovery, ChatID: settings.ChatID}, nil
}

type telegramFormValues struct {
	storage.TelegramSettings
	Token      string
	ClearToken bool
}

// telegramForm checks the session, origin and CSRF token exactly like the
// email form, then validates the fields.
func (s *Server) telegramForm(w http.ResponseWriter, r *http.Request) (telegramFormValues, bool) {
	session, ok := s.sessions.Get(r)
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if !ok || !s.validOrigin(r) || r.ParseForm() != nil || subtle.ConstantTimeCompare([]byte(session.CSRF), []byte(r.FormValue("csrf_token"))) != 1 {
		http.Error(w, "A munkamenet vagy a biztonsági token érvénytelen. Jelentkezz be újra.", http.StatusForbidden)
		return telegramFormValues{}, false
	}
	values := telegramFormValues{
		TelegramSettings: storage.TelegramSettings{Enabled: r.FormValue("enabled") == "on",
			ChatID: strings.TrimSpace(r.FormValue("chat_id")), Warnings: r.FormValue("warnings") == "on",
			Recovery: r.FormValue("recovery") == "on"},
		Token: strings.TrimSpace(r.FormValue("bot_token")), ClearToken: r.FormValue("clear_token") == "on",
	}
	if values.Token != "" && !telegram.ValidToken(values.Token) {
		http.Error(w, "A bot token formátuma nem megfelelő. A @BotFather által adott teljes tokent másold be (pl. 123456789:AA…).", http.StatusUnprocessableEntity)
		return values, false
	}
	if values.ChatID != "" && !telegram.ValidChatID(values.ChatID) {
		http.Error(w, "A chat ID egy szám (csoportnál mínusz jellel kezdődik), vagy @csatornanév.", http.StatusUnprocessableEntity)
		return values, false
	}
	return values, true
}

// formToken is the entered token, or the stored one.
func (s *Server) formToken(ctx context.Context, values telegramFormValues) (string, error) {
	if values.Token != "" {
		return values.Token, nil
	}
	settings, err := s.store.TelegramSettings(ctx)
	if err != nil {
		return "", err
	}
	if settings.SealedToken == "" || values.ClearToken {
		return "", nil
	}
	return auth.Unseal(s.cfg.SessionSecret, telegramSealPurpose, settings.SealedToken)
}

func (s *Server) saveTelegram(w http.ResponseWriter, r *http.Request) {
	values, ok := s.telegramForm(w, r)
	if !ok {
		return
	}
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	stored, err := s.store.TelegramSettings(ctx)
	if err != nil {
		s.logger.Error("load telegram settings failed", "error", err)
		http.Error(w, "Nem sikerült menteni a beállításokat. Próbáld újra.", http.StatusInternalServerError)
		return
	}
	tokenSet := values.Token != "" || (stored.SealedToken != "" && !values.ClearToken)
	if values.Enabled && (!tokenSet || values.ChatID == "") {
		http.Error(w, "A bekapcsoláshoz add meg a bot tokent és a chat ID-t.", http.StatusUnprocessableEntity)
		return
	}
	settings := values.TelegramSettings
	if values.Token != "" {
		settings.SealedToken, err = auth.Seal(s.cfg.SessionSecret, telegramSealPurpose, values.Token)
		if err != nil {
			s.logger.Error("seal telegram token failed", "error", err)
			http.Error(w, "Nem sikerült menteni a beállításokat. Próbáld újra.", http.StatusInternalServerError)
			return
		}
	}
	if err := s.store.SaveTelegramSettings(ctx, settings, values.ClearToken && values.Token == "", time.Now()); err != nil {
		s.logger.Error("save telegram settings failed", "error", err)
		http.Error(w, "Nem sikerült menteni a beállításokat. Próbáld újra.", http.StatusInternalServerError)
		return
	}
	message := "A Telegram-beállításokat elmentettük."
	if !values.Enabled {
		message += " A Telegram-értesítés ki van kapcsolva."
	}
	writeJSON(w, map[string]any{"message": message, "token_set": tokenSet})
}

func (s *Server) telegramChats(w http.ResponseWriter, r *http.Request) {
	values, ok := s.telegramForm(w, r)
	if !ok {
		return
	}
	if !s.telegramLimiter.Allow("telegram") {
		http.Error(w, "Túl sok Telegram-kérés. Várj egy percet.", http.StatusTooManyRequests)
		return
	}
	ctx, cancel := contextWithTimeout(r, 20*time.Second)
	defer cancel()
	token, err := s.formToken(ctx, values)
	if err != nil || token == "" {
		if errors.Is(err, auth.ErrUnseal) {
			s.logger.Error("telegram bot token cannot be decrypted", "error", err)
		}
		http.Error(w, "Előbb add meg a bot tokent.", http.StatusUnprocessableEntity)
		return
	}
	chats, err := s.telegram.RecentChats(ctx, token)
	if err != nil {
		s.logger.Error("telegram getUpdates failed", "error", telegram.Redact(err.Error()))
		http.Error(w, telegramFailure(err), http.StatusBadGateway)
		return
	}
	message := fmt.Sprintf("%d beszélgetés írt mostanában a botnak. Válaszd ki a sajátodat, majd mentsd el a beállításokat.", len(chats))
	if len(chats) == 0 {
		message = "Nincs friss üzenet a botnál. Írj bármit a botnak a Telegramban (csoportnál add hozzá a botot, és írj a csoportba), majd kattints újra a Chat ID keresésére."
	}
	if chats == nil {
		chats = []telegram.Chat{}
	}
	writeJSON(w, map[string]any{"message": message, "chats": chats})
}

func (s *Server) testTelegram(w http.ResponseWriter, r *http.Request) {
	values, ok := s.telegramForm(w, r)
	if !ok {
		return
	}
	if !s.telegramLimiter.Allow("telegram") {
		http.Error(w, "Túl sok Telegram-kérés. Várj egy percet.", http.StatusTooManyRequests)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(45 * time.Second))
	ctx, cancel := contextWithTimeout(r, 40*time.Second)
	defer cancel()
	token, err := s.formToken(ctx, values)
	if err != nil || token == "" {
		http.Error(w, "Előbb add meg a bot tokent.", http.StatusUnprocessableEntity)
		return
	}
	if values.ChatID == "" {
		http.Error(w, "Add meg a chat ID-t (a Chat ID keresése gomb segít).", http.StatusUnprocessableEntity)
		return
	}
	text := telegram.FormatAlert(storage.Alert{AgentID: "Monitorozo", RuleKey: "test_telegram",
		State: "test", StartedAt: time.Now().UTC()}, s.cfg.PublicURL)
	if err := s.telegram.SendMessage(ctx, token, values.ChatID, text); err != nil {
		s.logger.Error("telegram test failed", "error", telegram.Redact(err.Error()))
		http.Error(w, telegramFailure(err), http.StatusBadGateway)
		return
	}
	writeMessage(w, "A Telegram elfogadta a próbaüzenetet. Nézd meg a Telegramot. A teszt nem menti a beállításokat.")
}

// telegramFailure explains a Bot API failure without the token.
func telegramFailure(err error) string {
	var apiErr *telegram.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.Code {
		case http.StatusUnauthorized, http.StatusNotFound:
			return "A Telegram elutasította a bot tokent. Ellenőrizd a @BotFather-től kapott tokent."
		case http.StatusBadRequest, http.StatusForbidden:
			return "A Telegram nem tudta kézbesíteni az üzenetet (" + apiErr.Description + "). Ellenőrizd a chat ID-t, és hogy írtál-e már a botnak (csoportnál: a bot tagja-e)."
		case http.StatusConflict:
			return "A botnak webhookja van, ezért a chat ID nem kérdezhető le így. Töröld a webhookot (deleteWebhook), vagy add meg a chat ID-t kézzel."
		case http.StatusTooManyRequests:
			return "A Telegram túl sok kérést jelzett. Próbáld újra egy perc múlva."
		}
		return "A Telegram hibát jelzett: " + apiErr.Error()
	}
	return "A Telegram nem érhető el a monitorozó szerverről: " + telegram.Redact(err.Error())
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(value)
}

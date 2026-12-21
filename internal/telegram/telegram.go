// Package telegram sends alert messages through the Telegram Bot API and
// lists the chats that recently wrote to the bot (chat ID helper). The bot
// token is part of every request URL, so no error returned here ever
// contains the URL or the token.
package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	DefaultBaseURL  = "https://api.telegram.org"
	maxResponseBody = 1 << 20
	maxMessageRunes = 4000 // Telegram limit: 4096 characters
	maxRetryAfter   = 60 * time.Second
)

var (
	tokenPattern  = regexp.MustCompile(`^[0-9]{3,20}:[A-Za-z0-9_-]{30,100}$`)
	chatIDPattern = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$`)
	// botPathPattern matches a bot token inside any text (URL path or error).
	botPathPattern = regexp.MustCompile(`bot[0-9]{3,20}:[A-Za-z0-9_-]+`)
	tokenInText    = regexp.MustCompile(`[0-9]{3,20}:[A-Za-z0-9_-]{30,100}`)
)

// ValidToken reports whether value looks like a bot token from @BotFather.
func ValidToken(value string) bool { return tokenPattern.MatchString(value) }

// ValidChatID accepts a numeric chat ID (negative for groups) or @channel.
func ValidChatID(value string) bool { return chatIDPattern.MatchString(value) }

// Redact removes bot tokens from text (URLs, wrapped errors).
func Redact(text string) string {
	text = botPathPattern.ReplaceAllString(text, "bot[token]")
	return tokenInText.ReplaceAllString(text, "[token]")
}

// Client calls the Bot API. The zero value is usable.
type Client struct {
	BaseURL string
	HTTP    *http.Client
	// Attempts is the number of tries of sendMessage (default 3).
	Attempts int
	// Backoff is the first retry delay, doubled per retry (default 2s).
	Backoff time.Duration
	// sleep waits between retries (tests replace it).
	sleep func(context.Context, time.Duration) error
}

// APIError is a Bot API error response (the description is Telegram's).
type APIError struct {
	Code        int
	Description string
	RetryAfter  time.Duration
}

func (e *APIError) Error() string {
	if e.Description == "" {
		return fmt.Sprintf("Telegram API HTTP %d", e.Code)
	}
	return fmt.Sprintf("Telegram API %d: %s", e.Code, e.Description)
}

// Chat is a chat that recently sent an update to the bot.
type Chat struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Title string `json:"title"`
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}
}

func (c *Client) base() string {
	if c.BaseURL != "" {
		return strings.TrimSuffix(c.BaseURL, "/")
	}
	return DefaultBaseURL
}

type apiResponse struct {
	OK          bool            `json:"ok"`
	Result      json.RawMessage `json:"result"`
	ErrorCode   int             `json:"error_code"`
	Description string          `json:"description"`
	Parameters  struct {
		RetryAfter int `json:"retry_after"`
	} `json:"parameters"`
}

// call performs one Bot API request. Transport errors are redacted.
func (c *Client) call(ctx context.Context, token, method string, payload any) (json.RawMessage, error) {
	if !ValidToken(token) {
		return nil, errors.New("érvénytelen bot token")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.base()+"/bot"+token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("Telegram-kérés nem hozható létre")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "monitorozo-server")
	response, err := c.httpClient().Do(request)
	if err != nil {
		return nil, errors.New(Redact(strings.ReplaceAll(err.Error(), token, "[token]")))
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBody+1))
	if err != nil {
		return nil, errors.New(Redact(strings.ReplaceAll(err.Error(), token, "[token]")))
	}
	if len(data) > maxResponseBody {
		return nil, errors.New("a Telegram válasza túl nagy")
	}
	var parsed apiResponse
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, &APIError{Code: response.StatusCode, Description: "érvénytelen JSON-válasz"}
	}
	if !parsed.OK || response.StatusCode != http.StatusOK {
		code := parsed.ErrorCode
		if code == 0 {
			code = response.StatusCode
		}
		apiErr := &APIError{Code: code, Description: Redact(truncate(parsed.Description, 200))}
		if parsed.Parameters.RetryAfter > 0 {
			apiErr.RetryAfter = time.Duration(parsed.Parameters.RetryAfter) * time.Second
		} else if value, err := strconv.Atoi(response.Header.Get("Retry-After")); err == nil && value > 0 {
			apiErr.RetryAfter = time.Duration(value) * time.Second
		}
		return nil, apiErr
	}
	return parsed.Result, nil
}

// SendMessage sends a plain-text message, retrying transport errors, 5xx
// and 429 (honouring retry_after) with exponential backoff. Other API
// errors (bad token, unknown chat) are returned at once.
func (c *Client) SendMessage(ctx context.Context, token, chatID, text string) error {
	if !ValidChatID(chatID) {
		return errors.New("érvénytelen chat ID")
	}
	attempts, backoff := c.Attempts, c.Backoff
	if attempts < 1 {
		attempts = 3
	}
	if backoff <= 0 {
		backoff = 2 * time.Second
	}
	sleep := c.sleep
	if sleep == nil {
		sleep = sleepContext
	}
	payload := map[string]any{"chat_id": chatID, "text": truncate(text, maxMessageRunes),
		"disable_web_page_preview": true}
	var err error
	for attempt := 1; attempt <= attempts; attempt++ {
		if _, err = c.call(ctx, token, "sendMessage", payload); err == nil {
			return nil
		}
		wait := backoff << (attempt - 1)
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			switch {
			case apiErr.Code == http.StatusTooManyRequests:
				if apiErr.RetryAfter > 0 {
					wait = min(apiErr.RetryAfter, maxRetryAfter)
				}
			case apiErr.Code >= 500:
			default:
				return err
			}
		}
		if attempt == attempts || ctx.Err() != nil {
			break
		}
		if sleepErr := sleep(ctx, wait); sleepErr != nil {
			return err
		}
	}
	return err
}

// RecentChats lists the chats of the bot's pending updates (newest last,
// de-duplicated). It does not confirm the updates. It fails while the bot
// has a webhook (Telegram then refuses getUpdates).
func (c *Client) RecentChats(ctx context.Context, token string) ([]Chat, error) {
	result, err := c.call(ctx, token, "getUpdates", map[string]any{"limit": 100, "timeout": 0})
	if err != nil {
		return nil, err
	}
	type rawChat struct {
		ID        int64  `json:"id"`
		Type      string `json:"type"`
		Title     string `json:"title"`
		Username  string `json:"username"`
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
	}
	type holder struct {
		Chat *rawChat `json:"chat"`
	}
	var updates []struct {
		Message           *holder `json:"message"`
		EditedMessage     *holder `json:"edited_message"`
		ChannelPost       *holder `json:"channel_post"`
		EditedChannelPost *holder `json:"edited_channel_post"`
		MyChatMember      *holder `json:"my_chat_member"`
	}
	if err := json.Unmarshal(result, &updates); err != nil {
		return nil, errors.New("a Telegram getUpdates válasza nem értelmezhető")
	}
	var chats []Chat
	index := make(map[int64]int)
	for _, update := range updates {
		for _, item := range []*holder{update.Message, update.EditedMessage, update.ChannelPost,
			update.EditedChannelPost, update.MyChatMember} {
			if item == nil || item.Chat == nil || item.Chat.ID == 0 {
				continue
			}
			raw := item.Chat
			title := raw.Title
			if title == "" {
				title = strings.TrimSpace(raw.FirstName + " " + raw.LastName)
			}
			if raw.Username != "" {
				title = strings.TrimSpace(title + " (@" + raw.Username + ")")
			}
			chat := Chat{ID: raw.ID, Type: truncate(raw.Type, 20), Title: truncate(title, 120)}
			if position, ok := index[raw.ID]; ok {
				chats[position] = chat
				continue
			}
			index[raw.ID] = len(chats)
			chats = append(chats, chat)
		}
	}
	return chats, nil
}

func sleepContext(ctx context.Context, wait time.Duration) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func truncate(value string, limit int) string {
	value = strings.ToValidUTF8(value, "")
	if utf8.RuneCountInString(value) <= limit {
		return value
	}
	return string([]rune(value)[:limit-1]) + "…"
}

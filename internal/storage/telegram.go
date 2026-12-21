package storage

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// TelegramSettings is the Telegram alert channel configuration.
// SealedToken is the AES-GCM sealed bot token (empty: not set); it is
// decrypted only by the server when sending.
type TelegramSettings struct {
	Enabled     bool
	SealedToken string
	ChatID      string
	Warnings    bool
	Recovery    bool
	UpdatedAt   time.Time
}

// TelegramSettings returns the stored settings; without a row the channel
// is disabled and recovery messages are on (like the email default).
func (s *Store) TelegramSettings(ctx context.Context) (TelegramSettings, error) {
	var result TelegramSettings
	var updated string
	err := s.db.QueryRowContext(ctx, `SELECT enabled, bot_token, chat_id, warnings,
		recovery, updated_at FROM telegram_settings WHERE id = 1`).
		Scan(&result.Enabled, &result.SealedToken, &result.ChatID, &result.Warnings,
			&result.Recovery, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return TelegramSettings{Recovery: true}, nil
	}
	if err != nil {
		return TelegramSettings{}, err
	}
	result.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return result, nil
}

// SaveTelegramSettings stores the settings. An empty SealedToken keeps the
// stored token unless clearToken is set.
func (s *Store) SaveTelegramSettings(ctx context.Context, settings TelegramSettings, clearToken bool, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO telegram_settings(id, enabled, bot_token,
		chat_id, warnings, recovery, updated_at) VALUES(1, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled,
		bot_token=CASE WHEN ? THEN '' WHEN excluded.bot_token<>'' THEN excluded.bot_token ELSE telegram_settings.bot_token END,
		chat_id=excluded.chat_id, warnings=excluded.warnings, recovery=excluded.recovery,
		updated_at=excluded.updated_at`,
		settings.Enabled, settings.SealedToken, settings.ChatID, settings.Warnings,
		settings.Recovery, now.UTC().Format(time.RFC3339Nano), clearToken)
	return err
}

-- Telegram alert channel (in addition to email); one row at most.
-- bot_token is AES-GCM sealed with a key derived from session_secret
-- (purpose "telegram-bot-token"); it is never stored or shown in plaintext.
CREATE TABLE telegram_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL,
    bot_token TEXT NOT NULL DEFAULT '',
    chat_id TEXT NOT NULL DEFAULT '',
    warnings INTEGER NOT NULL,
    recovery INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

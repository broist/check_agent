-- The administrator's authenticator (TOTP) enrollment; one row at most.
-- secret is AES-GCM sealed with a key derived from session_secret.
-- last_step is the newest accepted time step (a code is never accepted twice).
CREATE TABLE admin_mfa (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    secret TEXT NOT NULL,
    enrolled_at TEXT NOT NULL,
    last_step INTEGER NOT NULL DEFAULT 0
);

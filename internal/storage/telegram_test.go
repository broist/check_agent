package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestTelegramSettingsKeepAndClearToken(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "telegram.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	settings, err := store.TelegramSettings(ctx)
	if err != nil || settings.Enabled || settings.SealedToken != "" || !settings.Recovery {
		t.Fatalf("defaults: %+v, %v", settings, err)
	}
	now := time.Now()
	if err := store.SaveTelegramSettings(ctx, TelegramSettings{Enabled: true, SealedToken: "sealed-1", ChatID: "42", Recovery: true}, false, now); err != nil {
		t.Fatal(err)
	}
	// An empty token keeps the stored one.
	if err := store.SaveTelegramSettings(ctx, TelegramSettings{Enabled: true, ChatID: "43", Warnings: true}, false, now); err != nil {
		t.Fatal(err)
	}
	settings, _ = store.TelegramSettings(ctx)
	if settings.SealedToken != "sealed-1" || settings.ChatID != "43" || !settings.Warnings || settings.Recovery {
		t.Fatalf("keep token: %+v", settings)
	}
	if err := store.SaveTelegramSettings(ctx, TelegramSettings{ChatID: "43"}, true, now); err != nil {
		t.Fatal(err)
	}
	if settings, _ = store.TelegramSettings(ctx); settings.SealedToken != "" || settings.Enabled {
		t.Fatalf("clear token: %+v", settings)
	}
}

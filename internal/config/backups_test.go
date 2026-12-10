package config

import (
	"testing"
	"time"
)

func TestValidateBackups(t *testing.T) {
	valid := Backups{Enabled: true, BucketPrefix: "acusoft-mentes-", RefreshInterval: time.Hour, MaxAge: 30 * time.Hour,
		Agents: map[string]string{"acusoft-mentes-acuwall/peldany": "prod-01", "acusoft-mentes-demo": "demo-01"}}
	if err := validateBackups(valid); err != nil {
		t.Fatal(err)
	}
	if err := validateBackups(Backups{}); err != nil {
		t.Fatalf("disabled backups need no settings: %v", err)
	}
	for name, change := range map[string]func(*Backups){
		"prefix":   func(b *Backups) { b.BucketPrefix = "AB" },
		"interval": func(b *Backups) { b.RefreshInterval = time.Minute },
		"max age":  func(b *Backups) { b.MaxAge = time.Hour },
		"agents":   func(b *Backups) { b.Agents = map[string]string{"masik/peldany": "prod-01"} },
		"agent id": func(b *Backups) { b.Agents = map[string]string{"acusoft-mentes-a": ""} },
	} {
		backups := valid
		change(&backups)
		if err := validateBackups(backups); err == nil {
			t.Errorf("%s: %+v must be rejected", name, backups)
		}
	}
}

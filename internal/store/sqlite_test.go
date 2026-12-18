package store

import (
	"path/filepath"
	"testing"
)

func TestGetSelfHostedGuardSettingsRejectsCorruptJSON(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Missing row returns defaults cleanly.
	cfg, err := st.GetSelfHostedGuardSettings()
	if err != nil {
		t.Fatalf("expected default settings without error, got %v", err)
	}
	if !cfg.Enabled {
		t.Fatalf("expected default guard to be enabled")
	}

	// Corrupt JSON must return an explicit decode error instead of falling back silently.
	if _, err := st.db.Exec(`INSERT INTO settings (key, value) VALUES ('self_hosted_guard', '{corrupt-json') ON CONFLICT(key) DO UPDATE SET value = excluded.value`); err != nil {
		t.Fatalf("inject corrupt json: %v", err)
	}
	if _, err := st.GetSelfHostedGuardSettings(); err == nil {
		t.Fatalf("expected error on corrupt self_hosted_guard JSON, got nil")
	}
}

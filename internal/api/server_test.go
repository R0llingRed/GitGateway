package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"gitgateway/internal/audit"
	"gitgateway/internal/ca"
	"gitgateway/internal/config"
	"gitgateway/internal/dlp"
	"gitgateway/internal/store"
)

func TestCORSDisabledByDefaultAndExplicitWhenConfigured(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	caMgr, err := ca.LoadOrCreate(filepath.Join(tmp, "certs"))
	if err != nil {
		t.Fatal(err)
	}
	pipe := audit.NewPipeline(st, dlp.NewEngine(nil))

	// Default: no wildcard CORS header.
	srvDefault := NewServer(&config.Config{WebDistDir: tmp}, st, caMgr, pipe)
	rr := httptest.NewRecorder()
	srvDefault.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 health, got %d", rr.Code)
	}
	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("expected empty Access-Control-Allow-Origin by default, got %q", got)
	}

	// Explicit origin: sets exact origin and Vary: Origin.
	srvCustom := NewServer(&config.Config{
		WebDistDir:         tmp,
		AdminAllowedOrigin: "http://127.0.0.1:5173",
	}, st, caMgr, pipe)
	rrOpt := httptest.NewRecorder()
	srvCustom.ServeHTTP(rrOpt, httptest.NewRequest(http.MethodOptions, "/api/v1/health", nil))
	if rrOpt.Code != http.StatusNoContent {
		t.Fatalf("expected 204 preflight, got %d", rrOpt.Code)
	}
	if got := rrOpt.Header().Get("Access-Control-Allow-Origin"); got != "http://127.0.0.1:5173" {
		t.Fatalf("expected configured origin, got %q", got)
	}
	if got := rrOpt.Header().Get("Vary"); got != "Origin" {
		t.Fatalf("expected Vary: Origin, got %q", got)
	}
}

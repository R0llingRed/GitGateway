package api

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gitgateway/internal/audit"
	"gitgateway/internal/ca"
	"gitgateway/internal/config"
	"gitgateway/internal/dlp"
	"gitgateway/internal/enroll"
	"gitgateway/internal/model"
	"gitgateway/internal/store"
)

// Server serves the Management REST API, CA/Enrollment endpoints, and React Web UI.
type Server struct {
	cfg      *config.Config
	store    *store.Store
	ca       *ca.Manager
	pipeline *audit.Pipeline
	mux      *http.ServeMux
}

// NewServer constructs the HTTP handler for the management plane.
func NewServer(cfg *config.Config, st *store.Store, caMgr *ca.Manager, pipeline *audit.Pipeline) *Server {
	s := &Server{
		cfg:      cfg,
		store:    st,
		ca:       caMgr,
		pipeline: pipeline,
		mux:      http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.cfg != nil && s.cfg.AdminAllowedOrigin != "" {
		w.Header().Set("Access-Control-Allow-Origin", s.cfg.AdminAllowedOrigin)
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("/api/v1/health", s.handleHealth)
	s.mux.HandleFunc("/api/v1/stats", s.handleStats)
	s.mux.HandleFunc("/api/v1/audits", s.handleAudits)
	s.mux.HandleFunc("/api/v1/audits/", s.handleAuditDetail)
	s.mux.HandleFunc("/api/v1/alerts", s.handleAlerts)
	s.mux.HandleFunc("/api/v1/alerts/", s.handleAlertUpdate)
	s.mux.HandleFunc("/api/v1/rules", s.handleRules)
	s.mux.HandleFunc("/api/v1/rules/", s.handleRuleItem)
	s.mux.HandleFunc("/api/v1/fingerprints", s.handleFingerprints)
	s.mux.HandleFunc("/api/v1/fingerprints/", s.handleFingerprintItem)
	s.mux.HandleFunc("/api/v1/whitelists", s.handleWhitelists)
	s.mux.HandleFunc("/api/v1/whitelists/", s.handleWhitelistItem)
	s.mux.HandleFunc("/api/v1/settings/webhook", s.handleWebhookSettings)
	s.mux.HandleFunc("/api/v1/settings/webhook/test", s.handleWebhookTest)
	s.mux.HandleFunc("/api/v1/settings/self-hosted-guard", s.handleSelfHostedGuardSettings)
	s.mux.HandleFunc("/api/v1/agents", s.handleListAgents)
	s.mux.HandleFunc("/api/v1/agent/heartbeat", s.handleAgentHeartbeat)
	s.mux.HandleFunc("/api/v1/agent/events", s.handleAgentEvents)
	s.mux.HandleFunc("/api/v1/enroll/info", s.handleEnrollInfo)
	s.mux.HandleFunc("/api/v1/enroll/ca.crt", s.handleDownloadCA)
	s.mux.HandleFunc("/api/v1/enroll/ca-bundle.crt", s.handleDownloadCABundle)
	s.mux.HandleFunc("/", s.handleSPA)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"proxy_addr": s.cfg.ProxyAddr,
		"ssh_addr":   s.cfg.SSHAddr,
		"admin_addr": s.cfg.AdminAddr,
	})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	stats, err := s.store.GetDashboardStats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleAudits(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	items, total, err := s.store.ListAudits(q.Get("protocol"), q.Get("risk_level"), q.Get("q"), limit, offset)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"total": total,
	})
}

func (s *Server) handleAuditDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	idStr := strings.TrimPrefix(r.URL.Path, "/api/v1/audits/")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	detail, err := s.store.GetAuditDetail(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	items, err := s.store.ListAlerts(q.Get("status"), q.Get("severity"), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
	})
}

func (s *Server) handleAlertUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPatch && r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	idStr := strings.TrimPrefix(r.URL.Path, "/api/v1/alerts/")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	var body struct {
		Status       string `json:"status"`
		ReviewerNote string `json:"reviewer_note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.store.UpdateAlertStatus(id, body.Status, body.ReviewerNote); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rules, err := s.store.ListDLPRules()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": rules})
	case http.MethodPost:
		var rule model.DLPRule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		rule.Enabled = true
		created, err := s.store.CreateDLPRule(rule)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusCreated, created)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleRuleItem(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/api/v1/rules/")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	switch r.Method {
	case http.MethodPatch:
		var body struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := s.store.UpdateDLPRuleEnabled(id, body.Enabled); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
	case http.MethodDelete:
		if err := s.store.DeleteDLPRule(id); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleFingerprints(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		fps, err := s.store.ListFingerprints()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": fps})
	case http.MethodPost:
		var fp model.RepoFingerprint
		if err := json.NewDecoder(r.Body).Decode(&fp); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		created, err := s.store.CreateFingerprint(fp)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusCreated, created)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleFingerprintItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	idStr := strings.TrimPrefix(r.URL.Path, "/api/v1/fingerprints/")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.store.DeleteFingerprint(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleWhitelists(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		items, err := s.store.ListWhitelists()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	case http.MethodPost:
		var wl model.WhitelistEntry
		if err := json.NewDecoder(r.Body).Decode(&wl); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		created, err := s.store.CreateWhitelist(wl)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusCreated, created)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleWhitelistItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	idStr := strings.TrimPrefix(r.URL.Path, "/api/v1/whitelists/")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.store.DeleteWhitelist(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleWebhookSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		ws, err := s.store.GetWebhookSettings()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, ws)
	case http.MethodPut, http.MethodPost:
		var ws model.WebhookSettings
		if err := json.NewDecoder(r.Body).Decode(&ws); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := s.store.SaveWebhookSettings(ws); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, ws)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleWebhookTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		URL string `json:"url"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	targetURL := strings.TrimSpace(body.URL)
	if targetURL == "" {
		ws, _ := s.store.GetWebhookSettings()
		targetURL = ws.URL
	}
	if err := dlp.SendTestWebhook(targetURL); err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}

func (s *Server) handleSelfHostedGuardSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg, err := s.store.GetSelfHostedGuardSettings()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, cfg)
	case http.MethodPut, http.MethodPost:
		var cfg model.SelfHostedGuardSettings
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := s.store.SaveSelfHostedGuardSettings(cfg); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, cfg)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	items, err := s.store.ListAgents()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var hb model.AgentStatus
	if err := json.NewDecoder(r.Body).Decode(&hb); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if hb.ClientIP == "" {
		if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			hb.ClientIP = h
		} else {
			hb.ClientIP = r.RemoteAddr
		}
	}
	if err := s.store.UpsertAgentHeartbeat(hb); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleAgentEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var ev model.AgentEventRequest
	if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	clientIP := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		clientIP = h
	}
	deviceID := ev.Hostname + "/" + ev.Username
	sev := ev.Severity
	if sev == "" {
		sev = model.RiskHigh
	}
	if s.pipeline != nil {
		s.pipeline.RecordAnomaly(
			model.ProtocolAgent,
			ev.EventType,
			clientIP,
			deviceID,
			ev.Username,
			ev.Target,
			ev.Title,
			ev.Evidence,
			sev,
		)
	}
	writeJSON(w, http.StatusCreated, map[string]string{"status": "recorded"})
}

func (s *Server) handleEnrollInfo(w http.ResponseWriter, r *http.Request) {
	proxyPort := extractPort(s.cfg.ProxyAddr, "8080")
	sshPort := extractPort(s.cfg.SSHAddr, "2222")
	adminPort := extractPort(s.cfg.AdminAddr, "9090")
	scripts := enroll.RenderScripts(s.cfg.PublicHost, proxyPort, sshPort, adminPort)

	writeJSON(w, http.StatusOK, map[string]any{
		"ca_subject":     s.ca.CASubject(),
		"ca_fingerprint": s.ca.CAFingerprintSHA256(),
		"ca_not_after":   s.ca.CANotAfter(),
		"public_host":    s.cfg.PublicHost,
		"proxy_port":     proxyPort,
		"ssh_port":       sshPort,
		"admin_port":     adminPort,
		"corp_domains":   s.cfg.CorpDomains,
		"scripts":        scripts,
	})
}

func (s *Server) handleDownloadCA(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="gitgateway-ca.crt"`)
	_, _ = w.Write(s.ca.CACertPEM())
}

func (s *Server) handleDownloadCABundle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="gitgateway-ca-bundle.crt"`)
	_, _ = w.Write(s.ca.BuildMergedCABundle())
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		http.NotFound(w, r)
		return
	}
	distDir := s.cfg.WebDistDir
	clean := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
	candidate := filepath.Join(distDir, clean)
	if clean != "." && clean != "" {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			http.ServeFile(w, r, candidate)
			return
		}
	}
	indexPath := filepath.Join(distDir, "index.html")
	if _, err := os.Stat(indexPath); err == nil {
		http.ServeFile(w, r, indexPath)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<html><body><h2>GitGateway API Running</h2><p>Web UI not built yet. Run <code>cd web && npm run build</code>.</p></body></html>`))
}

func extractPort(addr, fallback string) string {
	if _, p, err := net.SplitHostPort(addr); err == nil && p != "" {
		return p
	}
	return fallback
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

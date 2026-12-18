package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gitgateway/internal/model"

	_ "modernc.org/sqlite"
)

// Store wraps SQLite persistence for GitGateway.
type Store struct {
	db *sql.DB
}

// Open opens or initializes the SQLite database at dbPath with WAL mode enabled.
func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1) // Serialize writes cleanly inside SQLite WAL
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.seedDefaults(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database handle.
func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS push_audits (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			created_at DATETIME NOT NULL,
			protocol TEXT NOT NULL,
			client_ip TEXT NOT NULL DEFAULT '',
			device_id TEXT NOT NULL DEFAULT '',
			employee TEXT NOT NULL DEFAULT '',
			remote_user TEXT NOT NULL DEFAULT '',
			target_host TEXT NOT NULL DEFAULT '',
			repo_path TEXT NOT NULL DEFAULT '',
			target_url TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL DEFAULT '',
			ref_updates_json TEXT NOT NULL DEFAULT '[]',
			commit_count INTEGER NOT NULL DEFAULT 0,
			file_count INTEGER NOT NULL DEFAULT 0,
			pack_bytes INTEGER NOT NULL DEFAULT 0,
			duration_ms INTEGER NOT NULL DEFAULT 0,
			upstream_status TEXT NOT NULL DEFAULT '',
			risk_level TEXT NOT NULL DEFAULT 'CLEAN',
			risk_score INTEGER NOT NULL DEFAULT 0,
			summary TEXT NOT NULL DEFAULT '',
			findings_json TEXT NOT NULL DEFAULT '[]'
		);`,
		`CREATE INDEX IF NOT EXISTS idx_audits_created ON push_audits(created_at DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_audits_risk ON push_audits(risk_level);`,
		`CREATE TABLE IF NOT EXISTS audit_commits (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			audit_id INTEGER NOT NULL REFERENCES push_audits(id) ON DELETE CASCADE,
			hash TEXT NOT NULL,
			tree_hash TEXT NOT NULL DEFAULT '',
			parents_json TEXT NOT NULL DEFAULT '[]',
			author_name TEXT NOT NULL DEFAULT '',
			author_email TEXT NOT NULL DEFAULT '',
			author_time TEXT NOT NULL DEFAULT '',
			committer_name TEXT NOT NULL DEFAULT '',
			committer_email TEXT NOT NULL DEFAULT '',
			message TEXT NOT NULL DEFAULT ''
		);`,
		`CREATE INDEX IF NOT EXISTS idx_commits_audit ON audit_commits(audit_id);`,
		`CREATE TABLE IF NOT EXISTS audit_files (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			audit_id INTEGER NOT NULL REFERENCES push_audits(id) ON DELETE CASCADE,
			commit_hash TEXT NOT NULL DEFAULT '',
			blob_hash TEXT NOT NULL DEFAULT '',
			path TEXT NOT NULL,
			size INTEGER NOT NULL DEFAULT 0,
			is_binary INTEGER NOT NULL DEFAULT 0,
			snippet TEXT NOT NULL DEFAULT ''
		);`,
		`CREATE INDEX IF NOT EXISTS idx_files_audit ON audit_files(audit_id);`,
		`CREATE TABLE IF NOT EXISTS alerts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			audit_id INTEGER NOT NULL REFERENCES push_audits(id) ON DELETE CASCADE,
			created_at DATETIME NOT NULL,
			severity TEXT NOT NULL,
			title TEXT NOT NULL,
			target_url TEXT NOT NULL DEFAULT '',
			employee TEXT NOT NULL DEFAULT '',
			device_id TEXT NOT NULL DEFAULT '',
			findings_json TEXT NOT NULL DEFAULT '[]',
			status TEXT NOT NULL DEFAULT 'OPEN',
			reviewer_note TEXT NOT NULL DEFAULT '',
			updated_at DATETIME NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, created_at DESC);`,
		`CREATE TABLE IF NOT EXISTS dlp_rules (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			category TEXT NOT NULL,
			pattern_type TEXT NOT NULL,
			pattern TEXT NOT NULL,
			severity TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			description TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS repo_fingerprints (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			repo_name TEXT NOT NULL,
			commit_hash TEXT NOT NULL DEFAULT '',
			path_marker TEXT NOT NULL DEFAULT '',
			description TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS whitelists (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			entry_type TEXT NOT NULL,
			value TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS agents (
			agent_id TEXT PRIMARY KEY,
			hostname TEXT NOT NULL DEFAULT '',
			username TEXT NOT NULL DEFAULT '',
			os TEXT NOT NULL DEFAULT '',
			arch TEXT NOT NULL DEFAULT '',
			client_ip TEXT NOT NULL DEFAULT '',
			version TEXT NOT NULL DEFAULT '',
			shim_ready INTEGER NOT NULL DEFAULT 0,
			config_intact INTEGER NOT NULL DEFAULT 1,
			tamper_count INTEGER NOT NULL DEFAULT 0,
			blocked_bypass_count INTEGER NOT NULL DEFAULT 0,
			last_seen_at DATETIME NOT NULL
		);`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("migrate sqlite: %w", err)
		}
	}
	return nil
}

func (s *Store) seedDefaults() error {
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM dlp_rules`).Scan(&count); err != nil {
		return err
	}
	now := time.Now().UTC()
	if count == 0 {
		defaultRules := []model.DLPRule{
			{
				Name:        "企业邮箱域名提交记录",
				Category:    model.CatCorpIdentity,
				PatternType: model.PatternEmailDomain,
				Pattern:     `corp.com,company.com,internal.local`,
				Severity:    model.RiskHigh,
				Enabled:     true,
				Description: "外部推送的 Commit Author/Committer 邮箱包含企业内部域名",
			},
			{
				Name:        "AWS Access Key 凭据泄露",
				Category:    model.CatSecretDLP,
				PatternType: model.PatternRegex,
				Pattern:     `AKIA[0-9A-Z]{16}`,
				Severity:    model.RiskHigh,
				Enabled:     true,
				Description: "检测 AWS IAM Access Key ID 硬编码",
			},
			{
				Name:        "阿里云 AccessKey 凭据泄露",
				Category:    model.CatSecretDLP,
				PatternType: model.PatternRegex,
				Pattern:     `LTAI[0-9a-zA-Z]{12,20}`,
				Severity:    model.RiskHigh,
				Enabled:     true,
				Description: "检测阿里云 AccessKey ID 硬编码",
			},
			{
				Name:        "私钥文件头泄露 (RSA/OpenSSH/EC)",
				Category:    model.CatSecretDLP,
				PatternType: model.PatternRegex,
				Pattern:     `-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----`,
				Severity:    model.RiskCritical,
				Enabled:     true,
				Description: "检测明文私钥块被提交并推送到外部仓库",
			},
			{
				Name:        "通用 Token / Secret / 密码硬编码",
				Category:    model.CatSecretDLP,
				PatternType: model.PatternRegex,
				Pattern:     `(?i)(api_secret|app_secret|db_password|secret_key|private_token)\s*[:=]\s*['"][^'"]{8,}['"]`,
				Severity:    model.RiskHigh,
				Enabled:     true,
				Description: "检测配置文件或代码中的明文密钥与数据库口令赋值",
			},
			{
				Name:        "企业机密标识声明",
				Category:    model.CatSecretDLP,
				PatternType: model.PatternRegex,
				Pattern:     `(?i)(CONFIDENTIAL|INTERNAL USE ONLY|PROPRIETARY AND CONFIDENTIAL|内部绝密|公司机密)`,
				Severity:    model.RiskMedium,
				Enabled:     true,
				Description: "检测带有公司机密或版权声明头部的源码文件",
			},
			{
				Name:        "高危敏感凭据文件名",
				Category:    model.CatSecretDLP,
				PatternType: model.PatternFilename,
				Pattern:     `(?i)(^|/)\.env(\..*)?$|(^|/)id_(rsa|ed25519|ecdsa)$|\.(pem|key|p12|pfx|keystore)$`,
				Severity:    model.RiskHigh,
				Enabled:     true,
				Description: "检测 .env 环境配置或私钥证书文件外传",
			},
		}
		for _, r := range defaultRules {
			if _, err := s.CreateDLPRule(r); err != nil {
				return err
			}
		}
	}

	var wlCount int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM whitelists`).Scan(&wlCount); err != nil {
		return err
	}
	if wlCount == 0 {
		defaults := []model.WhitelistEntry{
			{
				EntryType:   model.WhitelistInternalHost,
				Value:       "*.corp.internal",
				Description: "企业内网 Git 域名（直通免解密）",
				CreatedAt:   now,
			},
			{
				EntryType:   model.WhitelistPassthroughHost,
				Value:       "ocsp.digicert.com",
				Description: "公共证书 OCSP 校验域名直通",
				CreatedAt:   now,
			},
		}
		for _, w := range defaults {
			if _, err := s.CreateWhitelist(w); err != nil {
				return err
			}
		}
	}
	var saasCount int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM whitelists WHERE entry_type = ?`, model.WhitelistKnownSaaSHost).Scan(&saasCount); err != nil {
		return err
	}
	if saasCount == 0 {
		saasHosts := []string{
			"github.com",
			"ssh.github.com",
			"gitlab.com",
			"gitee.com",
			"bitbucket.org",
			"codeberg.org",
			"e.coding.net",
		}
		for _, h := range saasHosts {
			if _, err := s.CreateWhitelist(model.WhitelistEntry{
				EntryType:   model.WhitelistKnownSaaSHost,
				Value:       h,
				Description: "已知公共代码托管平台（默认透明审计模式）",
				CreatedAt:   now,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// CreateAudit inserts a PushAuditEvent, its Commits and Files, and an Alert if provided.
func (s *Store) CreateAudit(ev *model.PushAuditEvent, alert *model.Alert) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	refJSON, _ := json.Marshal(ev.RefUpdates)
	findingsJSON, _ := json.Marshal(ev.Findings)

	res, err := tx.Exec(`INSERT INTO push_audits (
		created_at, protocol, client_ip, device_id, employee, remote_user,
		target_host, repo_path, target_url, action, ref_updates_json,
		commit_count, file_count, pack_bytes, duration_ms, upstream_status,
		risk_level, risk_score, summary, findings_json
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		ev.CreatedAt, ev.Protocol, ev.ClientIP, ev.DeviceID, ev.Employee, ev.RemoteUser,
		ev.TargetHost, ev.RepoPath, ev.TargetURL, ev.Action, string(refJSON),
		ev.CommitCount, ev.FileCount, ev.PackBytes, ev.DurationMs, ev.UpstreamStatus,
		ev.RiskLevel, ev.RiskScore, ev.Summary, string(findingsJSON),
	)
	if err != nil {
		return err
	}
	auditID, err := res.LastInsertId()
	if err != nil {
		return err
	}
	ev.ID = auditID

	for _, c := range ev.Commits {
		parentsJSON, _ := json.Marshal(c.Parents)
		if _, err := tx.Exec(`INSERT INTO audit_commits (
			audit_id, hash, tree_hash, parents_json, author_name, author_email,
			author_time, committer_name, committer_email, message
		) VALUES (?,?,?,?,?,?,?,?,?,?)`,
			auditID, c.Hash, c.TreeHash, string(parentsJSON), c.AuthorName, c.AuthorEmail,
			c.AuthorTime, c.CommitterName, c.CommitterEmail, c.Message,
		); err != nil {
			return err
		}
	}

	for _, f := range ev.Files {
		isBin := 0
		if f.IsBinary {
			isBin = 1
		}
		if _, err := tx.Exec(`INSERT INTO audit_files (
			audit_id, commit_hash, blob_hash, path, size, is_binary, snippet
		) VALUES (?,?,?,?,?,?,?)`,
			auditID, f.CommitHash, f.BlobHash, f.Path, f.Size, isBin, f.Snippet,
		); err != nil {
			return err
		}
	}

	if alert != nil {
		alert.AuditID = auditID
		if alert.CreatedAt.IsZero() {
			alert.CreatedAt = ev.CreatedAt
		}
		if alert.UpdatedAt.IsZero() {
			alert.UpdatedAt = ev.CreatedAt
		}
		if alert.Status == "" {
			alert.Status = model.AlertOpen
		}
		afJSON, _ := json.Marshal(alert.Findings)
		ares, err := tx.Exec(`INSERT INTO alerts (
			audit_id, created_at, severity, title, target_url, employee, device_id,
			findings_json, status, reviewer_note, updated_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			alert.AuditID, alert.CreatedAt, alert.Severity, alert.Title, alert.TargetURL,
			alert.Employee, alert.DeviceID, string(afJSON), alert.Status, alert.ReviewerNote, alert.UpdatedAt,
		)
		if err != nil {
			return err
		}
		alert.ID, _ = ares.LastInsertId()
	}

	return tx.Commit()
}

// ListAudits queries push audit summaries with optional filters.
func (s *Store) ListAudits(protocol, riskLevel, query string, limit, offset int) ([]model.PushAuditEvent, int64, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}

	var where []string
	var args []any
	if protocol != "" && protocol != "ALL" {
		where = append(where, "protocol = ?")
		args = append(args, protocol)
	}
	if riskLevel != "" && riskLevel != "ALL" {
		where = append(where, "risk_level = ?")
		args = append(args, riskLevel)
	}
	if q := strings.TrimSpace(query); q != "" {
		like := "%" + q + "%"
		where = append(where, `(target_url LIKE ? OR employee LIKE ? OR device_id LIKE ? OR remote_user LIKE ? OR summary LIKE ? OR EXISTS (SELECT 1 FROM audit_commits ac WHERE ac.audit_id = push_audits.id AND (ac.author_email LIKE ? OR ac.message LIKE ?)) OR EXISTS (SELECT 1 FROM audit_files af WHERE af.audit_id = push_audits.id AND af.path LIKE ?))`)
		args = append(args, like, like, like, like, like, like, like, like)
	}

	whereClause := ""
	if len(where) > 0 {
		whereClause = " WHERE " + strings.Join(where, " AND ")
	}

	var total int64
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM push_audits`+whereClause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	qArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.Query(`SELECT id, created_at, protocol, client_ip, device_id, employee, remote_user,
		target_host, repo_path, target_url, action, ref_updates_json,
		commit_count, file_count, pack_bytes, duration_ms, upstream_status,
		risk_level, risk_score, summary, findings_json
		FROM push_audits`+whereClause+` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, qArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]model.PushAuditEvent, 0)
	for rows.Next() {
		ev, err := scanAuditRow(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, ev)
	}
	return out, total, rows.Err()
}

// GetAuditDetail retrieves an audit event with its unpacked commits and files.
func (s *Store) GetAuditDetail(id int64) (*model.PushAuditEvent, error) {
	row := s.db.QueryRow(`SELECT id, created_at, protocol, client_ip, device_id, employee, remote_user,
		target_host, repo_path, target_url, action, ref_updates_json,
		commit_count, file_count, pack_bytes, duration_ms, upstream_status,
		risk_level, risk_score, summary, findings_json
		FROM push_audits WHERE id = ?`, id)
	ev, err := scanAuditRow(row)
	if err != nil {
		return nil, err
	}

	cRows, err := s.db.Query(`SELECT id, audit_id, hash, tree_hash, parents_json, author_name, author_email,
		author_time, committer_name, committer_email, message
		FROM audit_commits WHERE audit_id = ? ORDER BY id ASC`, id)
	if err != nil {
		return nil, err
	}
	defer cRows.Close()
	for cRows.Next() {
		var c model.CommitRecord
		var parentsJSON string
		if err := cRows.Scan(&c.ID, &c.AuditID, &c.Hash, &c.TreeHash, &parentsJSON, &c.AuthorName, &c.AuthorEmail, &c.AuthorTime, &c.CommitterName, &c.CommitterEmail, &c.Message); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(parentsJSON), &c.Parents)
		ev.Commits = append(ev.Commits, c)
	}

	fRows, err := s.db.Query(`SELECT id, audit_id, commit_hash, blob_hash, path, size, is_binary, snippet
		FROM audit_files WHERE audit_id = ? ORDER BY id ASC`, id)
	if err != nil {
		return nil, err
	}
	defer fRows.Close()
	for fRows.Next() {
		var f model.FileRecord
		var isBin int
		if err := fRows.Scan(&f.ID, &f.AuditID, &f.CommitHash, &f.BlobHash, &f.Path, &f.Size, &isBin, &f.Snippet); err != nil {
			return nil, err
		}
		f.IsBinary = isBin == 1
		ev.Files = append(ev.Files, f)
	}

	return &ev, nil
}

// ListAlerts queries alerts with optional status/severity filters.
func (s *Store) ListAlerts(status, severity string, limit int) ([]model.Alert, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	var where []string
	var args []any
	if status != "" && status != "ALL" {
		where = append(where, "status = ?")
		args = append(args, status)
	}
	if severity != "" && severity != "ALL" {
		where = append(where, "severity = ?")
		args = append(args, severity)
	}
	whereClause := ""
	if len(where) > 0 {
		whereClause = " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, limit)
	rows, err := s.db.Query(`SELECT id, audit_id, created_at, severity, title, target_url, employee, device_id,
		findings_json, status, reviewer_note, updated_at
		FROM alerts`+whereClause+` ORDER BY created_at DESC, id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.Alert, 0)
	for rows.Next() {
		var a model.Alert
		var fJSON string
		if err := rows.Scan(&a.ID, &a.AuditID, &a.CreatedAt, &a.Severity, &a.Title, &a.TargetURL, &a.Employee, &a.DeviceID, &fJSON, &a.Status, &a.ReviewerNote, &a.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(fJSON), &a.Findings)
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpdateAlertStatus updates an alert's triage status and reviewer note.
func (s *Store) UpdateAlertStatus(id int64, status, note string) error {
	_, err := s.db.Exec(`UPDATE alerts SET status = ?, reviewer_note = ?, updated_at = ? WHERE id = ?`,
		status, note, time.Now().UTC(), id)
	return err
}

// ListDLPRules returns all configured DLP rules.
func (s *Store) ListDLPRules() ([]model.DLPRule, error) {
	rows, err := s.db.Query(`SELECT id, name, category, pattern_type, pattern, severity, enabled, description, created_at FROM dlp_rules ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.DLPRule, 0)
	for rows.Next() {
		var r model.DLPRule
		var en int
		if err := rows.Scan(&r.ID, &r.Name, &r.Category, &r.PatternType, &r.Pattern, &r.Severity, &en, &r.Description, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Enabled = en == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateDLPRule creates a new DLP rule.
func (s *Store) CreateDLPRule(r model.DLPRule) (model.DLPRule, error) {
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	en := 0
	if r.Enabled {
		en = 1
	}
	res, err := s.db.Exec(`INSERT INTO dlp_rules (name, category, pattern_type, pattern, severity, enabled, description, created_at) VALUES (?,?,?,?,?,?,?,?)`,
		r.Name, r.Category, r.PatternType, r.Pattern, r.Severity, en, r.Description, r.CreatedAt)
	if err != nil {
		return r, err
	}
	r.ID, _ = res.LastInsertId()
	return r, nil
}

// UpdateDLPRuleEnabled toggles rule enabled state.
func (s *Store) UpdateDLPRuleEnabled(id int64, enabled bool) error {
	en := 0
	if enabled {
		en = 1
	}
	_, err := s.db.Exec(`UPDATE dlp_rules SET enabled = ? WHERE id = ?`, en, id)
	return err
}

// DeleteDLPRule removes a rule by ID.
func (s *Store) DeleteDLPRule(id int64) error {
	_, err := s.db.Exec(`DELETE FROM dlp_rules WHERE id = ?`, id)
	return err
}

// ListFingerprints returns all registered internal repo fingerprints.
func (s *Store) ListFingerprints() ([]model.RepoFingerprint, error) {
	rows, err := s.db.Query(`SELECT id, repo_name, commit_hash, path_marker, description, created_at FROM repo_fingerprints ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.RepoFingerprint, 0)
	for rows.Next() {
		var fp model.RepoFingerprint
		if err := rows.Scan(&fp.ID, &fp.RepoName, &fp.CommitHash, &fp.PathMarker, &fp.Description, &fp.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, fp)
	}
	return out, rows.Err()
}

// CreateFingerprint adds an internal repository commit/path fingerprint.
func (s *Store) CreateFingerprint(fp model.RepoFingerprint) (model.RepoFingerprint, error) {
	if fp.CreatedAt.IsZero() {
		fp.CreatedAt = time.Now().UTC()
	}
	fp.CommitHash = strings.ToLower(strings.TrimSpace(fp.CommitHash))
	fp.PathMarker = strings.TrimSpace(fp.PathMarker)
	res, err := s.db.Exec(`INSERT INTO repo_fingerprints (repo_name, commit_hash, path_marker, description, created_at) VALUES (?,?,?,?,?)`,
		fp.RepoName, fp.CommitHash, fp.PathMarker, fp.Description, fp.CreatedAt)
	if err != nil {
		return fp, err
	}
	fp.ID, _ = res.LastInsertId()
	return fp, nil
}

// DeleteFingerprint deletes a fingerprint by ID.
func (s *Store) DeleteFingerprint(id int64) error {
	_, err := s.db.Exec(`DELETE FROM repo_fingerprints WHERE id = ?`, id)
	return err
}

// ListWhitelists returns all whitelist entries.
func (s *Store) ListWhitelists() ([]model.WhitelistEntry, error) {
	rows, err := s.db.Query(`SELECT id, entry_type, value, description, created_at FROM whitelists ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.WhitelistEntry, 0)
	for rows.Next() {
		var w model.WhitelistEntry
		if err := rows.Scan(&w.ID, &w.EntryType, &w.Value, &w.Description, &w.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// CreateWhitelist adds a whitelist entry.
func (s *Store) CreateWhitelist(w model.WhitelistEntry) (model.WhitelistEntry, error) {
	if w.CreatedAt.IsZero() {
		w.CreatedAt = time.Now().UTC()
	}
	w.Value = strings.ToLower(strings.TrimSpace(w.Value))
	res, err := s.db.Exec(`INSERT INTO whitelists (entry_type, value, description, created_at) VALUES (?,?,?,?)`,
		w.EntryType, w.Value, w.Description, w.CreatedAt)
	if err != nil {
		return w, err
	}
	w.ID, _ = res.LastInsertId()
	return w, nil
}

// DeleteWhitelist deletes a whitelist entry by ID.
func (s *Store) DeleteWhitelist(id int64) error {
	_, err := s.db.Exec(`DELETE FROM whitelists WHERE id = ?`, id)
	return err
}

// GetWebhookSettings retrieves outbound webhook config.
func (s *Store) GetWebhookSettings() (model.WebhookSettings, error) {
	ws := model.WebhookSettings{MinSeverity: model.RiskHigh}
	var raw string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = 'webhook'`).Scan(&raw)
	if err == sql.ErrNoRows {
		return ws, nil
	}
	if err != nil {
		return ws, err
	}
	_ = json.Unmarshal([]byte(raw), &ws)
	if ws.MinSeverity == "" {
		ws.MinSeverity = model.RiskHigh
	}
	return ws, nil
}

// SaveWebhookSettings persists outbound webhook config.
func (s *Store) SaveWebhookSettings(ws model.WebhookSettings) error {
	raw, _ := json.Marshal(ws)
	_, err := s.db.Exec(`INSERT INTO settings (key, value) VALUES ('webhook', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, string(raw))
	return err
}

// GetSelfHostedGuardSettings retrieves personal self-hosted GitLab/Gitea guard configuration.
func (s *Store) GetSelfHostedGuardSettings() (model.SelfHostedGuardSettings, error) {
	cfg := model.SelfHostedGuardSettings{
		Enabled:             true,
		Action:              model.ActionBlock,
		BlockBareIP:         true,
		BlockCustomSSHPort:  true,
		BlockCustomHTTPPort: true,
		BlockUnknownDomain:  true,
	}
	var raw string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = 'self_hosted_guard'`).Scan(&raw)
	if err == sql.ErrNoRows {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, fmt.Errorf("decode self-hosted guard settings: %w", err)
	}
	if cfg.Action == "" {
		cfg.Action = model.ActionBlock
	}
	return cfg, nil
}

// SaveSelfHostedGuardSettings persists personal self-hosted GitLab guard configuration.
func (s *Store) SaveSelfHostedGuardSettings(cfg model.SelfHostedGuardSettings) error {
	if cfg.Action != model.ActionAudit && cfg.Action != model.ActionBlock {
		cfg.Action = model.ActionBlock
	}
	raw, _ := json.Marshal(cfg)
	_, err := s.db.Exec(`INSERT INTO settings (key, value) VALUES ('self_hosted_guard', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, string(raw))
	return err
}

// UpsertAgentHeartbeat inserts or updates an endpoint security agent heartbeat.
func (s *Store) UpsertAgentHeartbeat(a model.AgentStatus) error {
	if a.LastSeenAt.IsZero() {
		a.LastSeenAt = time.Now().UTC()
	}
	shimReady := 0
	if a.ShimReady {
		shimReady = 1
	}
	configIntact := 0
	if a.ConfigIntact {
		configIntact = 1
	}
	_, err := s.db.Exec(`INSERT INTO agents (
		agent_id, hostname, username, os, arch, client_ip, version,
		shim_ready, config_intact, tamper_count, blocked_bypass_count, last_seen_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT(agent_id) DO UPDATE SET
		hostname = excluded.hostname,
		username = excluded.username,
		os = excluded.os,
		arch = excluded.arch,
		client_ip = excluded.client_ip,
		version = excluded.version,
		shim_ready = excluded.shim_ready,
		config_intact = excluded.config_intact,
		tamper_count = MAX(agents.tamper_count, excluded.tamper_count),
		blocked_bypass_count = MAX(agents.blocked_bypass_count, excluded.blocked_bypass_count),
		last_seen_at = excluded.last_seen_at`,
		a.AgentID, a.Hostname, a.Username, a.OS, a.Arch, a.ClientIP, a.Version,
		shimReady, configIntact, a.TamperCount, a.BlockedBypassCount, a.LastSeenAt,
	)
	return err
}

// ListAgents returns all registered endpoint security agents ordered by last heartbeat.
func (s *Store) ListAgents() ([]model.AgentStatus, error) {
	rows, err := s.db.Query(`SELECT agent_id, hostname, username, os, arch, client_ip, version,
		shim_ready, config_intact, tamper_count, blocked_bypass_count, last_seen_at
		FROM agents ORDER BY last_seen_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().UTC()
	out := make([]model.AgentStatus, 0)
	for rows.Next() {
		var a model.AgentStatus
		var sr, ci int
		if err := rows.Scan(
			&a.AgentID, &a.Hostname, &a.Username, &a.OS, &a.Arch, &a.ClientIP, &a.Version,
			&sr, &ci, &a.TamperCount, &a.BlockedBypassCount, &a.LastSeenAt,
		); err != nil {
			return nil, err
		}
		a.ShimReady = sr == 1
		a.ConfigIntact = ci == 1
		a.Online = now.Sub(a.LastSeenAt) < 60*time.Second
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetDashboardStats computes metrics and recent items for the overview dashboard.
func (s *Store) GetDashboardStats() (*model.DashboardStats, error) {
	stats := &model.DashboardStats{
		ProtocolCounts: map[string]int64{
			model.ProtocolHTTPS:      0,
			model.ProtocolSSH:        0,
			model.ProtocolGitLFS:     0,
			model.ProtocolSSHOver443: 0,
			model.ProtocolAgent:      0,
		},
		RiskCounts: map[string]int64{
			model.RiskClean:    0,
			model.RiskLow:      0,
			model.RiskMedium:   0,
			model.RiskHigh:     0,
			model.RiskCritical: 0,
		},
		TopTargets: make([]model.TargetSummary, 0),
	}

	if err := s.db.QueryRow(`SELECT COUNT(1), COALESCE(SUM(pack_bytes), 0) FROM push_audits`).Scan(&stats.TotalPushes, &stats.TotalBytes); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM push_audits WHERE upstream_status = 'BLOCKED'`).Scan(&stats.BlockedPushes); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM agents WHERE last_seen_at >= ?`, time.Now().UTC().Add(-60*time.Second)).Scan(&stats.OnlineAgents); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM alerts WHERE status = 'OPEN'`).Scan(&stats.OpenAlerts); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM alerts WHERE status = 'OPEN' AND severity IN ('HIGH', 'CRITICAL')`).Scan(&stats.HighCriticalOpen); err != nil {
		return nil, err
	}

	pRows, err := s.db.Query(`SELECT protocol, COUNT(1) FROM push_audits GROUP BY protocol`)
	if err != nil {
		return nil, err
	}
	for pRows.Next() {
		var p string
		var cnt int64
		if err := pRows.Scan(&p, &cnt); err == nil {
			stats.ProtocolCounts[p] = cnt
		}
	}
	_ = pRows.Close()

	rRows, err := s.db.Query(`SELECT risk_level, COUNT(1) FROM push_audits GROUP BY risk_level`)
	if err != nil {
		return nil, err
	}
	for rRows.Next() {
		var r string
		var cnt int64
		if err := rRows.Scan(&r, &cnt); err == nil {
			stats.RiskCounts[r] = cnt
		}
	}
	_ = rRows.Close()

	tRows, err := s.db.Query(`SELECT target_url, COUNT(1) AS cnt, COALESCE(SUM(pack_bytes),0),
		MAX(CASE risk_level WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END) AS max_r
		FROM push_audits GROUP BY target_url ORDER BY cnt DESC LIMIT 6`)
	if err != nil {
		return nil, err
	}
	for tRows.Next() {
		var ts model.TargetSummary
		var maxRank int
		if err := tRows.Scan(&ts.TargetURL, &ts.PushCount, &ts.TotalBytes, &maxRank); err == nil {
			ts.MaxRisk = rankToRisk(maxRank)
			stats.TopTargets = append(stats.TopTargets, ts)
		}
	}
	_ = tRows.Close()

	recentAudits, _, err := s.ListAudits("", "", "", 8, 0)
	if err != nil {
		return nil, err
	}
	stats.RecentAudits = recentAudits

	recentAlerts, err := s.ListAlerts("OPEN", "", 6)
	if err != nil {
		return nil, err
	}
	stats.RecentAlerts = recentAlerts

	return stats, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanAuditRow(row rowScanner) (model.PushAuditEvent, error) {
	var ev model.PushAuditEvent
	var refJSON, findingsJSON string
	err := row.Scan(
		&ev.ID, &ev.CreatedAt, &ev.Protocol, &ev.ClientIP, &ev.DeviceID, &ev.Employee, &ev.RemoteUser,
		&ev.TargetHost, &ev.RepoPath, &ev.TargetURL, &ev.Action, &refJSON,
		&ev.CommitCount, &ev.FileCount, &ev.PackBytes, &ev.DurationMs, &ev.UpstreamStatus,
		&ev.RiskLevel, &ev.RiskScore, &ev.Summary, &findingsJSON,
	)
	if err != nil {
		return ev, err
	}
	_ = json.Unmarshal([]byte(refJSON), &ev.RefUpdates)
	_ = json.Unmarshal([]byte(findingsJSON), &ev.Findings)
	if ev.RefUpdates == nil {
		ev.RefUpdates = make([]model.RefUpdate, 0)
	}
	if ev.Findings == nil {
		ev.Findings = make([]model.Finding, 0)
	}
	ev.Blocked = ev.UpstreamStatus == "BLOCKED"
	return ev, nil
}

func rankToRisk(rank int) string {
	switch rank {
	case 4:
		return model.RiskCritical
	case 3:
		return model.RiskHigh
	case 2:
		return model.RiskMedium
	case 1:
		return model.RiskLow
	default:
		return model.RiskClean
	}
}

package model

import "time"

// Protocol constants for audited Git exfiltration channels.
const (
	ProtocolHTTPS      = "HTTPS"
	ProtocolSSH        = "SSH"
	ProtocolGitLFS     = "GIT_LFS"
	ProtocolSSHOver443 = "SSH_OVER_443"
	ProtocolAgent      = "ENDPOINT_AGENT"
)

// Risk level constants ordered from lowest to highest severity.
const (
	RiskClean    = "CLEAN"
	RiskLow      = "LOW"
	RiskMedium   = "MEDIUM"
	RiskHigh     = "HIGH"
	RiskCritical = "CRITICAL"
)

// Alert triage status constants.
const (
	AlertOpen          = "OPEN"
	AlertAcknowledged  = "ACKNOWLEDGED"
	AlertResolved      = "RESOLVED"
	AlertFalsePositive = "FALSE_POSITIVE"
)

// Rule categories.
const (
	CatCorpIdentity    = "CORP_IDENTITY"
	CatRepoFingerprint = "REPO_FINGERPRINT"
	CatSecretDLP       = "SECRET_DLP"
	CatAnomaly         = "ANOMALY"
)

// Rule pattern types.
const (
	PatternRegex       = "REGEX"
	PatternKeyword     = "KEYWORD"
	PatternFilename    = "FILENAME"
	PatternEmailDomain = "EMAIL_DOMAIN"
)

// Whitelist entry types.
const (
	WhitelistPassthroughHost = "PASSTHROUGH_HOST"
	WhitelistApprovedRepo    = "APPROVED_REPO"
	WhitelistInternalHost    = "INTERNAL_HOST"
	WhitelistKnownSaaSHost   = "KNOWN_SAAS_HOST"
)

// Policy enforcement actions.
const (
	ActionAudit = "AUDIT"
	ActionBlock = "BLOCK"
)

// RefUpdate represents a Git reference update line from pkt-line.
type RefUpdate struct {
	OldOID  string `json:"old_oid"`
	NewOID  string `json:"new_oid"`
	RefName string `json:"ref_name"`
}

// CommitRecord represents a parsed Git commit inside a push packfile.
type CommitRecord struct {
	ID             int64     `json:"id,omitempty"`
	AuditID        int64     `json:"audit_id,omitempty"`
	Hash           string    `json:"hash"`
	TreeHash       string    `json:"tree_hash"`
	Parents        []string  `json:"parents"`
	AuthorName     string    `json:"author_name"`
	AuthorEmail    string    `json:"author_email"`
	AuthorTime     string    `json:"author_time"`
	CommitterName  string    `json:"committer_name"`
	CommitterEmail string    `json:"committer_email"`
	Message        string    `json:"message"`
}

// FileRecord represents a reconstructed file blob or incremental delta insert snippet.
type FileRecord struct {
	ID         int64  `json:"id,omitempty"`
	AuditID    int64  `json:"audit_id,omitempty"`
	CommitHash string `json:"commit_hash"`
	BlobHash   string `json:"blob_hash"`
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	IsBinary   bool   `json:"is_binary"`
	Snippet    string `json:"snippet"`
	FullText   string `json:"-"` // Used for in-memory DLP scanning; not persisted verbatim when huge.
}

// Finding describes a single matched DLP/fingerprint/anomaly detection.
type Finding struct {
	RuleID   int64  `json:"rule_id,omitempty"`
	RuleName string `json:"rule_name"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	Target   string `json:"target"`
	Evidence string `json:"evidence"`
}

// PushAuditEvent captures an audited Git push or security anomaly.
type PushAuditEvent struct {
	ID              int64          `json:"id"`
	CreatedAt       time.Time      `json:"created_at"`
	Protocol        string         `json:"protocol"`
	ClientIP        string         `json:"client_ip"`
	DeviceID        string         `json:"device_id"`
	Employee        string         `json:"employee"`
	RemoteUser      string         `json:"remote_user"`
	TargetHost      string         `json:"target_host"`
	RepoPath        string         `json:"repo_path"`
	TargetURL       string         `json:"target_url"`
	Action          string         `json:"action"`
	RefUpdates      []RefUpdate    `json:"ref_updates"`
	CommitCount     int            `json:"commit_count"`
	FileCount       int            `json:"file_count"`
	PackBytes       int64          `json:"pack_bytes"`
	DurationMs      int64          `json:"duration_ms"`
	UpstreamStatus  string         `json:"upstream_status"`
	Blocked         bool           `json:"blocked"`
	RiskLevel       string         `json:"risk_level"`
	RiskScore       int            `json:"risk_score"`
	Summary         string         `json:"summary"`
	Findings        []Finding      `json:"findings"`
	Commits         []CommitRecord `json:"commits,omitempty"`
	Files           []FileRecord   `json:"files,omitempty"`
}

// Alert represents a triageable security alert linked to an audit event.
type Alert struct {
	ID           int64     `json:"id"`
	AuditID      int64     `json:"audit_id"`
	CreatedAt    time.Time `json:"created_at"`
	Severity     string    `json:"severity"`
	Title        string    `json:"title"`
	TargetURL    string    `json:"target_url"`
	Employee     string    `json:"employee"`
	DeviceID     string    `json:"device_id"`
	Findings     []Finding `json:"findings"`
	Status       string    `json:"status"`
	ReviewerNote string    `json:"reviewer_note"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// DLPRule defines a configurable inspection rule.
type DLPRule struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Category    string    `json:"category"`
	PatternType string    `json:"pattern_type"`
	Pattern     string    `json:"pattern"`
	Severity    string    `json:"severity"`
	Enabled     bool      `json:"enabled"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
}

// RepoFingerprint registers an internal repository root/milestone commit hash or path marker.
type RepoFingerprint struct {
	ID          int64     `json:"id"`
	RepoName    string    `json:"repo_name"`
	CommitHash  string    `json:"commit_hash"`
	PathMarker  string    `json:"path_marker"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
}

// WhitelistEntry configures TLS passthrough hosts, internal hosts, or approved external repos.
type WhitelistEntry struct {
	ID          int64     `json:"id"`
	EntryType   string    `json:"entry_type"`
	Value       string    `json:"value"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
}

// WebhookSettings stores outbound alert notification settings.
type WebhookSettings struct {
	URL         string `json:"url"`
	Enabled     bool   `json:"enabled"`
	MinSeverity string `json:"min_severity"`
}

// SelfHostedGuardSettings controls identification and blocking of personal self-hosted GitLab/Gitea servers.
type SelfHostedGuardSettings struct {
	Enabled             bool   `json:"enabled"`
	Action              string `json:"action"` // "BLOCK" or "AUDIT"
	BlockBareIP         bool   `json:"block_bare_ip"`
	BlockCustomSSHPort  bool   `json:"block_custom_ssh_port"`
	BlockCustomHTTPPort bool   `json:"block_custom_http_port"`
	BlockUnknownDomain  bool   `json:"block_unknown_domain"`
}

// AgentStatus tracks an endpoint security daemon's health and anti-tamper telemetry.
type AgentStatus struct {
	AgentID            string    `json:"agent_id"`
	Hostname           string    `json:"hostname"`
	Username           string    `json:"username"`
	OS                 string    `json:"os"`
	Arch               string    `json:"arch"`
	ClientIP           string    `json:"client_ip"`
	Version            string    `json:"version"`
	ShimReady          bool      `json:"shim_ready"`
	ConfigIntact       bool      `json:"config_intact"`
	TamperCount        int64     `json:"tamper_count"`
	BlockedBypassCount int64     `json:"blocked_bypass_count"`
	LastSeenAt         time.Time `json:"last_seen_at"`
	Online             bool      `json:"online"`
}

// AgentEventRequest represents a tamper or bypass alert reported by gitgw-agent.
type AgentEventRequest struct {
	AgentID   string `json:"agent_id"`
	Hostname  string `json:"hostname"`
	Username  string `json:"username"`
	EventType string `json:"event_type"`
	Severity  string `json:"severity"`
	Title     string `json:"title"`
	Target    string `json:"target"`
	Evidence  string `json:"evidence"`
}

// DashboardStats summarizes gateway telemetry for the overview UI.
type DashboardStats struct {
	TotalPushes      int64            `json:"total_pushes"`
	BlockedPushes    int64            `json:"blocked_pushes"`
	OnlineAgents     int64            `json:"online_agents"`
	OpenAlerts       int64            `json:"open_alerts"`
	HighCriticalOpen int64            `json:"high_critical_open"`
	TotalBytes       int64            `json:"total_bytes"`
	ProtocolCounts   map[string]int64 `json:"protocol_counts"`
	RiskCounts       map[string]int64 `json:"risk_counts"`
	TopTargets       []TargetSummary  `json:"top_targets"`
	RecentAudits     []PushAuditEvent `json:"recent_audits"`
	RecentAlerts     []Alert          `json:"recent_alerts"`
}

// TargetSummary aggregates push volume by target URL.
type TargetSummary struct {
	TargetURL  string `json:"target_url"`
	PushCount  int64  `json:"push_count"`
	TotalBytes int64  `json:"total_bytes"`
	MaxRisk    string `json:"max_risk"`
}

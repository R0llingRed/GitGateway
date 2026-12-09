export interface RefUpdate {
  old_oid: string;
  new_oid: string;
  ref_name: string;
}

export interface CommitRecord {
  id?: number;
  hash: string;
  tree_hash: string;
  parents: string[];
  author_name: string;
  author_email: string;
  author_time: string;
  committer_name: string;
  committer_email: string;
  message: string;
}

export interface FileRecord {
  id?: number;
  commit_hash: string;
  blob_hash: string;
  path: string;
  size: number;
  is_binary: boolean;
  snippet: string;
}

export interface Finding {
  rule_id?: number;
  rule_name: string;
  category: string;
  severity: string;
  target: string;
  evidence: string;
}

export interface PushAuditEvent {
  id: number;
  created_at: string;
  protocol: string;
  client_ip: string;
  device_id: string;
  employee: string;
  remote_user: string;
  target_host: string;
  repo_path: string;
  target_url: string;
  action: string;
  ref_updates: RefUpdate[];
  commit_count: number;
  file_count: number;
  pack_bytes: number;
  duration_ms: number;
  upstream_status: string;
  blocked?: boolean;
  risk_level: string;
  risk_score: number;
  summary: string;
  findings: Finding[];
  commits?: CommitRecord[];
  files?: FileRecord[];
}

export interface Alert {
  id: number;
  audit_id: number;
  created_at: string;
  severity: string;
  title: string;
  target_url: string;
  employee: string;
  device_id: string;
  findings: Finding[];
  status: string;
  reviewer_note: string;
  updated_at: string;
}

export interface DLPRule {
  id: number;
  name: string;
  category: string;
  pattern_type: string;
  pattern: string;
  severity: string;
  enabled: boolean;
  description: string;
  created_at: string;
}

export interface RepoFingerprint {
  id: number;
  repo_name: string;
  commit_hash: string;
  path_marker: string;
  description: string;
  created_at: string;
}

export interface WhitelistEntry {
  id: number;
  entry_type: string;
  value: string;
  description: string;
  created_at: string;
}

export interface WebhookSettings {
  url: string;
  enabled: boolean;
  min_severity: string;
}

export interface SelfHostedGuardSettings {
  enabled: boolean;
  action: 'BLOCK' | 'AUDIT';
  block_bare_ip: boolean;
  block_custom_ssh_port: boolean;
  block_custom_http_port: boolean;
  block_unknown_domain: boolean;
}

export interface AgentStatus {
  agent_id: string;
  hostname: string;
  username: string;
  os: string;
  arch: string;
  client_ip: string;
  version: string;
  shim_ready: boolean;
  config_intact: boolean;
  tamper_count: number;
  blocked_bypass_count: number;
  last_seen_at: string;
  online: boolean;
}

export interface DashboardStats {
  total_pushes: number;
  blocked_pushes: number;
  online_agents: number;
  open_alerts: number;
  high_critical_open: number;
  total_bytes: number;
  protocol_counts: Record<string, number>;
  risk_counts: Record<string, number>;
  top_targets: {
    target_url: string;
    push_count: number;
    total_bytes: number;
    max_risk: string;
  }[];
  recent_audits: PushAuditEvent[];
  recent_alerts: Alert[];
}

export interface EnrollInfo {
  ca_subject: string;
  ca_fingerprint: string;
  ca_not_after: string;
  public_host: string;
  proxy_port: string;
  ssh_port: string;
  admin_port: string;
  corp_domains: string[];
  scripts: {
    windows_gpo: string;
    macos_mdm: string;
    sandbox_cmd: string;
  };
}

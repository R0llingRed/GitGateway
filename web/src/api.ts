import type {
  AgentStatus,
  Alert,
  DashboardStats,
  DLPRule,
  EnrollInfo,
  PushAuditEvent,
  RepoFingerprint,
  SelfHostedGuardSettings,
  WebhookSettings,
  WhitelistEntry,
} from './types';

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });
  if (!res.ok) {
    const msg = await res.text();
    throw new Error(msg || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getStats: () => req<DashboardStats>('/api/v1/stats'),

  listAudits: (params: { protocol?: string; risk_level?: string; q?: string; limit?: number; offset?: number }) => {
    const sp = new URLSearchParams();
    if (params.protocol && params.protocol !== 'ALL') sp.set('protocol', params.protocol);
    if (params.risk_level && params.risk_level !== 'ALL') sp.set('risk_level', params.risk_level);
    if (params.q) sp.set('q', params.q);
    if (params.limit !== undefined) sp.set('limit', String(params.limit));
    if (params.offset !== undefined) sp.set('offset', String(params.offset));
    return req<{ items: PushAuditEvent[]; total: number }>(`/api/v1/audits?${sp.toString()}`);
  },

  getAuditDetail: (id: number) => req<PushAuditEvent>(`/api/v1/audits/${id}`),

  listAlerts: (params: { status?: string; severity?: string }) => {
    const sp = new URLSearchParams();
    if (params.status && params.status !== 'ALL') sp.set('status', params.status);
    if (params.severity && params.severity !== 'ALL') sp.set('severity', params.severity);
    return req<{ items: Alert[] }>(`/api/v1/alerts?${sp.toString()}`);
  },

  updateAlert: (id: number, status: string, reviewer_note: string) =>
    req<{ status: string }>(`/api/v1/alerts/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status, reviewer_note }),
    }),

  listRules: () => req<{ items: DLPRule[] }>('/api/v1/rules'),
  createRule: (rule: Partial<DLPRule>) =>
    req<DLPRule>('/api/v1/rules', { method: 'POST', body: JSON.stringify(rule) }),
  toggleRule: (id: number, enabled: boolean) =>
    req<{ status: string }>(`/api/v1/rules/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled }),
    }),
  deleteRule: (id: number) => req<{ status: string }>(`/api/v1/rules/${id}`, { method: 'DELETE' }),

  listFingerprints: () => req<{ items: RepoFingerprint[] }>('/api/v1/fingerprints'),
  createFingerprint: (fp: Partial<RepoFingerprint>) =>
    req<RepoFingerprint>('/api/v1/fingerprints', { method: 'POST', body: JSON.stringify(fp) }),
  deleteFingerprint: (id: number) =>
    req<{ status: string }>(`/api/v1/fingerprints/${id}`, { method: 'DELETE' }),

  listWhitelists: () => req<{ items: WhitelistEntry[] }>('/api/v1/whitelists'),
  createWhitelist: (wl: Partial<WhitelistEntry>) =>
    req<WhitelistEntry>('/api/v1/whitelists', { method: 'POST', body: JSON.stringify(wl) }),
  deleteWhitelist: (id: number) =>
    req<{ status: string }>(`/api/v1/whitelists/${id}`, { method: 'DELETE' }),

  getWebhook: () => req<WebhookSettings>('/api/v1/settings/webhook'),
  saveWebhook: (ws: WebhookSettings) =>
    req<WebhookSettings>('/api/v1/settings/webhook', { method: 'PUT', body: JSON.stringify(ws) }),
  testWebhook: (url: string) =>
    req<{ status: string }>('/api/v1/settings/webhook/test', {
      method: 'POST',
      body: JSON.stringify({ url }),
    }),

  getSelfHostedGuard: () => req<SelfHostedGuardSettings>('/api/v1/settings/self-hosted-guard'),
  saveSelfHostedGuard: (cfg: SelfHostedGuardSettings) =>
    req<SelfHostedGuardSettings>('/api/v1/settings/self-hosted-guard', {
      method: 'PUT',
      body: JSON.stringify(cfg),
    }),

  listAgents: () => req<{ items: AgentStatus[] }>('/api/v1/agents'),

  getEnrollInfo: () => req<EnrollInfo>('/api/v1/enroll/info'),
};

export function formatBytes(bytes: number): string {
  if (!bytes) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

export function formatTime(iso: string): string {
  if (!iso) return '-';
  return new Date(iso).toLocaleString('zh-CN', { hour12: false });
}

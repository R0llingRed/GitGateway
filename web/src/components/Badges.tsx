import React from 'react';

export function RiskBadge({ level }: { level: string }) {
  const styles: Record<string, string> = {
    CRITICAL: 'bg-red-100 text-red-800 border-red-300',
    HIGH: 'bg-orange-100 text-orange-800 border-orange-300',
    MEDIUM: 'bg-amber-100 text-amber-800 border-amber-300',
    LOW: 'bg-sky-100 text-sky-800 border-sky-300',
    CLEAN: 'bg-emerald-100 text-emerald-800 border-emerald-300',
  };
  const labels: Record<string, string> = {
    CRITICAL: '严重 CRITICAL',
    HIGH: '高危 HIGH',
    MEDIUM: '中危 MEDIUM',
    LOW: '低危 LOW',
    CLEAN: '合规 CLEAN',
  };
  const cls = styles[level] ?? 'bg-slate-100 text-slate-700 border-slate-200';
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-xs font-semibold rounded border ${cls}`}>
      {labels[level] ?? level}
    </span>
  );
}

export function ProtocolBadge({ protocol }: { protocol: string }) {
  const styles: Record<string, string> = {
    HTTPS: 'bg-indigo-50 text-indigo-700 border-indigo-200',
    SSH: 'bg-purple-50 text-purple-700 border-purple-200',
    GIT_LFS: 'bg-cyan-50 text-cyan-700 border-cyan-200',
    SSH_OVER_443: 'bg-rose-50 text-rose-700 border-rose-200',
    ENDPOINT_AGENT: 'bg-amber-50 text-amber-800 border-amber-200',
  };
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-xs font-mono font-medium rounded border ${styles[protocol] ?? 'bg-slate-100 text-slate-700 border-slate-200'}`}>
      {protocol}
    </span>
  );
}

export function ActionStatusBadge({ blocked, upstreamStatus }: { blocked?: boolean; upstreamStatus?: string }) {
  const isBlocked = blocked || upstreamStatus === 'BLOCKED';
  if (isBlocked) {
    return (
      <span className="inline-flex items-center px-2 py-0.5 text-xs font-semibold rounded border bg-rose-600 text-white border-rose-700">
        已阻断 BLOCKED
      </span>
    );
  }
  return (
    <span className="inline-flex items-center px-2 py-0.5 text-xs font-medium rounded border bg-slate-100 text-slate-600 border-slate-200">
      透明审计
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const map: Record<string, { label: string; cls: string }> = {
    OPEN: { label: '待处置', cls: 'bg-rose-100 text-rose-800 border-rose-200' },
    ACKNOWLEDGED: { label: '跟进中', cls: 'bg-amber-100 text-amber-800 border-amber-200' },
    RESOLVED: { label: '已处置', cls: 'bg-emerald-100 text-emerald-800 border-emerald-200' },
    FALSE_POSITIVE: { label: '已标记误报', cls: 'bg-slate-100 text-slate-600 border-slate-200' },
  };
  const item = map[status] ?? { label: status, cls: 'bg-slate-100 text-slate-700 border-slate-200' };
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-xs font-medium rounded border ${item.cls}`}>
      {item.label}
    </span>
  );
}

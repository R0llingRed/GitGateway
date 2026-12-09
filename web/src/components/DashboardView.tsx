import React, { useEffect, useState } from 'react';
import { Activity, AlertTriangle, HardDrive, ShieldCheck, ArrowUpRight, RefreshCw } from 'lucide-react';
import { api, formatBytes, formatTime } from '../api';
import type { DashboardStats } from '../types';
import { ProtocolBadge, RiskBadge, ActionStatusBadge } from './Badges';

interface DashboardViewProps {
  onSelectAudit: (id: number) => void;
  onNavigate: (tab: 'audits' | 'alerts') => void;
}

export function DashboardView({ onSelectAudit, onNavigate }: DashboardViewProps) {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);

  const load = () => {
    setLoading(true);
    api
      .getStats()
      .then(setStats)
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  if (loading && !stats) {
    return <div className="p-8 text-slate-500">正在加载网关监控大盘...</div>;
  }
  if (!stats) {
    return <div className="p-8 text-rose-600">加载监控数据失败，请检查网关 API 状态。</div>;
  }

  const totalProto = Object.values(stats.protocol_counts).reduce((a, b) => a + b, 0) || 1;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold text-slate-900">监控态势总览</h2>
          <p className="text-sm text-slate-500 mt-0.5">
            透明审计主流托管平台（GitHub/GitLab/Gitee），自动蜜罐阻断并取证个人自建 GitLab 与非标端口私服
          </p>
        </div>
        <button
          onClick={load}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-sm font-medium bg-white border border-slate-200 rounded-lg hover:bg-slate-50 text-slate-700"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          刷新
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiCard
          title="累计审计 / 已阻断私服"
          value={`${stats.total_pushes} / ${stats.blocked_pushes ?? 0}`}
          sub="主流平台透明审计 · 私服零字节拦截"
          icon={<Activity className="w-5 h-5 text-indigo-600" />}
          accent="bg-indigo-50"
        />
        <KpiCard
          title="待处置安全告警"
          value={String(stats.open_alerts)}
          sub={`其中高危/严重 ${stats.high_critical_open} 条`}
          icon={<AlertTriangle className="w-5 h-5 text-rose-600" />}
          accent="bg-rose-50"
          highlight={stats.high_critical_open > 0}
        />
        <KpiCard
          title="累计解包代码流量"
          value={formatBytes(stats.total_bytes)}
          sub="已还原 Packfile 与增量片段"
          icon={<HardDrive className="w-5 h-5 text-emerald-600" />}
          accent="bg-emerald-50"
        />
        <KpiCard
          title="在线终端守护 Agent"
          value={String(stats.online_agents ?? 0)}
          sub="防绕过垫片 · 进程查杀 · 配置自愈"
          icon={<ShieldCheck className="w-5 h-5 text-sky-600" />}
          accent="bg-sky-50"
        />
      </div>

      {/* Protocol & Top Targets */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-2xs">
          <h3 className="text-sm font-semibold text-slate-900 mb-4">外传通道与风险等级分布</h3>
          <div className="space-y-3">
            {Object.entries(stats.protocol_counts).map(([proto, count]) => (
              <div key={proto}>
                <div className="flex justify-between text-xs mb-1">
                  <span className="font-mono font-medium text-slate-700">{proto}</span>
                  <span className="text-slate-500">{count} 次</span>
                </div>
                <div className="w-full h-2 bg-slate-100 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-indigo-500 rounded-full"
                    style={{ width: `${Math.round((count / totalProto) * 100)}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
          <div className="mt-6 pt-4 border-t border-slate-100 flex flex-wrap gap-2">
            {Object.entries(stats.risk_counts).map(([lvl, cnt]) => (
              <div key={lvl} className="text-xs bg-slate-50 border border-slate-200 rounded-md px-2.5 py-1">
                <span className="font-medium text-slate-600">{lvl}:</span>{' '}
                <span className="font-bold text-slate-900">{cnt}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-2 bg-white border border-slate-200 rounded-xl p-5 shadow-2xs">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-slate-900">高频外部目标仓库 Top 6</h3>
            <button
              onClick={() => onNavigate('audits')}
              className="text-xs text-indigo-600 hover:text-indigo-800 inline-flex items-center gap-0.5 font-medium"
            >
              查看全部记录 <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
          {stats.top_targets.length === 0 ? (
            <div className="text-sm text-slate-400 py-8 text-center">暂无外部仓库推送记录</div>
          ) : (
            <div className="divide-y divide-slate-100">
              {stats.top_targets.map((t, i) => (
                <div key={i} className="py-2.5 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-mono text-sm text-slate-800 truncate">{t.target_url}</div>
                    <div className="text-xs text-slate-400 mt-0.5">
                      推送 {t.push_count} 次 · 累计 {formatBytes(t.total_bytes)}
                    </div>
                  </div>
                  <RiskBadge level={t.max_risk} />
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Recent Audits */}
      <div className="bg-white border border-slate-200 rounded-xl shadow-2xs overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900">最新代码外传事件（点击查看 Packfile 解包详情）</h3>
          <button
            onClick={() => onNavigate('alerts')}
            className="text-xs text-rose-600 hover:text-rose-800 font-medium"
          >
            前往告警处置队列 →
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="bg-slate-50 text-slate-500 text-xs uppercase">
              <tr>
                <th className="px-4 py-2.5">时间</th>
                <th className="px-4 py-2.5">协议</th>
                <th className="px-4 py-2.5">员工 / 设备</th>
                <th className="px-4 py-2.5">目标仓库</th>
                <th className="px-4 py-2.5">解包统计</th>
                <th className="px-4 py-2.5">风险等级</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {stats.recent_audits.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                    暂无推送记录。可前往「终端接入与证书下发」复制沙箱命令进行实测。
                  </td>
                </tr>
              ) : (
                stats.recent_audits.map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => onSelectAudit(a.id)}
                    className="hover:bg-indigo-50/40 cursor-pointer transition-colors"
                  >
                    <td className="px-4 py-3 text-xs text-slate-500 whitespace-nowrap">
                      {formatTime(a.created_at)}
                    </td>
                    <td className="px-4 py-3">
                      <ProtocolBadge protocol={a.protocol} />
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-medium text-slate-900">{a.employee}</div>
                      <div className="text-xs text-slate-400 font-mono">{a.device_id}</div>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-700 max-w-xs truncate">
                      {a.target_url}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-600 whitespace-nowrap">
                      {a.commit_count} commits · {a.file_count} files · {formatBytes(a.pack_bytes)}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <ActionStatusBadge blocked={a.blocked} upstreamStatus={a.upstream_status} />
                        <RiskBadge level={a.risk_level} />
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function KpiCard({
  title,
  value,
  sub,
  icon,
  accent,
  highlight,
}: {
  title: string;
  value: string;
  sub: string;
  icon: React.ReactNode;
  accent: string;
  highlight?: boolean;
}) {
  return (
    <div className={`bg-white border rounded-xl p-5 shadow-2xs ${highlight ? 'border-rose-300 ring-1 ring-rose-100' : 'border-slate-200'}`}>
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs font-medium text-slate-500">{title}</p>
          <p className="text-2xl font-bold text-slate-900 mt-1">{value}</p>
          <p className="text-xs text-slate-400 mt-1">{sub}</p>
        </div>
        <div className={`p-2.5 rounded-lg ${accent}`}>{icon}</div>
      </div>
    </div>
  );
}

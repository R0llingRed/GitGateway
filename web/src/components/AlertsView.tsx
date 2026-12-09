import React, { useEffect, useState } from 'react';
import { Bell, CheckCircle2, Send, ExternalLink } from 'lucide-react';
import { api, formatTime } from '../api';
import type { Alert, WebhookSettings } from '../types';
import { RiskBadge, StatusBadge } from './Badges';

export function AlertsView({ onSelectAudit }: { onSelectAudit: (auditId: number) => void }) {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [webhook, setWebhook] = useState<WebhookSettings>({ url: '', enabled: false, min_severity: 'HIGH' });
  const [webhookMsg, setWebhookMsg] = useState('');
  const [noteById, setNoteById] = useState<Record<number, string>>({});

  const loadAlerts = () => {
    api.listAlerts({ status: statusFilter, severity: severityFilter }).then((res) => setAlerts(res.items));
  };

  useEffect(() => {
    loadAlerts();
    api.getWebhook().then(setWebhook);
  }, [statusFilter, severityFilter]);

  const handleTriage = async (id: number, status: string) => {
    await api.updateAlert(id, status, noteById[id] ?? '');
    loadAlerts();
  };

  const handleSaveWebhook = async () => {
    await api.saveWebhook(webhook);
    setWebhookMsg('Webhook 配置已保存');
    setTimeout(() => setWebhookMsg(''), 3000);
  };

  const handleTestWebhook = async () => {
    try {
      await api.testWebhook(webhook.url);
      setWebhookMsg('测试告警通知发送成功');
    } catch (err) {
      setWebhookMsg('发送失败: ' + (err as Error).message);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-slate-900">风险告警处置与通知通道</h2>
        <p className="text-sm text-slate-500 mt-0.5">
          对命中的敏感外传事件进行安全研判、处置闭环，并配置飞书 / 企业微信 / 钉钉 Webhook 实时推送
        </p>
      </div>

      {/* Webhook Configuration */}
      <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-2xs">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 mb-3">
          <Bell className="w-4 h-4 text-indigo-600" />
          Webhook 实时告警通知
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <input
            type="url"
            value={webhook.url}
            onChange={(e) => setWebhook({ ...webhook, url: e.target.value })}
            placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..."
            className="flex-1 min-w-72 px-3 py-2 text-sm border border-slate-200 rounded-lg font-mono"
          />
          <select
            value={webhook.min_severity}
            onChange={(e) => setWebhook({ ...webhook, min_severity: e.target.value })}
            className="px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
          >
            <option value="MEDIUM">中危及以上触发</option>
            <option value="HIGH">高危及以上触发</option>
            <option value="CRITICAL">仅严重触发</option>
          </select>
          <label className="inline-flex items-center gap-2 text-sm text-slate-700">
            <input
              type="checkbox"
              checked={webhook.enabled}
              onChange={(e) => setWebhook({ ...webhook, enabled: e.target.checked })}
              className="rounded border-slate-300"
            />
            启用推送
          </label>
          <button
            onClick={handleSaveWebhook}
            className="px-3.5 py-2 text-sm font-medium bg-indigo-600 text-white rounded-lg hover:bg-indigo-700"
          >
            保存配置
          </button>
          <button
            onClick={handleTestWebhook}
            className="inline-flex items-center gap-1 px-3 py-2 text-sm font-medium bg-slate-100 text-slate-700 rounded-lg hover:bg-slate-200"
          >
            <Send className="w-3.5 h-3.5" />
            测试通知
          </button>
        </div>
        {webhookMsg && <p className="text-xs text-indigo-700 mt-2">{webhookMsg}</p>}
      </div>

      {/* Filters */}
      <div className="flex flex-wrap gap-3">
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
        >
          <option value="ALL">全部状态</option>
          <option value="OPEN">待处置 OPEN</option>
          <option value="ACKNOWLEDGED">跟进中 ACKNOWLEDGED</option>
          <option value="RESOLVED">已处置 RESOLVED</option>
          <option value="FALSE_POSITIVE">误报 FALSE_POSITIVE</option>
        </select>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
        >
          <option value="ALL">全部严重等级</option>
          <option value="CRITICAL">严重 CRITICAL</option>
          <option value="HIGH">高危 HIGH</option>
          <option value="MEDIUM">中危 MEDIUM</option>
        </select>
      </div>

      {/* Alert List */}
      <div className="space-y-3">
        {alerts.length === 0 ? (
          <div className="bg-white border border-slate-200 rounded-xl p-10 text-center text-slate-400">
            <CheckCircle2 className="w-8 h-8 mx-auto mb-2 text-emerald-500" />
            当前筛选条件下无待处理告警
          </div>
        ) : (
          alerts.map((al) => (
            <div key={al.id} className="bg-white border border-slate-200 rounded-xl p-5 shadow-2xs space-y-3">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <RiskBadge level={al.severity} />
                    <StatusBadge status={al.status} />
                    <h4 className="text-sm font-bold text-slate-900">{al.title}</h4>
                  </div>
                  <div className="text-xs text-slate-500 font-mono">
                    员工: {al.employee} · 设备: {al.device_id} · 目标: {al.target_url} · {formatTime(al.created_at)}
                  </div>
                </div>
                <button
                  onClick={() => onSelectAudit(al.audit_id)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-indigo-600 hover:text-indigo-800"
                >
                  查看关联 Push 解包 #{al.audit_id} <ExternalLink className="w-3.5 h-3.5" />
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {(al.findings ?? []).slice(0, 4).map((f, idx) => (
                  <div key={idx} className="text-xs bg-slate-50 border border-slate-200 rounded-lg px-3 py-2">
                    <span className="font-semibold text-slate-800">{f.rule_name}</span>
                    <span className="text-slate-400"> ({f.target})</span>
                    <div className="font-mono text-rose-700 mt-1 truncate">{f.evidence}</div>
                  </div>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-100">
                <input
                  type="text"
                  value={noteById[al.id] ?? al.reviewer_note ?? ''}
                  onChange={(e) => setNoteById({ ...noteById, [al.id]: e.target.value })}
                  placeholder="填写核查/处置备注（如：已联系员工确认，为授权开源 SDK）..."
                  className="flex-1 min-w-56 px-3 py-1.5 text-xs border border-slate-200 rounded-lg"
                />
                <button
                  onClick={() => handleTriage(al.id, 'ACKNOWLEDGED')}
                  className="px-2.5 py-1.5 text-xs font-medium bg-amber-50 text-amber-800 border border-amber-200 rounded-lg hover:bg-amber-100"
                >
                  确认跟进
                </button>
                <button
                  onClick={() => handleTriage(al.id, 'RESOLVED')}
                  className="px-2.5 py-1.5 text-xs font-medium bg-emerald-50 text-emerald-800 border border-emerald-200 rounded-lg hover:bg-emerald-100"
                >
                  标记已处置
                </button>
                <button
                  onClick={() => handleTriage(al.id, 'FALSE_POSITIVE')}
                  className="px-2.5 py-1.5 text-xs font-medium bg-slate-100 text-slate-700 border border-slate-200 rounded-lg hover:bg-slate-200"
                >
                  标记误报
                </button>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

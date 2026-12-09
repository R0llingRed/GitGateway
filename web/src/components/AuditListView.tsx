import React, { useEffect, useState } from 'react';
import { Search, Eye } from 'lucide-react';
import { api, formatBytes, formatTime } from '../api';
import type { PushAuditEvent } from '../types';
import { ProtocolBadge, RiskBadge, ActionStatusBadge } from './Badges';

export function AuditListView({ onSelectAudit }: { onSelectAudit: (id: number) => void }) {
  const [items, setItems] = useState<PushAuditEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [protocol, setProtocol] = useState('ALL');
  const [riskLevel, setRiskLevel] = useState('ALL');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(false);
  const pageSize = 50;

  const load = (targetPage = page) => {
    setLoading(true);
    api
      .listAudits({ protocol, risk_level: riskLevel, q: query, limit: pageSize, offset: targetPage * pageSize })
      .then((res) => {
        setItems(res.items);
        setTotal(res.total);
      })
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    setPage(0);
    load(0);
  }, [protocol, riskLevel]);

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-xl font-bold text-slate-900">Push 审计日志检索</h2>
        <p className="text-sm text-slate-500 mt-0.5">
          按协议、风险等级、仓库地址、员工账号、Commit 邮箱或文件路径检索（共 {total} 条记录）
        </p>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl p-4 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-64">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                setPage(0);
                load(0);
              }
            }}
            placeholder="搜索仓库 URL / 员工 / 设备名 / Commit 邮箱 / 文件路径..."
            className="w-full pl-9 pr-3 py-2 text-sm border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-indigo-500"
          />
        </div>
        <select
          value={protocol}
          onChange={(e) => setProtocol(e.target.value)}
          className="px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
        >
          <option value="ALL">全部协议</option>
          <option value="HTTPS">HTTPS MITM</option>
          <option value="SSH">SSH 跳板</option>
          <option value="GIT_LFS">GIT_LFS</option>
          <option value="SSH_OVER_443">SSH_OVER_443</option>
          <option value="ENDPOINT_AGENT">ENDPOINT_AGENT</option>
        </select>
        <select
          value={riskLevel}
          onChange={(e) => setRiskLevel(e.target.value)}
          className="px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
        >
          <option value="ALL">全部风险等级</option>
          <option value="CRITICAL">严重 CRITICAL</option>
          <option value="HIGH">高危 HIGH</option>
          <option value="MEDIUM">中危 MEDIUM</option>
          <option value="LOW">低危 LOW</option>
          <option value="CLEAN">合规 CLEAN</option>
        </select>
        <button
          onClick={() => {
            setPage(0);
            load(0);
          }}
          className="px-4 py-2 text-sm font-medium bg-indigo-600 text-white rounded-lg hover:bg-indigo-700"
        >
          查询
        </button>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden shadow-2xs">
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="bg-slate-50 text-slate-500 text-xs uppercase">
              <tr>
                <th className="px-4 py-3">时间</th>
                <th className="px-4 py-3">协议</th>
                <th className="px-4 py-3">实名归属</th>
                <th className="px-4 py-3">目标仓库 & 摘要</th>
                <th className="px-4 py-3">对象规模</th>
                <th className="px-4 py-3">风险</th>
                <th className="px-4 py-3 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {loading ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-400">加载中...</td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-400">暂无匹配的推送审计记录</td>
                </tr>
              ) : (
                items.map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => onSelectAudit(a.id)}
                    className="hover:bg-slate-50 cursor-pointer"
                  >
                    <td className="px-4 py-3 text-xs text-slate-500 whitespace-nowrap">
                      {formatTime(a.created_at)}
                    </td>
                    <td className="px-4 py-3">
                      <ProtocolBadge protocol={a.protocol} />
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-medium text-slate-900">{a.employee}</div>
                      <div className="text-xs text-slate-400 font-mono">{a.device_id} · {a.client_ip}</div>
                    </td>
                    <td className="px-4 py-3 max-w-sm">
                      <div className="font-mono text-xs text-indigo-700 truncate">{a.target_url}</div>
                      <div className="text-xs text-slate-500 truncate mt-0.5">{a.summary}</div>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-600 whitespace-nowrap">
                      {a.commit_count} commits / {a.file_count} files / {formatBytes(a.pack_bytes)}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <ActionStatusBadge blocked={a.blocked} upstreamStatus={a.upstream_status} />
                        <RiskBadge level={a.risk_level} />
                      </div>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectAudit(a.id);
                        }}
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-indigo-700 bg-indigo-50 rounded-md hover:bg-indigo-100"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        解包详情
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        {total > pageSize && (
          <div className="px-4 py-3 border-t border-slate-200 bg-slate-50 flex items-center justify-between text-xs text-slate-600">
            <span>
              第 {page * pageSize + 1} - {Math.min((page + 1) * pageSize, total)} 条，共 {total} 条
            </span>
            <div className="flex gap-2">
              <button
                disabled={page === 0}
                onClick={() => {
                  const next = Math.max(0, page - 1);
                  setPage(next);
                  load(next);
                }}
                className="px-3 py-1.5 bg-white border border-slate-200 rounded-md disabled:opacity-40 hover:bg-slate-100"
              >
                上一页
              </button>
              <button
                disabled={(page + 1) * pageSize >= total}
                onClick={() => {
                  const next = page + 1;
                  setPage(next);
                  load(next);
                }}
                className="px-3 py-1.5 bg-white border border-slate-200 rounded-md disabled:opacity-40 hover:bg-slate-100"
              >
                下一页
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

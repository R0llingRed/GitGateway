import React, { useEffect, useState } from 'react';
import { X, GitCommit, FileCode2, ShieldAlert, UserCheck, Terminal, Clock } from 'lucide-react';
import { api, formatBytes, formatTime } from '../api';
import type { PushAuditEvent } from '../types';
import { ProtocolBadge, RiskBadge, ActionStatusBadge } from './Badges';

interface AuditDrawerProps {
  auditId: number | null;
  onClose: () => void;
}

export function AuditDrawer({ auditId, onClose }: AuditDrawerProps) {
  const [detail, setDetail] = useState<PushAuditEvent | null>(null);
  const [loading, setLoading] = useState(false);
  const [tab, setTab] = useState<'commits' | 'files'>('files');
  const [selectedFileIdx, setSelectedFileIdx] = useState(0);

  useEffect(() => {
    if (!auditId) {
      setDetail(null);
      return;
    }
    setLoading(true);
    setSelectedFileIdx(0);
    api
      .getAuditDetail(auditId)
      .then(setDetail)
      .catch(() => setDetail(null))
      .finally(() => setLoading(false));
  }, [auditId]);

  if (!auditId) return null;

  const files = detail?.files ?? [];
  const commits = detail?.commits ?? [];
  const activeFile = files[selectedFileIdx];

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-slate-900/50 backdrop-blur-xs">
      <div className="w-full max-w-4xl bg-white h-full shadow-2xl flex flex-col overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between bg-slate-900 text-white">
          <div className="flex items-center gap-3 min-w-0">
            <Terminal className="w-5 h-5 text-indigo-400 shrink-0" />
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h3 className="text-base font-semibold truncate">
                  Push 深度解包审计详情 #{auditId}
                </h3>
                {detail && <ProtocolBadge protocol={detail.protocol} />}
                {detail && <ActionStatusBadge blocked={detail.blocked} upstreamStatus={detail.upstream_status} />}
                {detail && <RiskBadge level={detail.risk_level} />}
              </div>
              {detail && (
                <p className="text-xs text-slate-300 font-mono truncate mt-0.5">{detail.target_url}</p>
              )}
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {loading || !detail ? (
          <div className="p-8 text-center text-slate-500">正在加载 Packfile 解包详情...</div>
        ) : (
          <div className="flex-1 overflow-y-auto p-6 space-y-6">
            {/* 四维实名溯源卡片 */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              <InfoCard icon={<UserCheck className="w-4 h-4 text-indigo-600" />} label="员工 / 代理账号" value={detail.employee || '-'} />
              <InfoCard icon={<Terminal className="w-4 h-4 text-slate-600" />} label="终端设备标识" value={detail.device_id || '-'} />
              <InfoCard icon={<ShieldAlert className="w-4 h-4 text-amber-600" />} label="源 IP / 远端账号" value={`${detail.client_ip} / ${detail.remote_user || '-'}`} />
              <InfoCard icon={<Clock className="w-4 h-4 text-emerald-600" />} label="推送耗时 / 体积" value={`${detail.duration_ms} ms · ${formatBytes(detail.pack_bytes)}`} />
            </div>

            {/* Ref Updates */}
            {detail.ref_updates && detail.ref_updates.length > 0 && (
              <div className="bg-slate-50 border border-slate-200 rounded-lg p-3.5">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-2">
                  引用分支变更 (pkt-line Ref Updates)
                </h4>
                <div className="space-y-1 font-mono text-xs">
                  {detail.ref_updates.map((r, i) => (
                    <div key={i} className="flex flex-wrap items-center gap-2 text-slate-700">
                      <span className="px-1.5 py-0.5 bg-indigo-100 text-indigo-800 rounded">{r.ref_name}</span>
                      <span className="text-slate-400">{r.old_oid.slice(0, 10)}</span>
                      <span>→</span>
                      <span className="text-slate-900 font-semibold">{r.new_oid.slice(0, 10)}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Findings */}
            {detail.findings && detail.findings.length > 0 && (
              <div>
                <h4 className="text-sm font-semibold text-slate-800 mb-2 flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4 text-rose-600" />
                  命中风险规则与证据 ({detail.findings.length})
                </h4>
                <div className="space-y-2">
                  {detail.findings.map((f, idx) => (
                    <div key={idx} className="border border-rose-200 bg-rose-50/70 rounded-lg p-3 text-sm">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-rose-900">{f.rule_name}</span>
                        <RiskBadge level={f.severity} />
                      </div>
                      <div className="text-xs text-slate-600 mt-1 font-mono">
                        命中对象: <span className="text-slate-900">{f.target}</span>
                      </div>
                      <div className="mt-1.5 text-xs bg-white border border-rose-200 rounded px-2.5 py-1.5 font-mono text-rose-800 break-all">
                        {f.evidence}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Tabs for Files and Commits */}
            <div>
              <div className="flex items-center justify-between border-b border-slate-200 mb-3">
                <div className="flex gap-4">
                  <button
                    onClick={() => setTab('files')}
                    className={`pb-2 text-sm font-medium border-b-2 transition-colors flex items-center gap-1.5 ${
                      tab === 'files'
                        ? 'border-indigo-600 text-indigo-600'
                        : 'border-transparent text-slate-500 hover:text-slate-800'
                    }`}
                  >
                    <FileCode2 className="w-4 h-4" />
                    解包文件与代码内容 ({files.length})
                  </button>
                  <button
                    onClick={() => setTab('commits')}
                    className={`pb-2 text-sm font-medium border-b-2 transition-colors flex items-center gap-1.5 ${
                      tab === 'commits'
                        ? 'border-indigo-600 text-indigo-600'
                        : 'border-transparent text-slate-500 hover:text-slate-800'
                    }`}
                  >
                    <GitCommit className="w-4 h-4" />
                    Commit 提交历史 ({commits.length})
                  </button>
                </div>
                <span className="text-xs text-slate-400">采集时间: {formatTime(detail.created_at)}</span>
              </div>

              {tab === 'files' ? (
                files.length === 0 ? (
                  <div className="text-sm text-slate-500 py-6 text-center bg-slate-50 rounded-lg border border-slate-200">
                    本次事件无文本代码对象（可能为 LFS 上传、分支删除或异常隧道事件）。
                  </div>
                ) : (
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3 border border-slate-200 rounded-lg overflow-hidden">
                    <div className="bg-slate-50 border-r border-slate-200 max-h-96 overflow-y-auto divide-y divide-slate-200">
                      {files.map((f, idx) => (
                        <button
                          key={idx}
                          onClick={() => setSelectedFileIdx(idx)}
                          className={`w-full text-left px-3 py-2.5 text-xs transition-colors ${
                            idx === selectedFileIdx ? 'bg-indigo-50 text-indigo-900 font-semibold' : 'hover:bg-slate-100 text-slate-700'
                          }`}
                        >
                          <div className="font-mono truncate">{f.path}</div>
                          <div className="text-[11px] text-slate-400 mt-0.5">{formatBytes(f.size)}</div>
                        </button>
                      ))}
                    </div>
                    <div className="md:col-span-2 bg-slate-950 text-slate-100 p-4 max-h-96 overflow-auto font-mono text-xs">
                      {activeFile && (
                        <>
                          <div className="text-slate-400 pb-2 mb-2 border-b border-slate-800 flex justify-between">
                            <span>{activeFile.path}</span>
                            <span>{activeFile.blob_hash.slice(0, 12)}</span>
                          </div>
                          <pre className="whitespace-pre-wrap break-words leading-relaxed">
                            {activeFile.snippet || '<empty file>'}
                          </pre>
                        </>
                      )}
                    </div>
                  </div>
                )
              ) : (
                <div className="space-y-2.5">
                  {commits.map((c, idx) => (
                    <div key={idx} className="border border-slate-200 rounded-lg p-3.5 bg-white">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-xs font-semibold text-indigo-700 bg-indigo-50 px-2 py-0.5 rounded">
                          {c.hash}
                        </span>
                        <span className="text-xs text-slate-500">
                          Author: <span className="font-medium text-slate-800">{c.author_name} &lt;{c.author_email}&gt;</span>
                        </span>
                      </div>
                      <p className="text-sm text-slate-800 mt-2 whitespace-pre-wrap">{c.message || '(no message)'}</p>
                      {c.parents && c.parents.length > 0 && (
                        <div className="text-[11px] text-slate-400 font-mono mt-1.5">
                          Parents: {c.parents.map((p) => p.slice(0, 10)).join(', ')}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function InfoCard({ icon, label, value }: { icon: React.ReactNode; label: string; value: string }) {
  return (
    <div className="bg-slate-50 border border-slate-200 rounded-lg p-3">
      <div className="flex items-center gap-1.5 text-xs text-slate-500">
        {icon}
        <span>{label}</span>
      </div>
      <div className="text-sm font-semibold text-slate-900 mt-1 truncate" title={value}>
        {value}
      </div>
    </div>
  );
}

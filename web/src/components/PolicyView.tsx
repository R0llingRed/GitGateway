import React, { useEffect, useState } from 'react';
import { Plus, Trash2, Fingerprint, Shield, Globe, ShieldBan } from 'lucide-react';
import { api } from '../api';
import type { DLPRule, RepoFingerprint, SelfHostedGuardSettings, WhitelistEntry } from '../types';
import { RiskBadge } from './Badges';

export function PolicyView() {
  const [subTab, setSubTab] = useState<'rules' | 'fingerprints' | 'whitelists'>('rules');
  const [rules, setRules] = useState<DLPRule[]>([]);
  const [fps, setFps] = useState<RepoFingerprint[]>([]);
  const [whitelists, setWhitelists] = useState<WhitelistEntry[]>([]);
  const [guard, setGuard] = useState<SelfHostedGuardSettings>({
    enabled: true,
    action: 'BLOCK',
    block_bare_ip: true,
    block_custom_ssh_port: true,
    block_custom_http_port: true,
    block_unknown_domain: true,
  });
  const [guardSavedMsg, setGuardSavedMsg] = useState('');

  // Form states
  const [newRule, setNewRule] = useState({
    name: '',
    category: 'SECRET_DLP',
    pattern_type: 'REGEX',
    pattern: '',
    severity: 'HIGH',
    description: '',
  });
  const [newFP, setNewFP] = useState({
    repo_name: '',
    commit_hash: '',
    path_marker: '',
    description: '',
  });
  const [newWL, setNewWL] = useState({
    entry_type: 'PASSTHROUGH_HOST',
    value: '',
    description: '',
  });

  const loadAll = () => {
    api.listRules().then((r) => setRules(r.items));
    api.listFingerprints().then((r) => setFps(r.items));
    api.listWhitelists().then((r) => setWhitelists(r.items));
    api.getSelfHostedGuard().then(setGuard);
  };

  const saveGuard = async (next: SelfHostedGuardSettings) => {
    setGuard(next);
    await api.saveSelfHostedGuard(next);
    setGuardSavedMsg('私服阻断策略已实时生效');
    setTimeout(() => setGuardSavedMsg(''), 2500);
  };

  useEffect(() => {
    loadAll();
  }, []);

  const addRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newRule.name || !newRule.pattern) return;
    await api.createRule(newRule);
    setNewRule({ name: '', category: 'SECRET_DLP', pattern_type: 'REGEX', pattern: '', severity: 'HIGH', description: '' });
    loadAll();
  };

  const addFP = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newFP.repo_name || (!newFP.commit_hash && !newFP.path_marker)) return;
    await api.createFingerprint(newFP);
    setNewFP({ repo_name: '', commit_hash: '', path_marker: '', description: '' });
    loadAll();
  };

  const addWL = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newWL.value) return;
    await api.createWhitelist(newWL);
    setNewWL({ entry_type: 'PASSTHROUGH_HOST', value: '', description: '' });
    loadAll();
  };

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-bold text-slate-900">检测策略、私服阻断、代码指纹与白名单</h2>
        <p className="text-sm text-slate-500 mt-0.5">
          针对个人自建 GitLab（裸 IP / 自定义端口）启用蜜罐阻断取证，并对代码内容及历史 Commit 指纹持续检测
        </p>
      </div>

      {/* Personal Self-Hosted GitLab Guard Panel */}
      <div className="bg-white border border-rose-200 rounded-xl p-5 shadow-2xs space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <ShieldBan className="w-5 h-5 text-rose-600" />
            <div>
              <h3 className="text-sm font-bold text-slate-900">个人自建 GitLab / 非标端口私服防护策略</h3>
              <p className="text-xs text-slate-500">
                仅拦截未知私服与非标端口；普通办公网页与非 Git 的 SSH 运维连接（如 ssh -p 22222 root@vps）不受影响
              </p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <select
              value={guard.action}
              onChange={(e) => saveGuard({ ...guard, action: e.target.value as 'BLOCK' | 'AUDIT' })}
              className="px-3 py-1.5 text-xs font-semibold border border-slate-200 rounded-lg bg-white"
            >
              <option value="BLOCK">蜜罐阻断并取证 (BLOCK)</option>
              <option value="AUDIT">仅透明审计告警 (AUDIT)</option>
            </select>
            <label className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700">
              <input
                type="checkbox"
                checked={guard.enabled}
                onChange={(e) => saveGuard({ ...guard, enabled: e.target.checked })}
                className="rounded border-slate-300"
              />
              启用私服识别
            </label>
          </div>
        </div>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 pt-2 border-t border-slate-100 text-xs">
          <label className="flex items-center gap-2 text-slate-700">
            <input
              type="checkbox"
              checked={guard.block_bare_ip}
              onChange={(e) => saveGuard({ ...guard, block_bare_ip: e.target.checked })}
              className="rounded border-slate-300"
            />
            拦截裸 IP 推送
          </label>
          <label className="flex items-center gap-2 text-slate-700">
            <input
              type="checkbox"
              checked={guard.block_custom_ssh_port}
              onChange={(e) => saveGuard({ ...guard, block_custom_ssh_port: e.target.checked })}
              className="rounded border-slate-300"
            />
            拦截自定义 SSH 端口 (≠22)
          </label>
          <label className="flex items-center gap-2 text-slate-700">
            <input
              type="checkbox"
              checked={guard.block_custom_http_port}
              onChange={(e) => saveGuard({ ...guard, block_custom_http_port: e.target.checked })}
              className="rounded border-slate-300"
            />
            拦截非标 HTTP/HTTPS 端口
          </label>
          <label className="flex items-center gap-2 text-slate-700">
            <input
              type="checkbox"
              checked={guard.block_unknown_domain}
              onChange={(e) => saveGuard({ ...guard, block_unknown_domain: e.target.checked })}
              className="rounded border-slate-300"
            />
            拦截未报备未知外部域名
          </label>
        </div>
        {guardSavedMsg && <div className="text-xs text-emerald-700 font-medium">{guardSavedMsg}</div>}
      </div>

      <div className="flex gap-2 border-b border-slate-200">
        <TabBtn active={subTab === 'rules'} onClick={() => setSubTab('rules')} icon={<Shield className="w-4 h-4" />} label={`DLP 检测规则 (${rules.length})`} />
        <TabBtn active={subTab === 'fingerprints'} onClick={() => setSubTab('fingerprints')} icon={<Fingerprint className="w-4 h-4" />} label={`内部仓库代码指纹 (${fps.length})`} />
        <TabBtn active={subTab === 'whitelists'} onClick={() => setSubTab('whitelists')} icon={<Globe className="w-4 h-4" />} label={`直通与仓库白名单 (${whitelists.length})`} />
      </div>

      {subTab === 'rules' && (
        <div className="space-y-4">
          <form onSubmit={addRule} className="bg-white border border-slate-200 rounded-xl p-4 grid grid-cols-1 md:grid-cols-6 gap-3">
            <input
              type="text"
              placeholder="规则名称"
              value={newRule.name}
              onChange={(e) => setNewRule({ ...newRule, name: e.target.value })}
              className="px-3 py-2 text-sm border border-slate-200 rounded-lg"
            />
            <select
              value={newRule.pattern_type}
              onChange={(e) => setNewRule({ ...newRule, pattern_type: e.target.value })}
              className="px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
            >
              <option value="REGEX">正则表达式 REGEX</option>
              <option value="KEYWORD">关键字 KEYWORD</option>
              <option value="FILENAME">文件名正则 FILENAME</option>
              <option value="EMAIL_DOMAIN">企业邮箱域 EMAIL_DOMAIN</option>
            </select>
            <input
              type="text"
              placeholder="匹配模式 / 正则"
              value={newRule.pattern}
              onChange={(e) => setNewRule({ ...newRule, pattern: e.target.value })}
              className="md:col-span-2 px-3 py-2 text-sm border border-slate-200 rounded-lg font-mono"
            />
            <select
              value={newRule.severity}
              onChange={(e) => setNewRule({ ...newRule, severity: e.target.value })}
              className="px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
            >
              <option value="CRITICAL">严重 CRITICAL</option>
              <option value="HIGH">高危 HIGH</option>
              <option value="MEDIUM">中危 MEDIUM</option>
              <option value="LOW">低危 LOW</option>
            </select>
            <button type="submit" className="inline-flex items-center justify-center gap-1 px-3 py-2 text-sm font-medium bg-indigo-600 text-white rounded-lg hover:bg-indigo-700">
              <Plus className="w-4 h-4" /> 新增规则
            </button>
          </form>

          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <table className="w-full text-sm text-left">
              <thead className="bg-slate-50 text-slate-500 text-xs uppercase">
                <tr>
                  <th className="px-4 py-3">启用</th>
                  <th className="px-4 py-3">规则名称</th>
                  <th className="px-4 py-3">类型</th>
                  <th className="px-4 py-3">匹配表达式</th>
                  <th className="px-4 py-3">风险等级</th>
                  <th className="px-4 py-3 text-right">删除</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {rules.map((r) => (
                  <tr key={r.id}>
                    <td className="px-4 py-3">
                      <input
                        type="checkbox"
                        checked={r.enabled}
                        onChange={async (e) => {
                          await api.toggleRule(r.id, e.target.checked);
                          loadAll();
                        }}
                        className="rounded border-slate-300"
                      />
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-medium text-slate-900">{r.name}</div>
                      <div className="text-xs text-slate-400">{r.description}</div>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-600">{r.pattern_type}</td>
                    <td className="px-4 py-3 font-mono text-xs text-indigo-700 max-w-xs truncate">{r.pattern}</td>
                    <td className="px-4 py-3"><RiskBadge level={r.severity} /></td>
                    <td className="px-4 py-3 text-right">
                      <button
                        onClick={async () => {
                          await api.deleteRule(r.id);
                          loadAll();
                        }}
                        className="p-1.5 text-slate-400 hover:text-rose-600"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {subTab === 'fingerprints' && (
        <div className="space-y-4">
          <form onSubmit={addFP} className="bg-white border border-slate-200 rounded-xl p-4 grid grid-cols-1 md:grid-cols-5 gap-3">
            <input
              type="text"
              placeholder="内部仓库名称 (如 core-payment)"
              value={newFP.repo_name}
              onChange={(e) => setNewFP({ ...newFP, repo_name: e.target.value })}
              className="px-3 py-2 text-sm border border-slate-200 rounded-lg"
            />
            <input
              type="text"
              placeholder="根/关键 Commit SHA-1 (40位)"
              value={newFP.commit_hash}
              onChange={(e) => setNewFP({ ...newFP, commit_hash: e.target.value })}
              className="md:col-span-2 px-3 py-2 text-sm border border-slate-200 rounded-lg font-mono"
            />
            <input
              type="text"
              placeholder="内部包路径标识 (可选，如 git.corp.internal/)"
              value={newFP.path_marker}
              onChange={(e) => setNewFP({ ...newFP, path_marker: e.target.value })}
              className="px-3 py-2 text-sm border border-slate-200 rounded-lg font-mono"
            />
            <button type="submit" className="inline-flex items-center justify-center gap-1 px-3 py-2 text-sm font-medium bg-indigo-600 text-white rounded-lg hover:bg-indigo-700">
              <Plus className="w-4 h-4" /> 注册指纹
            </button>
          </form>

          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <table className="w-full text-sm text-left">
              <thead className="bg-slate-50 text-slate-500 text-xs uppercase">
                <tr>
                  <th className="px-4 py-3">内部仓库名</th>
                  <th className="px-4 py-3">Commit SHA 指纹</th>
                  <th className="px-4 py-3">路径/包名标识</th>
                  <th className="px-4 py-3 text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {fps.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-8 text-center text-slate-400">
                      尚未录入内部核心仓库指纹。建议将内部 GitLab 核心项目的 Initial Commit Hash 录入此处，只要有人克隆或改名推送到外网即触发 CRITICAL 告警。
                    </td>
                  </tr>
                ) : (
                  fps.map((fp) => (
                    <tr key={fp.id}>
                      <td className="px-4 py-3 font-medium text-slate-900">{fp.repo_name}</td>
                      <td className="px-4 py-3 font-mono text-xs text-rose-700">{fp.commit_hash || '-'}</td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-700">{fp.path_marker || '-'}</td>
                      <td className="px-4 py-3 text-right">
                        <button
                          onClick={async () => {
                            await api.deleteFingerprint(fp.id);
                            loadAll();
                          }}
                          className="p-1.5 text-slate-400 hover:text-rose-600"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {subTab === 'whitelists' && (
        <div className="space-y-4">
          <form onSubmit={addWL} className="bg-white border border-slate-200 rounded-xl p-4 grid grid-cols-1 md:grid-cols-5 gap-3">
            <select
              value={newWL.entry_type}
              onChange={(e) => setNewWL({ ...newWL, entry_type: e.target.value })}
              className="px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
            >
              <option value="PASSTHROUGH_HOST">免解密直通域名 (PASSTHROUGH_HOST)</option>
              <option value="INTERNAL_HOST">内网 Git 域名 (INTERNAL_HOST)</option>
              <option value="KNOWN_SAAS_HOST">已知公共平台域名 (KNOWN_SAAS_HOST)</option>
              <option value="APPROVED_REPO">报备开源仓库 (APPROVED_REPO)</option>
            </select>
            <input
              type="text"
              placeholder="如 *.corp.internal 或 github.com/myorg/oss-sdk"
              value={newWL.value}
              onChange={(e) => setNewWL({ ...newWL, value: e.target.value })}
              className="md:col-span-2 px-3 py-2 text-sm border border-slate-200 rounded-lg font-mono"
            />
            <input
              type="text"
              placeholder="备注说明"
              value={newWL.description}
              onChange={(e) => setNewWL({ ...newWL, description: e.target.value })}
              className="px-3 py-2 text-sm border border-slate-200 rounded-lg"
            />
            <button type="submit" className="inline-flex items-center justify-center gap-1 px-3 py-2 text-sm font-medium bg-indigo-600 text-white rounded-lg hover:bg-indigo-700">
              <Plus className="w-4 h-4" /> 添加白名单
            </button>
          </form>

          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <table className="w-full text-sm text-left">
              <thead className="bg-slate-50 text-slate-500 text-xs uppercase">
                <tr>
                  <th className="px-4 py-3">类型</th>
                  <th className="px-4 py-3">匹配值</th>
                  <th className="px-4 py-3">说明</th>
                  <th className="px-4 py-3 text-right">删除</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {whitelists.map((w) => (
                  <tr key={w.id}>
                    <td className="px-4 py-3 font-mono text-xs font-semibold text-indigo-700">{w.entry_type}</td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-900">{w.value}</td>
                    <td className="px-4 py-3 text-xs text-slate-500">{w.description}</td>
                    <td className="px-4 py-3 text-right">
                      <button
                        onClick={async () => {
                          await api.deleteWhitelist(w.id);
                          loadAll();
                        }}
                        className="p-1.5 text-slate-400 hover:text-rose-600"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

function TabBtn({
  active,
  onClick,
  icon,
  label,
}: {
  active: boolean;
  onClick: () => void;
  icon: React.ReactNode;
  label: string;
}) {
  return (
    <button
      onClick={onClick}
      className={`pb-2.5 px-2 text-sm font-medium border-b-2 inline-flex items-center gap-1.5 transition-colors ${
        active ? 'border-indigo-600 text-indigo-600' : 'border-transparent text-slate-500 hover:text-slate-800'
      }`}
    >
      {icon}
      {label}
    </button>
  );
}

import React, { useEffect, useState } from 'react';
import { Download, Copy, Check, KeyRound, ShieldAlert, MonitorCheck } from 'lucide-react';
import { api, formatTime } from '../api';
import type { AgentStatus, EnrollInfo } from '../types';

export function EnrollView() {
  const [info, setInfo] = useState<EnrollInfo | null>(null);
  const [agents, setAgents] = useState<AgentStatus[]>([]);
  const [scriptTab, setScriptTab] = useState<'windows_gpo' | 'macos_mdm' | 'sandbox_cmd'>('windows_gpo');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    api.getEnrollInfo().then(setInfo);
    api.listAgents().then((res) => setAgents(res.items));
  }, []);

  if (!info) {
    return <div className="p-8 text-slate-500">正在加载证书与终端接入脚本...</div>;
  }

  const currentScript = info.scripts[scriptTab];

  const handleCopy = async () => {
    await navigator.clipboard.writeText(currentScript);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-slate-900">终端接入与域控（AD/MDM）证书下发中心</h2>
        <p className="text-sm text-slate-500 mt-0.5">
          提供企业根证书、防断网合并证书包下载，以及 Windows AD 域控 GPO / macOS MDM 一键下发脚本
        </p>
      </div>

      {/* CA Status + Downloads */}
      <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-2xs space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
              <KeyRound className="w-4 h-4 text-indigo-600" />
              {info.ca_subject}
            </div>
            <div className="text-xs font-mono text-slate-500 break-all">
              SHA-256 指纹: {info.ca_fingerprint}
            </div>
            <div className="text-xs text-slate-400">
              有效期至: {formatTime(info.ca_not_after)} · 监听端口: HTTPS Proxy :{info.proxy_port} | SSH Bastion :{info.ssh_port}
            </div>
          </div>

          <div className="flex flex-wrap gap-2.5">
            <a
              href="/api/v1/enroll/ca.crt"
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium bg-white border border-slate-300 rounded-lg hover:bg-slate-50 text-slate-800"
            >
              <Download className="w-4 h-4 text-indigo-600" />
              下载 Root CA (ca.crt)
            </a>
            <a
              href="/api/v1/enroll/ca-bundle.crt"
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium bg-indigo-600 text-white rounded-lg hover:bg-indigo-700"
            >
              <Download className="w-4 h-4" />
              下载合并证书包 (ca-bundle.crt)
            </a>
          </div>
        </div>

        <div className="bg-amber-50 border border-amber-200 rounded-lg p-3.5 text-xs text-amber-900 flex items-start gap-2.5">
          <ShieldAlert className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold">防断网最佳实践提醒：</span>
            切勿在 OpenSSL 模式下将 <code className="bg-amber-100 px-1 rounded">http.sslCAInfo</code> 单独指向 <code className="bg-amber-100 px-1 rounded">ca.crt</code>（否则未解密直通的网站会报证书错误）。Windows 域控请使用 <code className="bg-amber-100 px-1 rounded">http.sslBackend schannel</code> 复用系统根证书库；macOS/Linux 请使用本网关生成的「公共 CA + 企业 CA」合并包 <code className="bg-amber-100 px-1 rounded">ca-bundle.crt</code>。
          </div>
        </div>
      </div>

      {/* Online Endpoint Agents Fleet */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden shadow-2xs">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <MonitorCheck className="w-4 h-4 text-emerald-600" />
            终端守护 Agent 在线监控 ({agents.length})
          </div>
          <span className="text-xs text-slate-400">gitgw-agent 实时汇报配置自愈与直连旁路查杀状态</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 text-slate-500 uppercase">
              <tr>
                <th className="px-4 py-2.5">状态</th>
                <th className="px-4 py-2.5">主机名 / 员工</th>
                <th className="px-4 py-2.5">系统 / IP</th>
                <th className="px-4 py-2.5">垫片与配置</th>
                <th className="px-4 py-2.5">自愈篡改 / 查杀绕过</th>
                <th className="px-4 py-2.5">最近心跳</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {agents.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-slate-400">
                    暂无终端 Agent 上报心跳。可在下方复制部署脚本或执行 <code className="bg-slate-100 px-1 rounded">./bin/gitgw-agent --once</code> 接入。
                  </td>
                </tr>
              ) : (
                agents.map((ag) => (
                  <tr key={ag.agent_id}>
                    <td className="px-4 py-2.5">
                      <span className={`inline-flex items-center px-2 py-0.5 rounded font-semibold ${ag.online ? 'bg-emerald-100 text-emerald-800' : 'bg-slate-100 text-slate-500'}`}>
                        {ag.online ? '在线' : '离线'}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-medium text-slate-900">
                      {ag.hostname} <span className="text-slate-400">/ {ag.username}</span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-600">
                      {ag.os}/{ag.arch} · {ag.client_ip}
                    </td>
                    <td className="px-4 py-2.5">
                      {ag.config_intact ? '配置完好' : '待自愈'} · {ag.shim_ready ? '垫片就绪' : '仅配置'}
                    </td>
                    <td className="px-4 py-2.5 font-mono">
                      <span className="text-amber-700">{ag.tamper_count}</span> /{' '}
                      <span className="text-rose-700">{ag.blocked_bypass_count}</span>
                    </td>
                    <td className="px-4 py-2.5 text-slate-500">{formatTime(ag.last_seen_at)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Scripts Tabs */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden shadow-2xs">
        <div className="px-5 pt-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
          <div className="flex gap-4">
            <ScriptTab active={scriptTab === 'windows_gpo'} onClick={() => setScriptTab('windows_gpo')} label="Windows AD 域控 GPO 脚本" />
            <ScriptTab active={scriptTab === 'macos_mdm'} onClick={() => setScriptTab('macos_mdm')} label="macOS / Linux MDM 脚本" />
            <ScriptTab active={scriptTab === 'sandbox_cmd'} onClick={() => setScriptTab('sandbox_cmd')} label="本地沙箱单次实测命令" />
          </div>
          <button
            onClick={handleCopy}
            className="mb-2 inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 text-white rounded-lg hover:bg-slate-800"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? '已复制' : '复制脚本'}
          </button>
        </div>
        <pre className="p-5 bg-slate-950 text-slate-100 text-xs font-mono overflow-x-auto leading-relaxed">
          {currentScript}
        </pre>
      </div>
    </div>
  );
}

function ScriptTab({ active, onClick, label }: { active: boolean; onClick: () => void; label: string }) {
  return (
    <button
      onClick={onClick}
      className={`pb-3 text-sm font-medium border-b-2 transition-colors ${
        active ? 'border-indigo-600 text-indigo-600' : 'border-transparent text-slate-500 hover:text-slate-800'
      }`}
    >
      {label}
    </button>
  );
}

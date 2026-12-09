import React, { useState } from 'react';
import { Shield, LayoutDashboard, ScrollText, BellRing, Sliders, Laptop } from 'lucide-react';
import { DashboardView } from './components/DashboardView';
import { AuditListView } from './components/AuditListView';
import { AlertsView } from './components/AlertsView';
import { PolicyView } from './components/PolicyView';
import { EnrollView } from './components/EnrollView';
import { AuditDrawer } from './components/AuditDrawer';

type NavTab = 'dashboard' | 'audits' | 'alerts' | 'policies' | 'enroll';

export function App() {
  const [tab, setTab] = useState<NavTab>('dashboard');
  const [selectedAuditId, setSelectedAuditId] = useState<number | null>(null);

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Dark SecOps Sidebar */}
      <aside className="w-64 bg-slate-950 text-slate-200 flex flex-col shrink-0">
        <div className="px-5 py-5 border-b border-slate-800 flex items-center gap-2.5">
          <div className="p-2 rounded-lg bg-indigo-600 text-white">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <div className="font-bold text-base tracking-tight text-white">GitGateway</div>
            <div className="text-[11px] text-slate-400">代码防外泄监控网关</div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          <NavItem
            active={tab === 'dashboard'}
            onClick={() => setTab('dashboard')}
            icon={<LayoutDashboard className="w-4 h-4" />}
            label="监控态势总览"
          />
          <NavItem
            active={tab === 'audits'}
            onClick={() => setTab('audits')}
            icon={<ScrollText className="w-4 h-4" />}
            label="Push 审计检索"
          />
          <NavItem
            active={tab === 'alerts'}
            onClick={() => setTab('alerts')}
            icon={<BellRing className="w-4 h-4" />}
            label="风险告警处置"
          />
          <NavItem
            active={tab === 'policies'}
            onClick={() => setTab('policies')}
            icon={<Sliders className="w-4 h-4" />}
            label="DLP 规则与代码指纹"
          />
          <NavItem
            active={tab === 'enroll'}
            onClick={() => setTab('enroll')}
            icon={<Laptop className="w-4 h-4" />}
            label="终端接入与证书下发"
          />
        </nav>

        <div className="p-4 border-t border-slate-800 text-xs text-slate-400 space-y-1">
          <div className="flex items-center justify-between">
            <span>管控模式</span>
            <span className="px-1.5 py-0.5 rounded bg-indigo-950 text-indigo-300 border border-indigo-800 font-medium">
              分级阻断+审计
            </span>
          </div>
          <div>Tier-B 终端协同 · 私服阻断</div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 min-w-0 p-6 lg:p-8 overflow-y-auto">
        <div className="max-w-7xl mx-auto">
          {tab === 'dashboard' && (
            <DashboardView onSelectAudit={setSelectedAuditId} onNavigate={setTab} />
          )}
          {tab === 'audits' && <AuditListView onSelectAudit={setSelectedAuditId} />}
          {tab === 'alerts' && <AlertsView onSelectAudit={setSelectedAuditId} />}
          {tab === 'policies' && <PolicyView />}
          {tab === 'enroll' && <EnrollView />}
        </div>
      </main>

      <AuditDrawer auditId={selectedAuditId} onClose={() => setSelectedAuditId(null)} />
    </div>
  );
}

function NavItem({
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
      className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition-colors ${
        active
          ? 'bg-indigo-600 text-white shadow-xs'
          : 'text-slate-300 hover:bg-slate-900 hover:text-white'
      }`}
    >
      {icon}
      <span>{label}</span>
    </button>
  );
}

export default App;

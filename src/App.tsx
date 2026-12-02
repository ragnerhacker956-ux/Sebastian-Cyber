import React, { useState, useEffect, useCallback } from 'react';
import {
  LayoutDashboard,
  Search,
  Network,
  Globe,
  Wifi,
  Crosshair,
  Lock,
  KeyRound,
  Fingerprint,
  ShieldAlert,
  ShieldCheck,
  BrainCircuit,
  Terminal,
  FileText,
  Settings,
  HelpCircle,
  Bell,
  User,
  Menu,
  X,
} from 'lucide-react';
import type { AnalysisRecord, AppSettings, LabState, ToolId } from './types/cyber';
import { BrandLogo } from './components/BrandLogo';
import { DashboardView } from './components/DashboardView';
import {
  OsintView,
  NetworkScannerView,
  WebScannerView,
  WifiAnalyzerView,
  PortScannerView,
  SslAnalyzerView,
} from './components/NetworkToolsViews';
import {
  PasswordAuditorView,
  DigitalForensicsView,
  MalwareAnalyzerView,
} from './components/SecurityForensicsViews';
import { CyberTerminal } from './components/CyberTerminal';
import { AiAdvisorView } from './components/AiAdvisorView';
import { VulnAuditView } from './components/VulnAuditView';
import { ReportCenterView, SettingsView, HelpView } from './components/ManagementViews';

interface NavItem {
  id: ToolId;
  label: string;
  subtitle: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'dashboard', label: 'Dashboard', subtitle: 'Visão geral da sua atividade de segurança', icon: LayoutDashboard },
  { id: 'osint', label: 'OSINT Intelligence', subtitle: 'theHarvester · Sherlock · Fotos · Gmail · Telefones (Surface Web)', icon: Search },
  { id: 'network', label: 'Network Scanner', subtitle: 'Nmap XML · ARP · ss · Calculadora CIDR ipcalc', icon: Network },
  { id: 'web', label: 'Web Scanner', subtitle: 'WhatWeb · Auditoria Passiva OWASP · Diretórios Expostos', icon: Globe },
  { id: 'vuln-audit', label: 'Auditoria OWASP (18)', subtitle: 'SQLi · XSS · .env/.git · API/Debug · CORS · CSP · PHP2Shell CVEs', icon: ShieldCheck },
  { id: 'wifi', label: 'WiFi Analyzer', subtitle: 'nmcli · netsh · airodump audit de canais e cifragem', icon: Wifi },
  { id: 'ports', label: 'Port Scanner', subtitle: 'Nmap TCP Connect · Verificação autorizada e banners', icon: Crosshair },
  { id: 'ssl', label: 'SSL/TLS Analyzer', subtitle: 'SSLscan · Certificados X.509, SANs e cifras', icon: Lock },
  { id: 'password', label: 'Password Auditor', subtitle: 'John Wordlist · HashID · Entropia · HIBP k-Anonymity', icon: KeyRound },
  { id: 'forensics', label: 'Digital Forensics', subtitle: 'ExifTool · Magic Bytes · Strings · xxd Hex Dump', icon: Fingerprint },
  { id: 'malware', label: 'Malware Analyzer', subtitle: 'YARA Estático · PEview · MalwareBazaar', icon: ShieldAlert },
  { id: 'ai-advisor', label: 'Consultor IA', subtitle: 'Pós-Colheita PTES/OWASP · Correlação · Verificação Segura', icon: BrainCircuit },
  { id: 'terminal', label: 'Cyber Terminal', subtitle: 'Consola real Kali/OSINT (sherlock, subdomains, whatweb, tls)', icon: Terminal },
  { id: 'reports', label: 'Report Center', subtitle: 'Relatórios técnicos Markdown, JSON e PDF', icon: FileText },
  { id: 'settings', label: 'Settings', subtitle: 'Configurações do laboratório e operador', icon: Settings },
  { id: 'help', label: 'Ajuda', subtitle: 'Documentação técnica e comandos Kali Linux', icon: HelpCircle },
];

const DEFAULT_SETTINGS: AppSettings = {
  operatorName: 'admin',
  requestTimeoutMs: 8000,
  customUserAgent: 'SebastianCyberTools/1.0 (Defensive-Audit)',
  courseName: 'Projeto Final — Cibersegurança e Pentest',
  studentName: 'Sebastian',
  authorizationScope: 'Apenas alvos autorizados e artefactos locais do laboratório',
};

export default function App() {
  const [activeTool, setActiveTool] = useState<ToolId>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [alertsOpen, setAlertsOpen] = useState(false);

  const [history, setHistory] = useState<AnalysisRecord[]>([]);
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [serverStartedAt, setServerStartedAt] = useState<string>(new Date().toISOString());
  const [lastUpdated, setLastUpdated] = useState<string>(new Date().toLocaleString('pt-PT'));

  useEffect(() => {
    let mounted = true;
    fetch('/api/state')
      .then((r) => (r.ok ? r.json() : null))
      .then((data: LabState | null) => {
        if (!mounted || !data) return;
        if (Array.isArray(data.history)) setHistory(data.history);
        if (data.settings) setSettings(data.settings);
        if (data.serverStartedAt) setServerStartedAt(data.serverStartedAt);
      })
      .catch(() => {
        // Initial fallback if server is restarting
      });
    return () => {
      mounted = false;
    };
  }, []);

  const handleRecordAnalysis = useCallback(async (record: AnalysisRecord) => {
    setHistory((prev) => [record, ...prev].slice(0, 200));
    setLastUpdated(new Date().toLocaleString('pt-PT'));
    try {
      await fetch('/api/history', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(record),
      });
    } catch {
      // Keep in-memory state if request fails momentarily
    }
  }, []);

  const handleSaveSettings = useCallback(async (next: AppSettings) => {
    const res = await fetch('/api/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(next),
    });
    if (res.ok) {
      const data = (await res.json()) as { settings: AppSettings };
      setSettings(data.settings);
    } else {
      setSettings(next);
    }
  }, []);

  const handleClearHistory = useCallback(async () => {
    await fetch('/api/history', { method: 'DELETE' });
    setHistory([]);
    setLastUpdated(new Date().toLocaleString('pt-PT'));
  }, []);

  const handleNavigate = (tool: ToolId) => {
    setActiveTool(tool);
    setMobileMenuOpen(false);
    setAlertsOpen(false);
  };

  const currentNav = NAV_ITEMS.find((n) => n.id === activeTool) || NAV_ITEMS[0];
  const warningAlerts = history.filter((h) => h.status === 'warning' || h.findingsCount > 0);

  return (
    <div className="min-h-screen bg-[#060908] text-zinc-100 flex flex-col">
      <div className="flex flex-1 min-h-0">
        {/* Sidebar (Desktop + Mobile Overlay) */}
        <aside
          className={`fixed inset-y-0 left-0 z-40 w-64 bg-[#080d0a] border-r border-emerald-950/70 flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 no-print ${
            mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
          }`}
        >
          {/* Brand Header */}
          <div className="px-4 py-4 border-b border-emerald-950/60 flex items-center justify-between gap-2">
            <button
              type="button"
              onClick={() => handleNavigate('dashboard')}
              className="flex items-center gap-3 text-left min-w-0"
            >
              <BrandLogo className="w-10 h-10 shrink-0" />
              <div className="min-w-0">
                <div className="font-display text-sm font-bold tracking-wide text-white leading-tight truncate">
                  SEBASTIAN
                </div>
                <div className="font-display text-xs font-bold tracking-wider text-emerald-400 leading-tight truncate">
                  CYBER TOOLS
                </div>
              </div>
            </button>
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              className="lg:hidden p-1.5 text-zinc-400 hover:text-white"
              aria-label="Fechar menu"
            >
              <X className="w-5 h-5" />
            </button>
          </div>

          {/* Navigation Items */}
          <nav className="flex-1 overflow-y-auto px-2.5 py-3 space-y-0.5">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeTool === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleNavigate(item.id)}
                  className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                    isActive
                      ? 'bg-gradient-to-r from-emerald-500 to-emerald-600 text-black font-semibold'
                      : 'text-zinc-300 hover:text-white hover:bg-white/[0.04]'
                  }`}
                >
                  <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-black' : 'text-zinc-400'}`} />
                  <span className="truncate">{item.label}</span>
                </button>
              );
            })}
          </nav>

          {/* Sidebar Bottom Summary */}
          <div className="px-4 py-3 border-t border-emerald-950/60 text-xs text-zinc-400">
            <div className="font-mono text-[11px] text-zinc-400">v1.0.0</div>
            <div className="text-emerald-400 font-medium mt-0.5">Motor Real Ativo</div>
          </div>
        </aside>

        {/* Backdrop for mobile sidebar */}
        {mobileMenuOpen && (
          <div
            className="fixed inset-0 z-30 bg-black/60 lg:hidden"
            onClick={() => setMobileMenuOpen(false)}
          />
        )}

        {/* Main Viewport */}
        <div className="flex-1 flex flex-col min-w-0">
          {/* Top Header */}
          <header className="h-16 px-4 sm:px-6 border-b border-emerald-950/60 bg-[#080d0a]/90 backdrop-blur-sm flex items-center justify-between gap-4 no-print">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                className="lg:hidden p-2 -ml-2 text-zinc-300 hover:text-white rounded-lg hover:bg-white/[0.05]"
                aria-label="Abrir menu"
              >
                <Menu className="w-5 h-5" />
              </button>
              <div className="min-w-0">
                <div className="text-sm font-semibold text-white truncate">{currentNav.label}</div>
                <div className="text-xs text-zinc-400 truncate hidden sm:block">
                  {currentNav.subtitle}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-3 sm:gap-5 shrink-0">
              <div className="hidden md:flex items-center gap-2 text-xs text-zinc-400">
                <span>Última atualização:</span>
                <span className="font-mono text-zinc-200 tabular-nums">{lastUpdated}</span>
                <span aria-hidden="true">·</span>
                <span className="text-emerald-400 font-medium">Testar · Analisar · Proteger</span>
              </div>

              {/* Real Findings Notification Bell */}
              <div className="relative">
                <button
                  type="button"
                  onClick={() => setAlertsOpen((v) => !v)}
                  className="p-2 rounded-lg bg-[#0d1510] border border-emerald-950/70 text-zinc-300 hover:text-white relative transition-colors"
                  aria-label="Ver descobertas recentes"
                >
                  <Bell className="w-4 h-4" />
                  {warningAlerts.length > 0 && (
                    <span className="absolute -top-1.5 -right-1.5 min-w-[18px] h-[18px] px-1 rounded-full bg-emerald-500 text-black font-mono text-[10px] font-bold flex items-center justify-center tabular-nums">
                      {warningAlerts.length}
                    </span>
                  )}
                </button>

                {alertsOpen && (
                  <div className="absolute right-0 mt-2 w-80 bg-[#0c140f] border border-emerald-900/70 rounded-xl shadow-2xl z-50 p-3">
                    <div className="flex items-center justify-between pb-2 mb-2 border-b border-emerald-950/60">
                      <span className="text-xs font-semibold text-white">
                        Descobertas Reais ({warningAlerts.length})
                      </span>
                      <button
                        type="button"
                        onClick={() => handleNavigate('reports')}
                        className="text-xs text-emerald-400 hover:underline"
                      >
                        Ver Relatórios
                      </button>
                    </div>
                    {warningAlerts.length === 0 ? (
                      <p className="text-xs text-zinc-400 py-2">
                        Sem alertas registados até ao momento.
                      </p>
                    ) : (
                      <div className="max-h-60 overflow-y-auto space-y-2">
                        {warningAlerts.slice(0, 6).map((a) => (
                          <div key={a.id} className="text-xs bg-[#080d0a] p-2 rounded border border-emerald-950/50">
                            <div className="font-medium text-emerald-300 truncate">
                              {a.toolName} · {a.target}
                            </div>
                            <div className="text-zinc-400 truncate">{a.summary}</div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* Operator Profile Button */}
              <button
                type="button"
                onClick={() => handleNavigate('settings')}
                className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#0d1510] border border-emerald-950/70 hover:border-emerald-700/60 text-xs text-zinc-200 transition-colors whitespace-nowrap"
              >
                <User className="w-3.5 h-3.5 text-emerald-400" />
                <span>{settings.operatorName}</span>
              </button>
            </div>
          </header>

          {/* Main Content Area */}
          <main className="flex-1 p-4 sm:p-6 overflow-y-auto">
            <div className="max-w-[1400px] mx-auto">
              {activeTool === 'dashboard' && (
                <DashboardView
                  history={history}
                  operatorName={settings.operatorName}
                  serverStartedAt={serverStartedAt}
                  onNavigate={handleNavigate}
                  onRecordAnalysis={handleRecordAnalysis}
                />
              )}
              {activeTool === 'osint' && <OsintView onRecordAnalysis={handleRecordAnalysis} />}
              {activeTool === 'network' && <NetworkScannerView onRecordAnalysis={handleRecordAnalysis} />}
              {activeTool === 'web' && <WebScannerView onRecordAnalysis={handleRecordAnalysis} />}
              {activeTool === 'vuln-audit' && (
                <VulnAuditView
                  onRecordAnalysis={handleRecordAnalysis}
                  onNavigate={handleNavigate}
                />
              )}
              {activeTool === 'wifi' && <WifiAnalyzerView onRecordAnalysis={handleRecordAnalysis} />}
              {activeTool === 'ports' && <PortScannerView onRecordAnalysis={handleRecordAnalysis} />}
              {activeTool === 'ssl' && <SslAnalyzerView onRecordAnalysis={handleRecordAnalysis} />}
              {activeTool === 'password' && <PasswordAuditorView onRecordAnalysis={handleRecordAnalysis} />}
              {activeTool === 'forensics' && <DigitalForensicsView onRecordAnalysis={handleRecordAnalysis} />}
              {activeTool === 'malware' && <MalwareAnalyzerView onRecordAnalysis={handleRecordAnalysis} />}
              {activeTool === 'ai-advisor' && (
                <AiAdvisorView
                  history={history}
                  authorizationScope={settings.authorizationScope}
                  onNavigate={handleNavigate}
                  onRecordAnalysis={handleRecordAnalysis}
                />
              )}
              {activeTool === 'terminal' && (
                <CyberTerminal
                  operatorName={settings.operatorName}
                  history={history}
                  onRecordAnalysis={handleRecordAnalysis}
                />
              )}
              {activeTool === 'reports' && (
                <ReportCenterView
                  history={history}
                  settings={settings}
                  onNavigate={handleNavigate}
                />
              )}
              {activeTool === 'settings' && (
                <SettingsView
                  settings={settings}
                  historyCount={history.length}
                  onSaveSettings={handleSaveSettings}
                  onClearHistory={handleClearHistory}
                />
              )}
              {activeTool === 'help' && <HelpView />}
            </div>
          </main>

          {/* Footer */}
          <footer className="px-6 py-2.5 border-t border-emerald-950/60 bg-[#080d0a] flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-zinc-500 no-print">
            <div>
              <span className="text-emerald-400 font-semibold">SEBASTIAN CYBER TOOLS</span>
              <span aria-hidden="true" className="mx-2">·</span>
              <span>{settings.courseName}</span>
            </div>
            <div className="text-emerald-400/90 font-medium">Segurança. Conhecimento. Controlo.</div>
          </footer>
        </div>
      </div>
    </div>
  );
}

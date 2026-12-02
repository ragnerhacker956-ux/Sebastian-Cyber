import React, { useMemo, useState, useEffect } from 'react';
import {
  Radar,
  Monitor,
  ShieldCheck,
  Clock,
  Globe,
  FileText,
  Network,
  Search,
  BrainCircuit,
  ArrowRight,
  BarChart3,
  Activity,
} from 'lucide-react';
import type { AnalysisRecord, ToolId } from '../types/cyber';
import { CyberTerminal } from './CyberTerminal';

interface DashboardViewProps {
  history: AnalysisRecord[];
  operatorName: string;
  serverStartedAt: string;
  onNavigate: (tool: ToolId) => void;
  onRecordAnalysis: (record: AnalysisRecord) => void;
}

function formatElapsed(startedIso: string): string {
  const diffSec = Math.max(0, Math.floor((Date.now() - Date.parse(startedIso)) / 1000));
  const hrs = Math.floor(diffSec / 3600);
  const mins = Math.floor((diffSec % 3600) / 60);
  const secs = diffSec % 60;
  if (hrs > 0) return `${hrs}h ${String(mins).padStart(2, '0')}m`;
  return `${mins}m ${String(secs).padStart(2, '0')}s`;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  history,
  operatorName,
  serverStartedAt,
  onNavigate,
  onRecordAnalysis,
}) => {
  const [rangeDays, setRangeDays] = useState<7 | 30>(7);
  const [elapsed, setElapsed] = useState(() => formatElapsed(serverStartedAt));

  useEffect(() => {
    const id = setInterval(() => {
      setElapsed(formatElapsed(serverStartedAt));
    }, 1000);
    return () => clearInterval(id);
  }, [serverStartedAt]);

  const metrics = useMemo(() => {
    const totalAnalyses = history.length;
    const uniqueTargets = new Set(history.map((h) => h.target)).size;
    const totalFindings = history.reduce((acc, h) => acc + (h.findingsCount || 0), 0);
    const scored = history.filter((h) => typeof h.score === 'number');
    const avgScore =
      scored.length > 0
        ? Math.round(scored.reduce((acc, h) => acc + (h.score ?? 0), 0) / scored.length)
        : null;

    return {
      totalAnalyses,
      uniqueTargets,
      totalFindings,
      avgScore,
      scoredCount: scored.length,
    };
  }, [history]);

  // Real chart buckets derived strictly from recorded execution timestamps
  const chartPoints = useMemo(() => {
    const days = rangeDays;
    const now = new Date();
    const buckets: Array<{ label: string; count: number; dateKey: string }> = [];
    const weekdayNames = ['Dom', 'Seg', 'Ter', 'Qua', 'Qui', 'Sex', 'Sáb'];

    for (let i = days - 1; i >= 0; i--) {
      const d = new Date(now);
      d.setDate(now.getDate() - i);
      const key = d.toISOString().slice(0, 10);
      const label =
        days === 7
          ? weekdayNames[d.getDay()]
          : `${String(d.getDate()).padStart(2, '0')}/${String(d.getMonth() + 1).padStart(2, '0')}`;
      buckets.push({ label, count: 0, dateKey: key });
    }

    for (const item of history) {
      const key = item.timestamp.slice(0, 10);
      const bucket = buckets.find((b) => b.dateKey === key);
      if (bucket) bucket.count++;
    }

    return buckets;
  }, [history, rangeDays]);

  const maxChartVal = Math.max(4, ...chartPoints.map((p) => p.count));

  const svgPoints = useMemo(() => {
    const w = 520;
    const h = 150;
    const padX = 24;
    const padY = 18;
    const usableW = w - padX * 2;
    const usableH = h - padY * 2;

    return chartPoints.map((pt, idx) => {
      const x = chartPoints.length === 1 ? padX : padX + (idx / (chartPoints.length - 1)) * usableW;
      const y = h - padY - (pt.count / maxChartVal) * usableH;
      return { ...pt, x, y };
    });
  }, [chartPoints, maxChartVal]);

  const linePath = svgPoints.map((p, idx) => `${idx === 0 ? 'M' : 'L'} ${p.x} ${p.y}`).join(' ');
  const areaPath =
    svgPoints.length > 0
      ? `${linePath} L ${svgPoints[svgPoints.length - 1].x} 132 L ${svgPoints[0].x} 132 Z`
      : '';

  const securityStatus = useMemo(() => {
    if (metrics.avgScore === null) {
      return {
        label: 'Sem auditorias',
        risk: 'Execute Web, SSL ou Password Auditor',
        colorClass: 'text-zinc-400',
        strokeColor: '#27382e',
      };
    }
    if (metrics.avgScore >= 80) {
      return {
        label: 'Bom',
        risk: 'Risco Atual: Baixo',
        colorClass: 'text-emerald-400',
        strokeColor: '#22c55e',
      };
    }
    if (metrics.avgScore >= 55) {
      return {
        label: 'Moderado',
        risk: 'Risco Atual: Médio',
        colorClass: 'text-amber-400',
        strokeColor: '#f59e0b',
      };
    }
    return {
      label: 'Atenção Crítica',
      risk: 'Risco Atual: Elevado',
      colorClass: 'text-red-400',
      strokeColor: '#ef4444',
    };
  }, [metrics.avgScore]);

  const radius = 50;
  const circumference = 2 * Math.PI * radius;
  const dashOffset =
    metrics.avgScore !== null ? circumference * (1 - metrics.avgScore / 100) : circumference;

  const featuredTools: Array<{ id: ToolId; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: 'network', label: 'Network Scanner', icon: Network },
    { id: 'web', label: 'Web Scanner', icon: Globe },
    { id: 'vuln-audit', label: 'Auditoria OWASP (18)', icon: ShieldCheck },
    { id: 'osint', label: 'OSINT Intelligence', icon: Search },
    { id: 'ai-advisor', label: 'Consultor IA', icon: BrainCircuit },
    { id: 'reports', label: 'Report Center', icon: FileText },
  ];

  return (
    <div className="space-y-5">
      {/* Row 1: 4 Real KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 flex items-center gap-4">
          <div className="w-12 h-12 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center shrink-0">
            <Radar className="w-6 h-6 text-emerald-400" />
          </div>
          <div className="min-w-0">
            <div className="text-xs text-zinc-400">Total de Análises</div>
            <div className="text-2xl font-bold text-white tabular-nums mt-0.5">
              {metrics.totalAnalyses}
            </div>
            <div className="text-xs text-zinc-500 mt-0.5">
              Registos reais persistidos
            </div>
          </div>
        </div>

        <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 flex items-center gap-4">
          <div className="w-12 h-12 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center shrink-0">
            <Monitor className="w-6 h-6 text-emerald-400" />
          </div>
          <div className="min-w-0">
            <div className="text-xs text-zinc-400">Alvos e Artefactos</div>
            <div className="text-2xl font-bold text-white tabular-nums mt-0.5">
              {metrics.uniqueTargets}
            </div>
            <div className="text-xs text-zinc-500 mt-0.5">
              Domínios, IPs ou ficheiros únicos
            </div>
          </div>
        </div>

        <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 flex items-center gap-4">
          <div className="w-12 h-12 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center shrink-0">
            <ShieldCheck className="w-6 h-6 text-emerald-400" />
          </div>
          <div className="min-w-0">
            <div className="text-xs text-zinc-400">Descobertas / Alertas</div>
            <div className="text-2xl font-bold text-white tabular-nums mt-0.5">
              {metrics.totalFindings}
            </div>
            <div className="text-xs text-zinc-500 mt-0.5">
              Achados reais acumulados
            </div>
          </div>
        </div>

        <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 flex items-center gap-4">
          <div className="w-12 h-12 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center shrink-0">
            <Clock className="w-6 h-6 text-emerald-400" />
          </div>
          <div className="min-w-0">
            <div className="text-xs text-zinc-400">Tempo de Atividade</div>
            <div className="text-2xl font-bold text-white tabular-nums mt-0.5">{elapsed}</div>
            <div className="text-xs text-zinc-500 mt-0.5">Sessão ativa do servidor</div>
          </div>
        </div>
      </div>

      {/* Row 2: Activity Chart + Security Gauge + Featured Tools */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Activity Chart */}
        <div className="lg:col-span-5 bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between gap-2 mb-3">
            <div className="flex items-center gap-2">
              <BarChart3 className="w-4 h-4 text-emerald-400" />
              <h2 className="text-sm font-semibold text-zinc-100">
                Atividade dos Últimos {rangeDays} Dias
              </h2>
            </div>
            <div className="flex items-center gap-1 bg-[#080d0a] border border-emerald-950/60 rounded-lg p-0.5">
              <button
                type="button"
                onClick={() => setRangeDays(7)}
                className={`px-2.5 py-1 text-xs rounded-md transition-colors whitespace-nowrap ${
                  rangeDays === 7 ? 'bg-emerald-600 text-black font-medium' : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                7 Dias
              </button>
              <button
                type="button"
                onClick={() => setRangeDays(30)}
                className={`px-2.5 py-1 text-xs rounded-md transition-colors whitespace-nowrap ${
                  rangeDays === 30 ? 'bg-emerald-600 text-black font-medium' : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                30 Dias
              </button>
            </div>
          </div>

          <div className="w-full">
            <svg viewBox="0 0 520 165" className="w-full h-44 overflow-visible">
              <defs>
                <linearGradient id="sct-area-fill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#22c55e" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="#22c55e" stopOpacity="0.01" />
                </linearGradient>
              </defs>
              {[0, 0.25, 0.5, 0.75, 1].map((t, i) => {
                const y = 132 - t * (150 - 36);
                const val = Math.round(t * maxChartVal);
                return (
                  <g key={i}>
                    <line x1="24" x2="496" y1={y} y2={y} stroke="#17241c" strokeWidth="1" />
                    <text x="16" y={y + 4} textAnchor="end" className="fill-zinc-500 text-[10px] font-mono">
                      {val}
                    </text>
                  </g>
                );
              })}

              {areaPath && <path d={areaPath} fill="url(#sct-area-fill)" />}
              {linePath && <path d={linePath} fill="none" stroke="#22c55e" strokeWidth="2.2" />}

              {svgPoints.map((pt, idx) => {
                const showLabel = rangeDays === 7 || idx % 5 === 0 || idx === svgPoints.length - 1;
                return (
                  <g key={pt.dateKey}>
                    {(rangeDays === 7 || pt.count > 0) && (
                      <circle cx={pt.x} cy={pt.y} r="3.5" fill="#4ade80" stroke="#060908" strokeWidth="1.5">
                        <title>{`${pt.dateKey}: ${pt.count} análises`}</title>
                      </circle>
                    )}
                    {showLabel && (
                      <text x={pt.x} y="154" textAnchor="middle" className="fill-zinc-400 text-[10px]">
                        {pt.label}
                      </text>
                    )}
                  </g>
                );
              })}
            </svg>
          </div>
        </div>

        {/* Security Score Gauge */}
        <div className="lg:col-span-3 bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 flex flex-col items-center justify-between text-center">
          <div className="flex items-center gap-2 self-start">
            <Activity className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-zinc-100">Nível de Segurança</h2>
          </div>

          <div className="relative w-32 h-32 my-2 flex items-center justify-center">
            <svg viewBox="0 0 120 120" className="w-full h-full -rotate-90">
              <circle cx="60" cy="60" r={radius} fill="none" stroke="#18241d" strokeWidth="11" />
              <circle
                cx="60"
                cy="60"
                r={radius}
                fill="none"
                stroke={securityStatus.strokeColor}
                strokeWidth="11"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={dashOffset}
                className="transition-all duration-500"
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-2xl font-bold text-white tabular-nums">
                {metrics.avgScore !== null ? `${metrics.avgScore}%` : '—'}
              </span>
              {metrics.scoredCount > 0 && (
                <span className="text-[11px] text-zinc-400 tabular-nums">
                  {metrics.scoredCount} {metrics.scoredCount === 1 ? 'auditoria' : 'auditorias'}
                </span>
              )}
            </div>
          </div>

          <div>
            <div className={`text-sm font-semibold ${securityStatus.colorClass}`}>
              Estado: {securityStatus.label}
            </div>
            <div className="text-xs text-zinc-400 mt-0.5">{securityStatus.risk}</div>
          </div>
        </div>

        {/* Featured Tools */}
        <div className="lg:col-span-4 bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-zinc-100">Ferramentas em Destaque</h2>
            <span className="text-xs text-zinc-500">Acesso direto</span>
          </div>

          <div className="grid grid-cols-3 gap-2.5">
            {featuredTools.map((tool) => {
              const Icon = tool.icon;
              return (
                <button
                  key={tool.id}
                  type="button"
                  onClick={() => onNavigate(tool.id)}
                  className="bg-[#090e0b] hover:bg-[#101c15] border border-emerald-950/60 hover:border-emerald-500/40 rounded-lg p-3 flex flex-col items-center justify-center text-center gap-2 transition-colors group"
                >
                  <Icon className="w-6 h-6 text-emerald-400 group-hover:text-emerald-300 transition-colors" />
                  <span className="text-xs text-zinc-200 font-medium leading-tight">
                    {tool.label}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Row 3: Integrated Terminal + Recent Activities */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7">
          <CyberTerminal
            compact
            operatorName={operatorName}
            history={history}
            onRecordAnalysis={onRecordAnalysis}
            onExpandTerminal={() => onNavigate('terminal')}
          />
        </div>

        <div className="lg:col-span-5 bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 flex flex-col">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-zinc-100">Atividades Recentes</h2>
            <button
              type="button"
              onClick={() => onNavigate('reports')}
              className="text-xs text-emerald-400 hover:text-emerald-300 flex items-center gap-1 transition-colors whitespace-nowrap"
            >
              Ver Todas
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {history.length === 0 ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center py-6 px-4">
              <p className="text-sm text-zinc-400">
                Nenhuma atividade registada ainda. Os resultados reais das suas auditorias aparecerão aqui.
              </p>
              <button
                type="button"
                onClick={() => onNavigate('osint')}
                className="mt-3 px-4 py-2 text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-black rounded-lg transition-colors whitespace-nowrap"
              >
                Iniciar Primeira Análise OSINT
              </button>
            </div>
          ) : (
            <div className="divide-y divide-emerald-950/50 overflow-y-auto max-h-56">
              {history.slice(0, 6).map((item) => (
                <div key={item.id} className="py-2.5 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-zinc-100 truncate">
                      {item.toolName} · <span className="font-mono text-emerald-300">{item.target}</span>
                    </div>
                    <div className="text-xs text-zinc-400 truncate mt-0.5">{item.summary}</div>
                  </div>
                  <div className="text-[11px] font-mono text-zinc-500 tabular-nums shrink-0">
                    {new Date(item.timestamp).toLocaleTimeString('pt-PT', {
                      hour: '2-digit',
                      minute: '2-digit',
                    })}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

import React, { useState, useMemo, useEffect } from 'react';
import {
  BrainCircuit,
  ShieldCheck,
  Compass,
  BookOpen,
  Wrench,
  ArrowRight,
  AlertTriangle,
  Loader2,
  BookmarkCheck,
  CheckSquare,
  Square,
  Send,
} from 'lucide-react';
import type { AiAdvisorResponse, AnalysisRecord, FindingItem, SeverityLevel, ToolId } from '../types/cyber';

interface AiAdvisorViewProps {
  history: AnalysisRecord[];
  authorizationScope: string;
  onNavigate: (tool: ToolId) => void;
  onRecordAnalysis: (record: AnalysisRecord) => void;
}

const TOOL_LABELS: Record<string, string> = {
  osint: 'OSINT Intelligence',
  network: 'Network Scanner',
  web: 'Web Scanner',
  'vuln-audit': 'Auditoria OWASP (18)',
  wifi: 'WiFi Analyzer',
  ports: 'Port Scanner',
  ssl: 'SSL/TLS Analyzer',
  password: 'Password Auditor',
  forensics: 'Digital Forensics',
  malware: 'Malware Analyzer',
  terminal: 'Cyber Terminal',
  reports: 'Report Center',
};

const QUICK_PROMPTS = [
  'Que passos metodológicos (PTES/OWASP) devo seguir agora depois desta colheita?',
  'Quais os riscos reais mais críticos correlacionados entre estes alvos e porquê?',
  'Explica conceptualmente a mecânica das fraquezas encontradas e como validá-las sem impacto destrutivo.',
  'Constrói uma lista priorizada de hardening e remediação para o relatório final.',
];

function mapRiskSeverity(risk: string): SeverityLevel {
  switch (risk) {
    case 'critico':
      return 'critical';
    case 'alto':
      return 'high';
    case 'medio':
      return 'medium';
    case 'baixo':
      return 'low';
    default:
      return 'info';
  }
}

function riskTextColor(risk: string): string {
  switch (risk) {
    case 'critico':
      return 'text-red-400 border-red-900/70 bg-red-950/30';
    case 'alto':
      return 'text-orange-400 border-orange-900/70 bg-orange-950/30';
    case 'medio':
      return 'text-amber-300 border-amber-900/70 bg-amber-950/30';
    case 'baixo':
      return 'text-emerald-300 border-emerald-900/70 bg-emerald-950/30';
    default:
      return 'text-zinc-300 border-zinc-800 bg-zinc-900/50';
  }
}

function priorityStyle(priority: string): string {
  switch (priority) {
    case 'imediata':
      return 'text-red-300 border-red-900/70 bg-red-950/30';
    case 'curto-prazo':
      return 'text-amber-300 border-amber-900/70 bg-amber-950/30';
    default:
      return 'text-emerald-300 border-emerald-900/70 bg-emerald-950/30';
  }
}

export const AiAdvisorView: React.FC<AiAdvisorViewProps> = ({
  history,
  authorizationScope,
  onNavigate,
  onRecordAnalysis,
}) => {
  const selectableHistory = useMemo(
    () => history.filter((h) => h.toolId !== 'ai-advisor'),
    [history]
  );

  const [selectedIds, setSelectedIds] = useState<string[]>(() =>
    selectableHistory.slice(0, 6).map((h) => h.id)
  );
  const [question, setQuestion] = useState('');
  const [contextText, setContextText] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AiAdvisorResponse | null>(null);
  const [savedToHistory, setSavedToHistory] = useState(false);

  useEffect(() => {
    setSelectedIds((prev) => {
      const existing = new Set(selectableHistory.map((h) => h.id));
      const kept = prev.filter((id) => existing.has(id));
      if (kept.length === 0 && selectableHistory.length > 0 && prev.length === 0) {
        return selectableHistory.slice(0, 6).map((h) => h.id);
      }
      return kept;
    });
  }, [selectableHistory]);

  const selectedRecords = useMemo(
    () => selectableHistory.filter((h) => selectedIds.includes(h.id)),
    [selectableHistory, selectedIds]
  );

  const toggleId = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const runAdvisor = async (mode: 'post-harvest' | 'ask', customQuestion?: string) => {
    const q = (customQuestion ?? question).trim();
    if (selectedRecords.length === 0 && !q && !contextText.trim()) {
      setError(
        'Selecione pelo menos uma análise real recolhida, cole dados de contexto ou escreva uma questão.'
      );
      return;
    }

    setLoading(true);
    setError(null);
    setSavedToHistory(false);
    try {
      const res = await fetch('/api/ai-advisor', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode,
          records: selectedRecords,
          question: q || undefined,
          contextText: contextText.trim() || undefined,
        }),
      });
      const data = (await res.json()) as AiAdvisorResponse & { error?: string };
      if (!res.ok) {
        throw new Error(data.error || 'Erro ao consultar o Consultor IA.');
      }
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Falha na comunicação com o servidor IA.');
    } finally {
      setLoading(false);
    }
  };

  const handleSaveResultToReport = () => {
    if (!result || savedToHistory) return;
    const targets = [...new Set(selectedRecords.map((r) => r.target))].filter(Boolean);
    const targetLabel =
      targets.length > 0
        ? targets.slice(0, 3).join(', ') + (targets.length > 3 ? ` (+${targets.length - 3})` : '')
        : 'Consulta Metodológica PTES/OWASP';

    const findings: FindingItem[] = [
      ...result.attackSurfaceCorrelation.map((c) => ({
        title: `${c.asset} (${c.cweOrOwasp})`,
        severity: mapRiskSeverity(c.riskLevel),
        detail: c.observation,
      })),
      ...result.remediationPlan.map((r) => ({
        title: `Remediação [${r.priority.toUpperCase()}]: ${r.targetArea}`,
        severity: 'info' as SeverityLevel,
        detail: r.hardeningAction,
      })),
    ];

    onRecordAnalysis({
      id: crypto.randomUUID(),
      toolId: 'ai-advisor',
      toolName: 'Consultor IA Pós-Recolha',
      target: targetLabel,
      timestamp: new Date().toISOString(),
      durationMs: result.durationMs,
      status: result.attackSurfaceCorrelation.some(
        (c) => c.riskLevel === 'critico' || c.riskLevel === 'alto'
      )
        ? 'warning'
        : 'completed',
      targetsCount: targets.length || 1,
      findingsCount: findings.length,
      summary: result.executiveSummary.slice(0, 180),
      findings,
      rawData: result,
    });
    setSavedToHistory(true);
  };

  return (
    <div className="space-y-5">
      {/* Header & Governance Banner */}
      <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 mb-3">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center shrink-0">
              <BrainCircuit className="w-5 h-5 text-emerald-400" />
            </div>
            <div>
              <h1 className="text-lg font-semibold text-white">
                Consultor IA Pós-Recolha — Metodologia PTES &amp; OWASP
              </h1>
              <p className="text-xs text-zinc-400">
                Correlaciona achados reais da colheita, planeia próximos passos autorizados, explica a mecânica teórica dos riscos e gera planos de defesa.
              </p>
            </div>
          </div>
          <div className="text-xs text-zinc-400 bg-[#080d0a] border border-emerald-950/60 rounded-lg px-3 py-2 shrink-0">
            Âmbito: <span className="text-emerald-300 font-medium">{authorizationScope}</span>
          </div>
        </div>

        <div className="p-3 bg-[#080d0a] border border-emerald-950/60 rounded-lg text-xs text-zinc-300 leading-relaxed flex items-start gap-2.5">
          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          <span>
            Uso exclusivamente educacional e profissional autorizado. A inteligência analisa apenas dados reais recolhidos para apoiar verificação passiva não destrutiva, compreensão teórica de vetores (CWE/OWASP) e hardening defensivo — não gera exploits funcionais nem payloads ofensivos.
          </span>
        </div>
      </div>

      {/* Input & Evidence Selection Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Left: Collected Evidence Selector */}
        <div className="lg:col-span-5 bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 flex flex-col">
          <div className="flex items-center justify-between gap-2 mb-3">
            <h2 className="text-sm font-semibold text-white">
              1. Evidências Reais Recolhidas ({selectedRecords.length}/{selectableHistory.length})
            </h2>
            {selectableHistory.length > 0 && (
              <div className="flex items-center gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => setSelectedIds(selectableHistory.slice(0, 20).map((h) => h.id))}
                  className="text-emerald-400 hover:underline whitespace-nowrap"
                >
                  Selecionar Todas
                </button>
                <span className="text-zinc-600">·</span>
                <button
                  type="button"
                  onClick={() => setSelectedIds([])}
                  className="text-zinc-400 hover:text-zinc-200 whitespace-nowrap"
                >
                  Limpar
                </button>
              </div>
            )}
          </div>

          {selectableHistory.length === 0 ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center p-5 bg-[#070b09] border border-emerald-950/60 rounded-lg">
              <p className="text-xs text-zinc-400 mb-3">
                Ainda não existem análises guardadas na sessão. Execute primeiro uma colheita real (ex.: OSINT Sites/Pessoas, Web Scanner ou SSLscan) ou cole dados técnicos ao lado.
              </p>
              <button
                type="button"
                onClick={() => onNavigate('osint')}
                className="px-3.5 py-2 bg-emerald-600 hover:bg-emerald-500 text-black text-xs font-semibold rounded-lg whitespace-nowrap"
              >
                Ir para OSINT Intelligence
              </button>
            </div>
          ) : (
            <div className="max-h-72 overflow-y-auto bg-[#070b09] border border-emerald-950/60 rounded-lg divide-y divide-emerald-950/40">
              {selectableHistory.slice(0, 30).map((item) => {
                const checked = selectedIds.includes(item.id);
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => toggleId(item.id)}
                    className={`w-full text-left p-2.5 flex items-start gap-2.5 transition-colors ${
                      checked ? 'bg-emerald-950/25' : 'hover:bg-white/[0.02]'
                    }`}
                  >
                    {checked ? (
                      <CheckSquare className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                    ) : (
                      <Square className="w-4 h-4 text-zinc-500 shrink-0 mt-0.5" />
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-medium text-zinc-100 truncate">
                          {item.toolName}
                        </span>
                        <span className="font-mono text-[11px] text-zinc-500 tabular-nums shrink-0">
                          {item.findingsCount} achados
                        </span>
                      </div>
                      <div className="font-mono text-xs text-emerald-300 truncate">
                        {item.target}
                      </div>
                      <div className="text-[11px] text-zinc-400 truncate mt-0.5">
                        {item.summary}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Right: Extra Context & Question Prompt */}
        <div className="lg:col-span-7 bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1.5">
                2. Dados Adicionais da Colheita (Opcional — ex.: saída Nmap, cabeçalhos HTTP, logs)
              </label>
              <textarea
                value={contextText}
                onChange={(e) => setContextText(e.target.value)}
                rows={4}
                placeholder="Cole aqui notas reais da fase de reconhecimento ou auditoria autorizada para correlação adicional..."
                className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg px-3 py-2 text-xs font-mono text-zinc-200 placeholder-zinc-600 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1.5">
                3. Questão ou Objetivo Pós-Colheita
              </label>
              <input
                type="text"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !loading) {
                    e.preventDefault();
                    void runAdvisor(question.trim() ? 'ask' : 'post-harvest');
                  }
                }}
                placeholder="Ex.: Que verificações seguras devo priorizar nos subdomínios e cabeçalhos encontrados?"
                className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg px-3 py-2.5 text-sm text-white placeholder-zinc-600 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div>
              <div className="text-[11px] text-zinc-500 mb-1.5">Sugestões rápidas para o curso:</div>
              <div className="flex flex-wrap gap-1.5">
                {QUICK_PROMPTS.map((qp) => (
                  <button
                    key={qp}
                    type="button"
                    onClick={() => setQuestion(qp)}
                    className="text-left text-[11px] px-2.5 py-1 rounded-md bg-[#080d0a] border border-emerald-950/70 hover:border-emerald-600/60 text-zinc-300 hover:text-emerald-300 transition-colors"
                  >
                    {qp}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <button
              type="button"
              disabled={loading}
              onClick={() => void runAdvisor('post-harvest')}
              className="px-4 py-2.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-black text-xs font-semibold rounded-lg flex items-center gap-2 transition-colors whitespace-nowrap shrink-0"
            >
              {loading ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <Compass className="w-4 h-4" />
              )}
              Analisar Colheita e Sugerir Próximos Passos
            </button>

            <button
              type="button"
              disabled={loading || !question.trim()}
              onClick={() => void runAdvisor('ask')}
              className="px-4 py-2.5 bg-white/10 hover:bg-white/15 disabled:opacity-40 text-white text-xs font-medium rounded-lg flex items-center gap-2 transition-colors whitespace-nowrap shrink-0"
            >
              <Send className="w-3.5 h-3.5" />
              Responder à Questão
            </button>
          </div>
        </div>
      </div>

      {error && (
        <div className="bg-red-950/40 border border-red-800/70 rounded-xl p-4 flex items-start gap-3 text-xs text-red-200">
          <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
          <div>{error}</div>
        </div>
      )}

      {/* Structured AI Output */}
      {result && (
        <div className="space-y-4">
          {/* Executive Summary Card */}
          <div className="bg-[#0c120f] border border-emerald-900/60 rounded-xl p-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-3">
              <div>
                <h2 className="text-base font-semibold text-white">
                  Parecer Pós-Recolha ({result.analyzedRecordsCount} registos analisados)
                </h2>
                <div className="text-[11px] font-mono text-zinc-400 tabular-nums mt-0.5">
                  Gerado em {(result.durationMs / 1000).toFixed(1)}s · {new Date(result.generatedAt).toLocaleString('pt-PT')}
                </div>
              </div>
              <button
                type="button"
                disabled={savedToHistory}
                onClick={handleSaveResultToReport}
                className="px-3.5 py-2 bg-emerald-600/20 hover:bg-emerald-600/30 disabled:opacity-60 border border-emerald-600/50 text-emerald-300 text-xs font-medium rounded-lg flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <BookmarkCheck className="w-4 h-4" />
                {savedToHistory ? 'Guardado no Report Center' : 'Guardar Parecer para Relatório'}
              </button>
            </div>
            <p className="text-sm text-zinc-200 leading-relaxed">{result.executiveSummary}</p>
          </div>

          {/* 2-Column Grid: Attack Surface Correlation & Post-Harvest Next Steps */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Attack Surface Correlation */}
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <h3 className="text-sm font-semibold text-white">
                  Correlação da Superfície de Ataque
                </h3>
              </div>

              {result.attackSurfaceCorrelation.length === 0 ? (
                <p className="text-xs text-zinc-400">
                  Sem correlações adicionais identificadas nos dados fornecidos.
                </p>
              ) : (
                <div className="space-y-2.5">
                  {result.attackSurfaceCorrelation.map((item, idx) => (
                    <div
                      key={idx}
                      className="p-3 bg-[#080d0a] border border-emerald-950/60 rounded-lg space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-semibold text-emerald-300 truncate">
                          {item.asset}
                        </span>
                        <span
                          className={`text-[11px] font-mono uppercase px-2 py-0.5 rounded border shrink-0 ${riskTextColor(
                            item.riskLevel
                          )}`}
                        >
                          {item.riskLevel}
                        </span>
                      </div>
                      <p className="text-xs text-zinc-300 leading-relaxed">{item.observation}</p>
                      <div className="text-[11px] font-mono text-zinc-500">
                        Referência: {item.cweOrOwasp}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Post-Harvest Next Steps */}
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
              <div className="flex items-center gap-2">
                <Compass className="w-4 h-4 text-emerald-400" />
                <h3 className="text-sm font-semibold text-white">
                  O Que Fazer Depois da Colheita (Próximos Passos)
                </h3>
              </div>

              {result.postHarvestNextSteps.length === 0 ? (
                <p className="text-xs text-zinc-400">Sem passos recomendados nesta resposta.</p>
              ) : (
                <div className="space-y-2.5">
                  {result.postHarvestNextSteps.map((step, idx) => (
                    <div
                      key={idx}
                      className="p-3 bg-[#080d0a] border border-emerald-950/60 rounded-lg space-y-2"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <div className="text-[11px] font-mono text-emerald-400 uppercase">
                            {step.phase}
                          </div>
                          <div className="text-xs font-semibold text-white mt-0.5">
                            {step.action}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => onNavigate(step.recommendedToolId)}
                          className="px-2.5 py-1 bg-emerald-600 hover:bg-emerald-500 text-black text-[11px] font-semibold rounded flex items-center gap-1 whitespace-nowrap shrink-0"
                        >
                          {TOOL_LABELS[step.recommendedToolId] || step.recommendedToolId}
                          <ArrowRight className="w-3 h-3" />
                        </button>
                      </div>
                      <p className="text-xs text-zinc-300 leading-relaxed">{step.rationale}</p>
                      <div className="text-[11px] font-mono text-zinc-400 bg-[#050806] border border-emerald-950/50 rounded p-2">
                        Verificação segura: {step.safeVerificationHint}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* 2-Column Grid: Theoretical Risk Mechanics & Remediation Plan */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Theoretical Mechanics & Non-Destructive Validation */}
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
              <div className="flex items-center gap-2">
                <BookOpen className="w-4 h-4 text-emerald-400" />
                <h3 className="text-sm font-semibold text-white">
                  Análise Teórica de Risco &amp; Validação Segura (Educacional)
                </h3>
              </div>

              {result.theoreticalRiskAnalysis.length === 0 ? (
                <p className="text-xs text-zinc-400">Sem análise teórica detalhada para os dados atuais.</p>
              ) : (
                <div className="space-y-2.5">
                  {result.theoreticalRiskAnalysis.map((th, idx) => (
                    <div
                      key={idx}
                      className="p-3 bg-[#080d0a] border border-emerald-950/60 rounded-lg space-y-1.5"
                    >
                      <div className="text-xs font-semibold text-emerald-300">{th.weakness}</div>
                      <div className="text-xs text-zinc-300 leading-relaxed">
                        <span className="text-zinc-400 font-medium">Mecânica conceptual: </span>
                        {th.conceptualMechanism}
                      </div>
                      <div className="text-xs text-zinc-300 leading-relaxed">
                        <span className="text-zinc-400 font-medium">Impacto potencial: </span>
                        {th.potentialImpact}
                      </div>
                      <div className="text-[11px] font-mono text-zinc-400 bg-[#050806] border border-emerald-950/50 rounded p-2">
                        Validação não destrutiva: {th.defensiveValidation}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Remediation & Hardening Plan */}
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
              <div className="flex items-center gap-2">
                <Wrench className="w-4 h-4 text-emerald-400" />
                <h3 className="text-sm font-semibold text-white">
                  Plano de Remediação e Hardening
                </h3>
              </div>

              {result.remediationPlan.length === 0 ? (
                <p className="text-xs text-zinc-400">Nenhuma ação de hardening pendente listada.</p>
              ) : (
                <div className="space-y-2.5">
                  {result.remediationPlan.map((rem, idx) => (
                    <div
                      key={idx}
                      className="p-3 bg-[#080d0a] border border-emerald-950/60 rounded-lg space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-white">{rem.targetArea}</span>
                        <span
                          className={`text-[11px] font-mono uppercase px-2 py-0.5 rounded border shrink-0 ${priorityStyle(
                            rem.priority
                          )}`}
                        >
                          {rem.priority}
                        </span>
                      </div>
                      <p className="text-xs text-zinc-300 leading-relaxed">{rem.hardeningAction}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Governance Note */}
          <div className="bg-[#080d0a] border border-emerald-950/60 rounded-xl px-4 py-3 text-xs text-zinc-400">
            {result.educationalGovernanceNote}
          </div>
        </div>
      )}
    </div>
  );
};

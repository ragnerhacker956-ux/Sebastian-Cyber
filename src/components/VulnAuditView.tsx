import React, { useState, useRef, useEffect } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  Loader2,
  Database,
  Code2,
  KeyRound,
  FileWarning,
  Lock,
  FolderSearch,
  Server,
  Bot,
  Repeat,
  ArrowUpRight,
  CheckSquare,
  Square,
  Download,
  Globe,
  Layers,
  Radio,
  Square as StopIcon,
  Clock,
  FileText,
  Braces,
  Shield,
  ExternalLink,
  Network,
  SlidersHorizontal,
  BookOpen,
  Cpu,
} from 'lucide-react';
import type {
  AnalysisRecord,
  FindingItem,
  ToolId,
  VulnAuditResponse,
  VulnAuditStreamEvent,
  VulnCheckId,
  VulnCheckResult,
} from '../types/cyber';

interface VulnAuditViewProps {
  onRecordAnalysis: (record: AnalysisRecord) => void;
  onNavigate?: (tool: ToolId) => void;
}

interface CheckMeta {
  id: VulnCheckId;
  label: string;
  owaspRef: string;
  icon: React.ComponentType<{ className?: string }>;
  relatedTool?: ToolId;
}

interface LiveLogEntry {
  id: string;
  level: 'info' | 'ok' | 'warn' | 'alert';
  timestamp: string;
  message: string;
}

const VULN_CHECK_CATALOG: CheckMeta[] = [
  { id: 'sqli', label: 'SQL Injection', owaspRef: 'OWASP A03 · CWE-89', icon: Database },
  { id: 'xss-reflected', label: 'Cross-Site Scripting Refletido (XSS Refletido)', owaspRef: 'OWASP A03 · CWE-79', icon: Code2 },
  { id: 'csrf', label: 'Cross-Site Request Forgery (CSRF)', owaspRef: 'OWASP A01 · CWE-352', icon: Repeat },
  { id: 'insecure-upload', label: 'Execução Remota de Código por meio de Upload Inseguro de Arquivo', owaspRef: 'OWASP A04 · CWE-434', icon: FileWarning },
  { id: 'brute-force', label: 'Falta de proteção contra Força Bruta', owaspRef: 'OWASP A07 · CWE-307', icon: ShieldAlert },
  { id: 'weak-password-policy', label: 'Política Fraca de Senha', owaspRef: 'OWASP A07 · CWE-521', icon: KeyRound, relatedTool: 'password' },
  { id: 'directory-listing', label: 'Exposição de Informações por meio da Listagem de Diretórios', owaspRef: 'OWASP A05 · CWE-548', icon: FolderSearch, relatedTool: 'web' },
  { id: 'missing-ssl', label: 'Ausência de SSL/TLS', owaspRef: 'OWASP A02 · CWE-319', icon: Lock, relatedTool: 'ssl' },
  { id: 'server-version', label: 'Server Discloses Software Version', owaspRef: 'OWASP A05 · CWE-200', icon: Server },
  { id: 'robots-exposure', label: 'Informações expostas no Robots.txt', owaspRef: 'OWASP A05 · WSTG-INFO-03', icon: Bot },
  { id: 'sensitive-files', label: 'Exposição de Ficheiros Sensíveis, Backups & Segredos', owaspRef: 'OWASP A01/A05 · CWE-538', icon: FileText },
  { id: 'api-debug-exposure', label: 'Exposição de APIs, Swagger, GraphQL & Debug', owaspRef: 'OWASP API9 / A05 · CWE-215', icon: Braces },
  { id: 'cors-http-methods', label: 'CORS Inseguro, Métodos HTTP & Clickjacking', owaspRef: 'OWASP A01/A05 · CWE-942', icon: Shield },
  { id: 'open-redirect', label: 'Redirecionamento Aberto (Open Redirect)', owaspRef: 'OWASP A01 · CWE-601', icon: ExternalLink },
  { id: 'ssrf-xxe-surface', label: 'Superfície SSRF, Path Traversal & XML/XXE', owaspRef: 'OWASP A10/A01 · CWE-918', icon: Network },
  { id: 'security-headers-csp', label: 'Cabeçalhos de Segurança, CSP & Subresource Integrity', owaspRef: 'OWASP A05/A08 · CWE-693', icon: SlidersHorizontal },
  { id: 'cve-2026-109618', label: 'PHP2Shell — CVE-2026-109618 (Falha OOM & Memória)', owaspRef: 'CVE-2026-109618 · CVSS 9.2', icon: Cpu },
  { id: 'cve-2026-109619', label: 'PHP2Shell — CVE-2026-109619 (Use-After-Free Global)', owaspRef: 'CVE-2026-109619 · CVSS 9.2', icon: Cpu },
];

const ATTACKER_IMPACT_FALLBACK: Record<VulnCheckId, string> = {
  sqli: 'Um hacker pode manipular campos ou endereços para ler, copiar, alterar ou apagar dados da base de dados (como contas, e-mails e senhas) ou entrar como administrador sem saber a palavra-passe.',
  'xss-reflected': 'Um hacker pode enviar um link adulterado a um utilizador; quando a vítima abre a página, código malicioso corre no navegador dela para roubar a sessão autenticada ou agir em seu nome.',
  csrf: 'Um hacker pode atrair alguém com sessão iniciada para uma página falsa que envia pedidos invisíveis ao site, alterando definições, senhas ou dados da conta sem a vítima perceber.',
  'insecure-upload': 'Um hacker pode enviar um ficheiro malicioso disfarçado (por exemplo, uma imagem que contém código) e fazê-lo executar no servidor, podendo assumir o controlo total do sistema.',
  'brute-force': 'Um hacker pode usar programas automáticos para testar milhares de palavras-passe por minuto na página de login até adivinhar a combinação certa e invadir contas.',
  'weak-password-policy': 'Como o sistema aceita palavras-passe curtas ou envia senhas sem encriptação segura, um hacker consegue adivinhá-las facilmente ou intercetá-las na rede.',
  'directory-listing': 'Qualquer pessoa pode navegar pelas pastas internas do site como se fossem pastas públicas, descobrindo ficheiros privados, documentos de clientes ou cópias de segurança esquecidas.',
  'missing-ssl': 'Sem encriptação HTTPS válida, alguém na mesma rede Wi-Fi ou no caminho da ligação consegue espiar palavras-passe e dados enviados pelos utilizadores, ou modificar a página em trânsito.',
  'server-version': 'Ao revelar exatamente qual o software e versão que o servidor utiliza, o hacker poupa tempo e procura diretamente falhas conhecidas dessa versão específica na internet.',
  'robots-exposure': 'Um hacker lê o robots.txt como um mapa para encontrar rapidamente painéis administrativos, pastas internas ou áreas privadas que deveriam estar protegidas.',
  'sensitive-files': 'Se ficheiros como .env, .git, backups SQL ou chaves de API estiverem acessíveis, o hacker pode descarregar diretamente senhas da base de dados, tokens de pagamento e o código-fonte do site.',
  'api-debug-exposure': 'Páginas de debug ou documentação aberta revelam todas as rotas internas, parâmetros e erros detalhados, dando ao invasor pistas exatas para explorar a aplicação.',
  'cors-http-methods': 'Um hacker pode criar um site externo que lê silenciosamente os dados privados de um utilizador autenticado, ou sobrepor botões invisíveis para fazê-lo clicar sem querer (Clickjacking).',
  'open-redirect': 'Um hacker pode usar o endereço verdadeiro e confiável do site para encaminhar vítimas automaticamente para uma página falsa (phishing) e roubar credenciais.',
  'ssrf-xxe-surface': 'Um hacker pode enganar o servidor para fazê-lo abrir ficheiros internos secretos do próprio computador do servidor ou aceder a serviços privados internos.',
  'security-headers-csp': 'Sem estas barreiras de proteção no navegador, se houver qualquer brecha ou script externo comprometido, o hacker consegue injetar código na página ou roubar dados digitados.',
  'cve-2026-109618': 'Em servidores PHP vulneráveis, um hacker pode provocar uma falha de memória durante um pedido web para vazar dados internos (incluindo sessões de utilizadores como PHPSESSID) ou assumir o controlo remoto do servidor sem ter conta.',
  'cve-2026-109619': 'Um hacker pode explorar memória antiga não limpa entre pedidos no mesmo servidor PHP para ler dados residuais de outras pessoas ou executar código malicioso remotamente sem palavra-passe.',
};

export const VulnAuditView: React.FC<VulnAuditViewProps> = ({ onRecordAnalysis, onNavigate }) => {
  const [url, setUrl] = useState('');
  const [scanProfile, setScanProfile] = useState<'professional' | 'quick'>('professional');
  const [selectedChecks, setSelectedChecks] = useState<VulnCheckId[]>(() =>
    VULN_CHECK_CATALOG.map((c) => c.id)
  );
  const [authorized, setAuthorized] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Real-time streaming state
  const [progress, setProgress] = useState(0);
  const [phaseMessage, setPhaseMessage] = useState('');
  const [activeCheckId, setActiveCheckId] = useState<VulnCheckId | null>(null);
  const [liveChecks, setLiveChecks] = useState<VulnCheckResult[]>([]);
  const [liveLogs, setLiveLogs] = useState<LiveLogEntry[]>([]);
  const [liveTargetMeta, setLiveTargetMeta] = useState<{
    finalUrl: string;
    resolvedIp: string;
    statusCode: number;
  } | null>(null);
  const [liveCoverage, setLiveCoverage] = useState<VulnAuditResponse['coverage'] | null>(null);
  const [liveInventory, setLiveInventory] = useState<VulnAuditResponse['surfaceInventory'] | null>(null);
  const [elapsedMs, setElapsedMs] = useState(0);
  const [runCheckIds, setRunCheckIds] = useState<VulnCheckId[]>([]);

  const [result, setResult] = useState<VulnAuditResponse | null>(null);
  const [resultTab, setResultTab] = useState<'vectors' | 'surface'>('vectors');
  const [statusFilter, setStatusFilter] = useState<'all' | 'vulnerable' | 'warning' | 'protected'>('all');
  const [showAttackerImpact, setShowAttackerImpact] = useState(false);

  const abortRef = useRef<AbortController | null>(null);
  const logsEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!loading) return;
    const startedAt = Date.now();
    const timer = window.setInterval(() => {
      setElapsedMs(Date.now() - startedAt);
    }, 100);
    return () => window.clearInterval(timer);
  }, [loading]);

  useEffect(() => {
    if (logsEndRef.current) {
      logsEndRef.current.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
  }, [liveLogs]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const toggleCheck = (id: VulnCheckId) => {
    setSelectedChecks((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const toggleAllChecks = () => {
    if (selectedChecks.length === VULN_CHECK_CATALOG.length) {
      setSelectedChecks([]);
    } else {
      setSelectedChecks(VULN_CHECK_CATALOG.map((c) => c.id));
    }
  };

  const cancelAudit = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    setLoading(false);
    setActiveCheckId(null);
    setPhaseMessage('Varredura interrompida pelo operador.');
    setLiveLogs((prev) => [
      ...prev.slice(-79),
      {
        id: crypto.randomUUID(),
        level: 'warn',
        timestamp: new Date().toLocaleTimeString('pt-PT', { hour12: false }),
        message: 'Varredura em tempo real cancelada pelo utilizador.',
      },
    ]);
  };

  const runAudit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim() || selectedChecks.length === 0 || !authorized || loading) return;

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setLoading(true);
    setError(null);
    setResult(null);
    setProgress(2);
    setPhaseMessage('A iniciar ligação e validação de alvo...');
    setActiveCheckId(null);
    setLiveChecks([]);
    setLiveLogs([]);
    setLiveTargetMeta(null);
    setLiveCoverage(null);
    setLiveInventory(null);
    setElapsedMs(0);
    setRunCheckIds([...selectedChecks]);
    setResultTab('vectors');
    setStatusFilter('all');

    let finalResponse: VulnAuditResponse | null = null;

    try {
      const res = await fetch('/api/vuln-audit/stream', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          url: url.trim(),
          scanProfile,
          selectedChecks,
          authorized,
        }),
      });

      if (!res.ok) {
        const errPayload = (await res.json().catch(() => ({}))) as { error?: string };
        throw new Error(errPayload.error || 'Erro ao iniciar auditoria em tempo real.');
      }

      if (!res.body) {
        throw new Error('O servidor não devolveu fluxo de eventos em tempo real.');
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      const handleEvent = (ev: VulnAuditStreamEvent) => {
        if (ev.type === 'init') {
          setLiveTargetMeta({
            finalUrl: ev.finalUrl,
            resolvedIp: ev.resolvedIp,
            statusCode: ev.statusCode,
          });
        } else if (ev.type === 'phase') {
          setPhaseMessage(ev.message);
          setProgress(ev.progress);
        } else if (ev.type === 'log') {
          setLiveLogs((prev) => [
            ...prev.slice(-79),
            {
              id: crypto.randomUUID(),
              level: ev.level,
              timestamp: ev.timestamp,
              message: ev.message,
            },
          ]);
        } else if (ev.type === 'surface') {
          setLiveCoverage(ev.coverage);
          setLiveInventory(ev.surfaceInventory);
        } else if (ev.type === 'check-start') {
          setActiveCheckId(ev.id);
          setPhaseMessage(`A testar [${ev.index}/${ev.total}]: ${ev.title}`);
        } else if (ev.type === 'check-result') {
          setActiveCheckId((curr) => (curr === ev.check.id ? null : curr));
          setProgress(ev.progress);
          setLiveChecks((prev) => {
            const exists = prev.some((p) => p.id === ev.check.id);
            return exists ? prev.map((p) => (p.id === ev.check.id ? ev.check : p)) : [...prev, ev.check];
          });
        } else if (ev.type === 'complete') {
          finalResponse = ev.result;
          setResult(ev.result);
          setLiveChecks(ev.result.checks);
          setLiveCoverage(ev.result.coverage);
          setLiveInventory(ev.result.surfaceInventory);
          setProgress(100);
          setActiveCheckId(null);
          setPhaseMessage(`Varredura concluída · Nota ${ev.result.grade} (${ev.result.score}%)`);
        } else if (ev.type === 'error') {
          throw new Error(ev.error);
        }
      };

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() ?? '';
        for (const rawLine of lines) {
          const line = rawLine.trim();
          if (!line) continue;
          const parsed = JSON.parse(line) as VulnAuditStreamEvent;
          handleEvent(parsed);
        }
      }

      if (buffer.trim()) {
        const parsed = JSON.parse(buffer.trim()) as VulnAuditStreamEvent;
        handleEvent(parsed);
      }

      if (finalResponse) {
        const completed: VulnAuditResponse = finalResponse;
        const findings: FindingItem[] = completed.checks
          .filter((c) => c.status === 'vulnerable' || c.status === 'warning')
          .map((c) => {
            const impact = c.attackerImpact || ATTACKER_IMPACT_FALLBACK[c.id];
            return {
              title: `${c.title} (${c.owaspRef})`,
              severity: c.severity,
              detail: `${c.summary}${impact ? ` | O que um invasor pode fazer: ${impact}` : ''}${c.evidences.length ? ` — ${c.evidences[0]}` : ''}`,
              recommendation: c.recommendation,
            };
          });

        onRecordAnalysis({
          id: crypto.randomUUID(),
          toolId: 'vuln-audit',
          toolName: `Auditoria OWASP (${VULN_CHECK_CATALOG.length} Vetores)`,
          target: completed.finalUrl,
          timestamp: new Date().toISOString(),
          durationMs: completed.durationMs,
          status: completed.vulnerableCount > 0 ? 'warning' : 'completed',
          score: completed.score,
          targetsCount: completed.coverage?.pagesCrawled || 1,
          findingsCount: findings.length,
          summary: `Nota ${completed.grade} (${completed.score}%) · ${completed.coverage?.pagesCrawled ?? 1} págs · ${completed.vulnerableCount} vulneráveis · ${completed.warningCount} atenção`,
          findings,
          rawData: {
            origin: completed.origin,
            scanProfile: completed.scanProfile,
            coverage: completed.coverage,
            checks: completed.checks.map((c) => ({
              id: c.id,
              title: c.title,
              status: c.status,
              severity: c.severity,
            })),
          },
        });
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        return;
      }
      setError(err instanceof Error ? err.message : 'Erro na auditoria em tempo real.');
      setActiveCheckId(null);
    } finally {
      abortRef.current = null;
      setLoading(false);
    }
  };

  const exportMarkdownReport = () => {
    if (!result) return;
    const lines = [
      `# Relatório Técnico de Auditoria OWASP — ${result.finalUrl}`,
      '',
      `- **Alvo:** ${result.finalUrl} (${result.resolvedIp})`,
      `- **Perfil:** ${result.scanProfile === 'professional' ? 'Varredura Completa e Profissional' : 'Verificação Rápida'}`,
      `- **Classificação:** ${result.grade} (${result.score}%)`,
      `- **Cobertura:** ${result.coverage.pagesCrawled} páginas rastreadas · ${result.coverage.endpointsProbed} pedidos · ${result.coverage.formsAudited} formulários · ${result.coverage.paramsTested} parâmetros testados · ${result.coverage.dirsProbed} diretórios`,
      `- **Duração:** ${result.durationMs} ms`,
      '',
      `## Matriz dos ${result.checks.length} Vetores`,
      '',
      ...result.checks.flatMap((c, idx) => {
        const impact = c.attackerImpact || ATTACKER_IMPACT_FALLBACK[c.id];
        return [
          `### ${idx + 1}. ${c.title} [${c.status.toUpperCase()} · ${c.severity.toUpperCase()}]`,
          `- **Referência:** ${c.owaspRef}${c.cvssHint ? ` (${c.cvssHint})` : ''}`,
          `- **Resumo:** ${c.summary}`,
          ...(showAttackerImpact && impact && (c.status === 'vulnerable' || c.status === 'warning')
            ? [`- **O que um invasor pode fazer:** ${impact}`]
            : []),
          ...(c.evidences.length ? ['- **Evidências:**', ...c.evidences.map((ev) => `  - ${ev}`)] : []),
          ...(c.affectedLocations?.length ? [`- **Locais Afetados:** ${c.affectedLocations.join(', ')}`] : []),
          `- **Remediação:** ${c.recommendation}`,
          '',
        ];
      }),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' });
    const dlUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = dlUrl;
    a.download = `owasp-audit-${new URL(result.finalUrl).hostname}-${new Date().toISOString().slice(0, 10)}.md`;
    a.click();
    URL.revokeObjectURL(dlUrl);
  };

  // Compute live KPI counts while streaming or after completion
  const activeChecksList = result?.checks || liveChecks;
  const vulnCount = result ? result.vulnerableCount : activeChecksList.filter((c) => c.status === 'vulnerable').length;
  const warnCount = result ? result.warningCount : activeChecksList.filter((c) => c.status === 'warning').length;
  const protCount = result ? result.protectedCount : activeChecksList.filter((c) => c.status === 'protected' || c.status === 'info').length;

  let livePenalty = 0;
  for (const c of activeChecksList) {
    if (c.status === 'vulnerable') livePenalty += c.severity === 'critical' ? 22 : c.severity === 'high' ? 16 : 10;
    else if (c.status === 'warning') livePenalty += c.severity === 'medium' ? 6 : 3;
  }
  const displayScore = result ? result.score : Math.max(0, Math.min(100, 100 - livePenalty));
  const displayGrade = result
    ? result.grade
    : displayScore >= 90
      ? 'A+'
      : displayScore >= 78
        ? 'A'
        : displayScore >= 62
          ? 'B'
          : displayScore >= 45
            ? 'C'
            : displayScore >= 25
              ? 'D'
              : 'F';

  const filteredChecks = activeChecksList.filter((c) => {
    if (statusFilter === 'all') return true;
    if (statusFilter === 'vulnerable') return c.status === 'vulnerable';
    if (statusFilter === 'warning') return c.status === 'warning';
    return c.status === 'protected' || c.status === 'info';
  });

  const pendingCheckMetas = loading
    ? runCheckIds
        .filter((id) => !activeChecksList.some((c) => c.id === id))
        .map((id) => VULN_CHECK_CATALOG.find((m) => m.id === id))
        .filter((m): m is CheckMeta => Boolean(m))
    : [];

  const showWorkspace = loading || Boolean(result) || liveChecks.length > 0 || liveLogs.length > 0;
  const currentCoverage = result?.coverage || liveCoverage;
  const currentInventory = result?.surfaceInventory || liveInventory;

  const severityBadge = (check: VulnCheckResult) => {
    if (check.status === 'protected' || check.status === 'info') {
      return { label: 'Protegido', cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-700/50' };
    }
    if (check.severity === 'critical') return { label: 'Crítico', cls: 'bg-red-500/20 text-red-300 border-red-700/60' };
    if (check.severity === 'high') return { label: 'Alto', cls: 'bg-orange-500/20 text-orange-300 border-orange-700/60' };
    if (check.severity === 'medium') return { label: 'Médio', cls: 'bg-amber-500/20 text-amber-300 border-amber-700/60' };
    return { label: 'Baixo', cls: 'bg-sky-500/20 text-sky-300 border-sky-700/60' };
  };

  return (
    <div className="space-y-5">
      {/* Control Panel */}
      <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
            <div>
              <h1 className="text-lg font-semibold text-white">
                Auditoria Completa de Vulnerabilidades Web (OWASP · {VULN_CHECK_CATALOG.length} Vetores)
              </h1>
              <p className="text-xs text-zinc-400">
                Testes em tempo real com rastreamento multi-página, calibração Soft-404 e emissão imediata de evidências por vetor.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 self-start sm:self-auto">
            <button
              type="button"
              onClick={() => setShowAttackerImpact((prev) => !prev)}
              className={`px-3 py-1.5 rounded-lg border text-xs transition-colors flex items-center gap-1.5 whitespace-nowrap ${
                showAttackerImpact
                  ? 'bg-amber-500/20 border-amber-500/70 text-amber-200 font-semibold'
                  : 'bg-[#070b09] hover:bg-[#101c15] border-emerald-900/70 text-zinc-300 hover:text-white'
              }`}
              title="Alternar entre vista técnica profissional e explicação simples de como um hacker pode explorar as falhas"
            >
              <BookOpen className="w-3.5 h-3.5 shrink-0" />
              {showAttackerImpact ? 'Explicação Simples: Aplicada (Modo Profissional)' : 'Aplicar: O que o Hacker Pode Fazer'}
            </button>

            <button
              type="button"
              onClick={toggleAllChecks}
              disabled={loading}
              className="px-3 py-1.5 bg-[#070b09] hover:bg-[#101c15] disabled:opacity-40 border border-emerald-900/70 text-xs text-emerald-300 rounded-lg transition-colors whitespace-nowrap"
            >
              {selectedChecks.length === VULN_CHECK_CATALOG.length
                ? `Desmarcar Todos (${VULN_CHECK_CATALOG.length})`
                : `Selecionar Todos (${VULN_CHECK_CATALOG.length})`}
            </button>
          </div>
        </div>

        {/* 18 Selectable Vector Chips */}
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-2">
          {VULN_CHECK_CATALOG.map((item) => {
            const active = selectedChecks.includes(item.id);
            const isTestingNow = loading && activeCheckId === item.id;
            const liveDone = activeChecksList.find((c) => c.id === item.id);
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                disabled={loading}
                onClick={() => toggleCheck(item.id)}
                className={`p-2.5 rounded-lg border text-left transition-colors flex items-start gap-2 ${
                  isTestingNow
                    ? 'bg-emerald-950/60 border-emerald-400 text-white'
                    : active
                      ? 'bg-emerald-950/35 border-emerald-600/60 text-zinc-100'
                      : 'bg-[#070b09] border-emerald-950/50 text-zinc-500 hover:text-zinc-300'
                }`}
              >
                {isTestingNow ? (
                  <Loader2 className="w-4 h-4 text-emerald-400 animate-spin shrink-0 mt-0.5" />
                ) : active ? (
                  <CheckSquare className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                ) : (
                  <Square className="w-4 h-4 text-zinc-600 shrink-0 mt-0.5" />
                )}
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-medium leading-snug flex items-center gap-1.5">
                    <Icon className="w-3.5 h-3.5 text-emerald-400/80 shrink-0" />
                    <span className="line-clamp-2">{item.label}</span>
                  </div>
                  <div className="flex items-center justify-between gap-1 mt-1">
                    <span className="text-[10px] font-mono text-zinc-500">{item.owaspRef}</span>
                    {liveDone && (
                      <span
                        className={`text-[10px] font-mono font-semibold ${
                          liveDone.status === 'vulnerable'
                            ? 'text-red-400'
                            : liveDone.status === 'warning'
                              ? 'text-amber-400'
                              : 'text-emerald-400'
                        }`}
                      >
                        {liveDone.status === 'vulnerable' ? 'VULN' : liveDone.status === 'warning' ? 'ATENÇÃO' : 'OK'}
                      </span>
                    )}
                  </div>
                </div>
              </button>
            );
          })}
        </div>

        {/* Target Input, Profile & Authorization */}
        <form onSubmit={runAudit} className="space-y-3 pt-1">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
            <div className="lg:col-span-6">
              <label className="block text-xs text-zinc-400 mb-1">URL do Alvo Autorizado</label>
              <input
                type="text"
                value={url}
                disabled={loading}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://alvo-autorizado.exemplo"
                className="w-full bg-[#070b09] border border-emerald-950/80 focus:border-emerald-500 disabled:opacity-60 rounded-lg px-3.5 py-2.5 text-sm font-mono text-white placeholder-zinc-500 focus:outline-none"
              />
            </div>
            <div className="lg:col-span-3">
              <label className="block text-xs text-zinc-400 mb-1">Profundidade da Varredura</label>
              <select
                value={scanProfile}
                disabled={loading}
                onChange={(e) => setScanProfile(e.target.value as 'professional' | 'quick')}
                className="w-full bg-[#070b09] border border-emerald-950/80 focus:border-emerald-500 disabled:opacity-60 rounded-lg px-3 py-2.5 text-sm text-white focus:outline-none"
              >
                <option value="professional">Completa &amp; Profissional (Crawl até 14 págs + 24 dirs)</option>
                <option value="quick">Verificação Rápida (Alvo principal)</option>
              </select>
            </div>
            <div className="lg:col-span-3 flex items-end gap-2">
              {loading ? (
                <button
                  type="button"
                  onClick={cancelAudit}
                  className="w-full px-5 py-2.5 bg-red-600/90 hover:bg-red-500 text-white font-semibold text-sm rounded-lg transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
                >
                  <StopIcon className="w-4 h-4 fill-current" />
                  Cancelar ({Math.round(progress)}%)
                </button>
              ) : (
                <button
                  type="submit"
                  disabled={!url.trim() || !authorized || selectedChecks.length === 0}
                  className="w-full px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-black font-semibold text-sm rounded-lg transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
                >
                  <Radio className="w-4 h-4" />
                  Iniciar em Tempo Real ({selectedChecks.length}/{VULN_CHECK_CATALOG.length})
                </button>
              )}
            </div>
          </div>

          <label className="flex items-center gap-2.5 text-xs text-zinc-300 cursor-pointer">
            <input
              type="checkbox"
              checked={authorized}
              disabled={loading}
              onChange={(e) => setAuthorized(e.target.checked)}
              className="rounded border-emerald-700 bg-[#070b09] text-emerald-500 focus:ring-emerald-500"
            />
            Confirmo que possuo autorização explícita para executar esta varredura defensiva e testes em tempo real neste alvo.
          </label>
        </form>

        {error && (
          <div className="p-3 rounded-lg bg-red-950/40 border border-red-800/60 text-sm text-red-300">
            {error}
          </div>
        )}
      </div>

      {/* Real-Time Progress & Live Workspace */}
      {showWorkspace && (
        <div className="space-y-4">
          {/* Live Progress Banner */}
          {(loading || liveLogs.length > 0) && (
            <div className="bg-[#0c120f] border border-emerald-900/70 rounded-xl p-4 space-y-3">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="flex items-center gap-2.5 min-w-0">
                  {loading ? (
                    <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/40 text-[11px] font-mono text-emerald-300 shrink-0">
                      <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                      AO VIVO
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-800/50 text-[11px] font-mono text-emerald-300 shrink-0">
                      CONCLUÍDO
                    </span>
                  )}
                  <span className="text-xs font-medium text-zinc-200 truncate">
                    {phaseMessage || 'Pronto'}
                  </span>
                </div>

                <div className="flex items-center gap-3 text-xs font-mono text-zinc-400 shrink-0 tabular-nums">
                  {liveTargetMeta && (
                    <span className="hidden md:inline text-zinc-500">
                      {liveTargetMeta.resolvedIp} · HTTP {liveTargetMeta.statusCode}
                    </span>
                  )}
                  <span>
                    {activeChecksList.length}/{runCheckIds.length || selectedChecks.length} vetores
                  </span>
                  <span className="flex items-center gap-1 text-emerald-300">
                    <Clock className="w-3.5 h-3.5" />
                    {((result?.durationMs ?? elapsedMs) / 1000).toFixed(1)}s
                  </span>
                </div>
              </div>

              <div className="w-full h-2 bg-[#070b09] border border-emerald-950/70 rounded-full overflow-hidden">
                <div
                  className="h-full bg-emerald-500 transition-all duration-300"
                  style={{ width: `${Math.max(3, Math.min(100, result ? 100 : progress))}%` }}
                />
              </div>

              {/* Compact Real-Time Console Feed */}
              {liveLogs.length > 0 && (
                <div className="bg-[#070b09] border border-emerald-950/70 rounded-lg p-3 max-h-36 overflow-y-auto font-mono text-[11px] space-y-1">
                  {liveLogs.map((entry) => (
                    <div key={entry.id} className="flex items-start gap-2 leading-relaxed">
                      <span className="text-zinc-600 shrink-0">[{entry.timestamp}]</span>
                      <span
                        className={
                          entry.level === 'alert'
                            ? 'text-red-400'
                            : entry.level === 'warn'
                              ? 'text-amber-300'
                              : entry.level === 'ok'
                                ? 'text-emerald-400'
                                : 'text-zinc-300'
                        }
                      >
                        {entry.message}
                      </span>
                    </div>
                  ))}
                  <div ref={logsEndRef} />
                </div>
              )}
            </div>
          )}

          {/* Live Summary KPI Row */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">{result ? 'Classificação' : 'Nota em Tempo Real'}</div>
              <div className="text-2xl font-bold text-emerald-400 tabular-nums mt-0.5">
                {displayGrade} <span className="text-sm text-zinc-400">({displayScore}%)</span>
              </div>
            </div>
            <div className="bg-[#0c120f] border border-red-950/60 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Vulneráveis</div>
              <div className={`text-2xl font-bold tabular-nums mt-0.5 ${vulnCount > 0 ? 'text-red-400' : 'text-zinc-300'}`}>
                {vulnCount}
              </div>
            </div>
            <div className="bg-[#0c120f] border border-amber-950/60 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Requer Atenção</div>
              <div className={`text-2xl font-bold tabular-nums mt-0.5 ${warnCount > 0 ? 'text-amber-400' : 'text-zinc-300'}`}>
                {warnCount}
              </div>
            </div>
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Protegidos</div>
              <div className="text-2xl font-bold text-emerald-400 tabular-nums mt-0.5">
                {protCount}
              </div>
            </div>
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Cobertura do Crawl</div>
              <div className="text-xs font-mono text-zinc-200 mt-1.5">
                {currentCoverage ? `${currentCoverage.pagesCrawled} págs · ${currentCoverage.endpointsProbed} reqs` : 'A mapear...'}
              </div>
              <div className="text-[11px] font-mono text-zinc-500 tabular-nums">
                {currentCoverage ? `${currentCoverage.formsAudited} forms · ${currentCoverage.dirsProbed} dirs` : '—'}
              </div>
            </div>
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Parâmetros &amp; Tempo</div>
              <div className="text-xs font-mono text-zinc-200 mt-1.5">
                {currentCoverage ? `${currentCoverage.paramsTested} testes · ${currentCoverage.cookiesAnalyzed} cookies` : 'Em curso...'}
              </div>
              <div className="text-[11px] font-mono text-zinc-500 tabular-nums">
                {result ? `${result.durationMs} ms · ${result.resolvedIp}` : `${(elapsedMs / 1000).toFixed(1)}s · ${liveTargetMeta?.resolvedIp || '...'}`}
              </div>
            </div>
          </div>

          {/* Navigation & Export Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c120f] border border-emerald-950/70 rounded-xl px-4 py-3">
            <div className="flex items-center gap-1 p-1 bg-[#070b09] border border-emerald-950/70 rounded-lg">
              <button
                type="button"
                onClick={() => setResultTab('vectors')}
                className={`px-3 py-1.5 text-xs rounded-md transition-colors flex items-center gap-1.5 whitespace-nowrap ${
                  resultTab === 'vectors' ? 'bg-emerald-600 text-black font-semibold' : 'text-zinc-400 hover:text-white'
                }`}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                Matriz dos Vetores ({activeChecksList.length}/{runCheckIds.length || activeChecksList.length})
              </button>
              <button
                type="button"
                onClick={() => setResultTab('surface')}
                className={`px-3 py-1.5 text-xs rounded-md transition-colors flex items-center gap-1.5 whitespace-nowrap ${
                  resultTab === 'surface' ? 'bg-emerald-600 text-black font-semibold' : 'text-zinc-400 hover:text-white'
                }`}
              >
                <Layers className="w-3.5 h-3.5" />
                Superfície Mapeada ({currentCoverage?.pagesCrawled ?? 0} págs · {currentCoverage?.formsAudited ?? 0} forms)
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {resultTab === 'vectors' && (
                <div className="flex items-center gap-1 p-1 bg-[#070b09] border border-emerald-950/70 rounded-lg">
                  {(
                    [
                      { id: 'all', label: `Todos (${activeChecksList.length})` },
                      { id: 'vulnerable', label: `Vulneráveis (${vulnCount})` },
                      { id: 'warning', label: `Atenção (${warnCount})` },
                      { id: 'protected', label: `Protegidos (${protCount})` },
                    ] as const
                  ).map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setStatusFilter(tab.id)}
                      className={`px-2.5 py-1 text-xs rounded-md transition-colors whitespace-nowrap ${
                        statusFilter === tab.id ? 'bg-emerald-600 text-black font-semibold' : 'text-zinc-400 hover:text-white'
                      }`}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>
              )}

              {resultTab === 'vectors' && (
                <button
                  type="button"
                  onClick={() => setShowAttackerImpact((prev) => !prev)}
                  className={`px-3 py-1.5 rounded-lg border text-xs transition-colors flex items-center gap-1.5 whitespace-nowrap ${
                    showAttackerImpact
                      ? 'bg-amber-500/20 border-amber-500/70 text-amber-200 font-semibold'
                      : 'bg-[#070b09] hover:bg-[#101c15] border-emerald-900/70 text-zinc-300 hover:text-white'
                  }`}
                >
                  <BookOpen className="w-3.5 h-3.5 shrink-0" />
                  {showAttackerImpact ? 'Modo Profissional' : 'Aplicar: O que o Hacker Pode Fazer'}
                </button>
              )}

              {result && (
                <button
                  type="button"
                  onClick={exportMarkdownReport}
                  className="px-3 py-1.5 bg-white/10 hover:bg-white/15 text-xs text-white rounded-lg flex items-center gap-1.5 whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" />
                  Exportar Relatório (.md)
                </button>
              )}
            </div>
          </div>

          {resultTab === 'vectors' ? (
            <div className="space-y-3">
              {/* Live Pending / Currently Testing Cards while streaming */}
              {statusFilter === 'all' &&
                pendingCheckMetas.map((meta) => {
                  const Icon = meta.icon;
                  const isRunningNow = activeCheckId === meta.id;
                  return (
                    <div
                      key={`pending-${meta.id}`}
                      className={`bg-[#0c120f] border rounded-xl p-4 flex items-center justify-between gap-3 ${
                        isRunningNow ? 'border-emerald-500/80' : 'border-emerald-950/50 opacity-75'
                      }`}
                    >
                      <div className="flex items-center gap-3">
                        {isRunningNow ? (
                          <Loader2 className="w-5 h-5 text-emerald-400 animate-spin shrink-0" />
                        ) : (
                          <Clock className="w-5 h-5 text-zinc-500 shrink-0" />
                        )}
                        <div>
                          <div className="flex flex-wrap items-center gap-2">
                            <Icon className="w-4 h-4 text-emerald-400/80" />
                            <span className="text-sm font-semibold text-white">{meta.label}</span>
                            <span className="text-[11px] font-mono text-zinc-500">{meta.owaspRef}</span>
                          </div>
                          <p className="text-xs text-zinc-400 mt-0.5">
                            {isRunningNow ? 'A executar sondas defensivas em tempo real...' : 'Em fila para execução...'}
                          </p>
                        </div>
                      </div>
                      <span
                        className={`px-2.5 py-1 text-[11px] font-mono rounded-md border shrink-0 ${
                          isRunningNow
                            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-600/50'
                            : 'bg-[#070b09] text-zinc-500 border-emerald-950/70'
                        }`}
                      >
                        {isRunningNow ? 'A Testar...' : 'Pendente'}
                      </span>
                    </div>
                  );
                })}

              {/* Completed Real-Time Result Cards */}
              {filteredChecks.length === 0 && !loading ? (
                <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-6 text-center text-sm text-zinc-500">
                  Nenhum vetor corresponde ao filtro selecionado.
                </div>
              ) : (
                filteredChecks.map((check) => {
                  const meta = VULN_CHECK_CATALOG.find((m) => m.id === check.id);
                  const Icon = meta?.icon || ShieldCheck;
                  const badge = severityBadge(check);
                  return (
                    <div
                      key={check.id}
                      className={`bg-[#0c120f] border rounded-xl p-5 space-y-3 ${
                        check.status === 'vulnerable'
                          ? 'border-red-900/60'
                          : check.status === 'warning'
                            ? 'border-amber-900/50'
                            : 'border-emerald-950/70'
                      }`}
                    >
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                        <div className="flex items-center gap-2.5">
                          {check.status === 'vulnerable' ? (
                            <ShieldAlert className="w-5 h-5 text-red-400 shrink-0" />
                          ) : check.status === 'warning' ? (
                            <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0" />
                          ) : (
                            <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
                          )}
                          <div>
                            <div className="flex flex-wrap items-center gap-2">
                              <Icon className="w-4 h-4 text-emerald-400/80" />
                              <h2 className="text-sm font-semibold text-white">{check.title}</h2>
                              <span className="text-[11px] font-mono text-zinc-500">{check.owaspRef}</span>
                              {check.cvssHint && (
                                <span className="text-[11px] font-mono text-amber-400/90">{check.cvssHint}</span>
                              )}
                            </div>
                            <p className="text-xs text-zinc-300 mt-0.5">{check.summary}</p>
                          </div>
                        </div>

                        <div className="flex items-center gap-2 self-start sm:self-center shrink-0">
                          <span className={`px-2.5 py-1 text-[11px] font-semibold rounded-md border ${badge.cls}`}>
                            {badge.label}
                          </span>
                          {meta?.relatedTool && onNavigate && (
                            <button
                              type="button"
                              onClick={() => onNavigate(meta.relatedTool!)}
                              className="px-2.5 py-1 bg-white/5 hover:bg-white/10 border border-emerald-900/60 text-[11px] text-emerald-300 rounded-md flex items-center gap-1 transition-colors"
                            >
                              Aprofundar
                              <ArrowUpRight className="w-3 h-3" />
                            </button>
                          )}
                        </div>
                      </div>

                      {showAttackerImpact && (check.status === 'vulnerable' || check.status === 'warning') && (
                        <div
                          className={`rounded-lg p-3 border text-xs leading-relaxed ${
                            check.status === 'vulnerable'
                              ? 'bg-red-950/25 border-red-900/50 text-red-100'
                              : 'bg-amber-950/20 border-amber-900/40 text-amber-100'
                          }`}
                        >
                          <div
                            className={`text-[11px] font-semibold uppercase tracking-wider mb-1 ${
                              check.status === 'vulnerable' ? 'text-red-300' : 'text-amber-300'
                            }`}
                          >
                            O que um hacker pode fazer com esta falha (explicação simples)
                          </div>
                          <p className="text-zinc-200">
                            {check.attackerImpact || ATTACKER_IMPACT_FALLBACK[check.id]}
                          </p>
                        </div>
                      )}

                      {check.evidences.length > 0 && (
                        <div className="bg-[#070b09] border border-emerald-950/60 rounded-lg p-3 space-y-1">
                          <div className="text-[11px] font-semibold text-zinc-400 uppercase tracking-wider">
                            Evidências Técnicas
                          </div>
                          <ul className="text-xs font-mono text-zinc-300 space-y-1">
                            {check.evidences.map((ev, idx) => (
                              <li key={idx} className="break-all">
                                • {ev}
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {check.affectedLocations && check.affectedLocations.length > 0 && (
                        <div className="flex flex-wrap gap-1.5 items-center text-[11px] font-mono">
                          <span className="text-zinc-500">Locais:</span>
                          {check.affectedLocations.map((loc, i) => (
                            <span key={i} className="px-2 py-0.5 bg-[#080d0a] border border-emerald-950/60 rounded text-zinc-300 break-all">
                              {loc}
                            </span>
                          ))}
                        </div>
                      )}

                      <div className="text-xs text-zinc-400">
                        <span className="font-semibold text-emerald-400">Remediação Defensiva:</span>{' '}
                        {check.recommendation}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {/* Crawled Pages */}
              <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
                <div className="flex items-center gap-2">
                  <Globe className="w-4 h-4 text-emerald-400" />
                  <h2 className="text-sm font-semibold text-zinc-100">
                    Páginas Rastreadas ({currentCoverage?.crawledUrls.length ?? 0})
                  </h2>
                </div>
                {!currentCoverage || currentCoverage.crawledUrls.length === 0 ? (
                  <p className="text-xs text-zinc-500">A aguardar descoberta da superfície...</p>
                ) : (
                  <ul className="space-y-1.5 text-xs font-mono max-h-64 overflow-y-auto">
                    {currentCoverage.crawledUrls.map((cu) => (
                      <li key={cu} className="p-2 bg-[#070b09] border border-emerald-950/50 rounded text-emerald-300 break-all">
                        {cu}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              {/* Cookies & Disclosed Headers */}
              <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-4">
                <div>
                  <h2 className="text-sm font-semibold text-zinc-100 mb-2">
                    Matriz de Cookies ({currentInventory?.cookies.length ?? 0})
                  </h2>
                  {!currentInventory || currentInventory.cookies.length === 0 ? (
                    <p className="text-xs text-zinc-500">Nenhum cookie Set-Cookie emitido nas páginas rastreadas.</p>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-xs text-left font-mono">
                        <thead className="text-zinc-500 border-b border-emerald-950/60">
                          <tr>
                            <th className="py-1.5 pr-3">Cookie</th>
                            <th className="py-1.5 pr-3">HttpOnly</th>
                            <th className="py-1.5 pr-3">Secure</th>
                            <th className="py-1.5">SameSite</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-emerald-950/40">
                          {currentInventory.cookies.map((c) => (
                            <tr key={c.name}>
                              <td className="py-1.5 pr-3 text-zinc-200">{c.name}</td>
                              <td className={`py-1.5 pr-3 ${c.httpOnly ? 'text-emerald-400' : 'text-amber-400'}`}>
                                {c.httpOnly ? 'Sim' : 'Não'}
                              </td>
                              <td className={`py-1.5 pr-3 ${c.secure ? 'text-emerald-400' : 'text-amber-400'}`}>
                                {c.secure ? 'Sim' : 'Não'}
                              </td>
                              <td className="py-1.5 text-zinc-300">{c.sameSite || 'Ausente'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                <div className="pt-3 border-t border-emerald-950/50">
                  <h2 className="text-sm font-semibold text-zinc-100 mb-2">
                    Cabeçalhos Tecnológicos Observados ({currentInventory?.disclosedHeaders.length ?? 0})
                  </h2>
                  {!currentInventory || currentInventory.disclosedHeaders.length === 0 ? (
                    <p className="text-xs text-zinc-500">Nenhum cabeçalho de servidor/tecnologia exposto.</p>
                  ) : (
                    <div className="space-y-1 text-xs font-mono">
                      {currentInventory.disclosedHeaders.map((dh, i) => (
                        <div key={i} className="flex items-center justify-between gap-2 bg-[#070b09] px-2.5 py-1.5 rounded">
                          <span className="text-emerald-400">{dh.header}</span>
                          <span className="text-zinc-300 truncate">{dh.value}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {/* Forms Inventory */}
              <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 lg:col-span-2">
                <h2 className="text-sm font-semibold text-zinc-100 mb-3">
                  Inventário de Formulários Auditados ({currentInventory?.forms.length ?? 0})
                </h2>
                {!currentInventory || currentInventory.forms.length === 0 ? (
                  <p className="text-xs text-zinc-500">Nenhum formulário HTML detetado nas páginas rastreadas.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-xs text-left font-mono">
                      <thead className="text-zinc-500 border-b border-emerald-950/60">
                        <tr>
                          <th className="py-2 pr-3">Página</th>
                          <th className="py-2 pr-3">Método</th>
                          <th className="py-2 pr-3">Action</th>
                          <th className="py-2 pr-3">Anti-CSRF</th>
                          <th className="py-2 pr-3">Tipo</th>
                          <th className="py-2">Campos</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-emerald-950/40">
                        {currentInventory.forms.map((f, idx) => (
                          <tr key={idx}>
                            <td className="py-2 pr-3 text-zinc-300 max-w-[200px] truncate">{new URL(f.pageUrl).pathname}</td>
                            <td className="py-2 pr-3 text-emerald-400 font-semibold">{f.method}</td>
                            <td className="py-2 pr-3 text-zinc-300 max-w-[180px] truncate">{f.action}</td>
                            <td className={`py-2 pr-3 ${f.hasCsrf || f.method === 'GET' ? 'text-emerald-400' : 'text-red-400'}`}>
                              {f.method === 'GET' ? 'N/A (GET)' : f.hasCsrf ? 'Token OK' : 'Ausente'}
                            </td>
                            <td className="py-2 pr-3 text-zinc-400">
                              {f.hasFile ? 'Upload' : f.hasPassword ? 'Auth/Senha' : 'Padrão'}
                            </td>
                            <td className="py-2 text-zinc-400 max-w-[240px] truncate">{f.inputs.join(', ') || '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

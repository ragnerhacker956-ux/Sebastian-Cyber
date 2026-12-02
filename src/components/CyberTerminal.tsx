import React, { useState, useRef, useEffect } from 'react';
import { Terminal, Trash2, Download, Play } from 'lucide-react';
import type {
  AnalysisRecord,
  OsintResponse,
  PersonOsintResponse,
  SslAnalyzeResponse,
  WebScanResponse,
  DirScanResponse,
  ServiceCheckResponse,
  VulnAuditResponse,
} from '../types/cyber';

interface TerminalLine {
  id: string;
  kind: 'cmd' | 'out' | 'ok' | 'err' | 'muted';
  text: string;
}

interface CyberTerminalProps {
  compact?: boolean;
  operatorName: string;
  history: AnalysisRecord[];
  onRecordAnalysis: (record: AnalysisRecord) => void;
  onExpandTerminal?: () => void;
}

const HELP_TEXT = [
  'Comandos reais Kali-equivalentes disponíveis (sem dados simulados):',
  '  sherlock <username>        Procura perfis públicos em 23 plataformas + redes mundiais + fotos',
  '  person <nome_ou_email>     OSINT global (Facebook/Instagram/TikTok/X/LinkedIn), Gmail e OpenPGP',
  '  subdomains <dominio>       Enumera subdomínios reais (CertSpotter + HackerTarget + URLScan)',
  '  dns <dominio>              Consulta registos A, AAAA, MX, NS, TXT',
  '  rdap <dominio|ip>          Consulta RDAP/WHOIS e geolocalização pública',
  '  whatweb <url>              Identifica stack tecnológica + cabeçalhos OWASP',
  '  dirs <url> [perfil]        Busca profunda de diretórios (deep|all|standard|backups|dev)',
  '  owasp <url>                Auditoria não destrutiva dos 18 vetores OWASP + PHP2Shell CVEs',
  '  tls <host> [porta]         Inspeciona certificado SSL/TLS (SSLscan)',
  '  ports <host> [p1,p2,...]   Verifica serviços TCP públicos autorizados',
  '  ai [pergunta]              Analisa colheita recente com IA PTES/OWASP (defensivo/educacional)',
  '  hash <sha256|sha1|sha512> <texto>  Calcula digest criptográfico real',
  '  history                    Lista as últimas análises reais registadas',
  '  clear                      Limpa o ecrã do terminal',
];

export const CyberTerminal: React.FC<CyberTerminalProps> = ({
  compact = false,
  operatorName,
  history,
  onRecordAnalysis,
  onExpandTerminal,
}) => {
  const [lines, setLines] = useState<TerminalLine[]>([
    {
      id: 'init-1',
      kind: 'muted',
      text: 'Consola Real Sebastian Cyber Tools · Escreva "help" para listar os comandos Kali/OSINT reais.',
    },
  ]);
  const [input, setInput] = useState('');
  const [cmdHistory, setCmdHistory] = useState<string[]>([]);
  const [histIndex, setHistIndex] = useState(-1);
  const [running, setRunning] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [lines]);

  const appendLines = (newLines: Array<Omit<TerminalLine, 'id'>>) => {
    setLines((prev) => [
      ...prev,
      ...newLines.map((l, idx) => ({ ...l, id: `${Date.now()}-${idx}-${Math.random()}` })),
    ]);
  };

  const runCommand = async (rawCmd: string) => {
    const trimmed = rawCmd.trim();
    if (!trimmed || running) return;

    setCmdHistory((prev) => [trimmed, ...prev.slice(0, 30)]);
    setHistIndex(-1);
    setInput('');
    appendLines([{ kind: 'cmd', text: `${operatorName}@kali-sebastian:~$ ${trimmed}` }]);

    const parts = trimmed.split(/\s+/);
    const cmd = parts[0].toLowerCase();
    const arg1 = parts[1];
    const arg2 = parts.slice(2).join(' ');
    const fullArg = parts.slice(1).join(' ');

    if (cmd === 'clear') {
      setLines([]);
      return;
    }

    if (cmd === 'help') {
      appendLines(HELP_TEXT.map((t) => ({ kind: 'out' as const, text: t })));
      return;
    }

    if (cmd === 'history') {
      if (history.length === 0) {
        appendLines([{ kind: 'muted', text: 'Nenhuma análise executada nesta sessão ainda.' }]);
      } else {
        appendLines(
          history.slice(0, 10).map((h) => ({
            kind: 'out' as const,
            text: `[${new Date(h.timestamp).toLocaleTimeString('pt-PT')}] ${h.toolName} · ${h.target} · ${h.summary}`,
          }))
        );
      }
      return;
    }

    if (cmd === 'hash') {
      const alg = (arg1 || '').toLowerCase();
      const textToHash = arg2;
      if (!['sha256', 'sha1', 'sha512'].includes(alg) || !textToHash) {
        appendLines([{ kind: 'err', text: 'Uso: hash <sha256|sha1|sha512> <texto>' }]);
        return;
      }
      const webAlg = alg === 'sha256' ? 'SHA-256' : alg === 'sha1' ? 'SHA-1' : 'SHA-512';
      const digest = await crypto.subtle.digest(webAlg, new TextEncoder().encode(textToHash));
      const hex = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
      appendLines([{ kind: 'ok', text: `${webAlg}: ${hex}` }]);
      return;
    }

    setRunning(true);
    try {
      if (cmd === 'sherlock' || cmd === 'person') {
        if (!fullArg) throw new Error(`Uso: ${cmd} <username_ou_nome>`);
        const res = await fetch('/api/osint-person', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ query: fullArg }),
        });
        const data = (await res.json()) as PersonOsintResponse & { error?: string };
        if (!res.ok) throw new Error(data.error || 'Erro Sherlock OSINT');

        const found = data.socialProfiles.filter((p) => p.found);
        const globalLinks = data.globalSocialIntel?.discoveredLinks || [];
        const emailsOk = data.emailChecks.filter((e) => e.gravatarFound || e.openPgpFound);
        const out: Array<Omit<TerminalLine, 'id'>> = [
          {
            kind: 'ok',
            text: `Sherlock "${data.query}": ${found.length} perfis diretos · ${globalLinks.length} links web/sociais mundiais · ${data.publicPhotos.length} fotos · ${emailsOk.length} e-mails (${data.durationMs}ms)`,
          },
          ...found.map((f) => ({
            kind: 'out' as const,
            text: `  [+] ${f.platform.padEnd(13)} ${f.url}${f.displayName ? ` (${f.displayName})` : ''}`,
          })),
          ...globalLinks.slice(0, 10).map((g) => ({
            kind: 'ok' as const,
            text: `  [WEB] ${g.platform.padEnd(13)} ${g.url}`,
          })),
          ...emailsOk.map((e) => ({
            kind: 'ok' as const,
            text: `  [EMAIL] ${e.email} · Gravatar:${e.gravatarFound ? 'Sim' : 'Não'} · PGP:${e.openPgpFound ? 'Sim' : 'Não'}`,
          })),
        ];
        appendLines(out);
        onRecordAnalysis({
          id: crypto.randomUUID(),
          toolId: 'osint',
          toolName: 'OSINT Pessoas (Sherlock)',
          target: data.query,
          timestamp: new Date().toISOString(),
          durationMs: data.durationMs,
          status: 'completed',
          targetsCount: data.socialProfiles.length + globalLinks.length,
          findingsCount: found.length + globalLinks.length + data.publicPhotos.length,
          summary: `${found.length} perfis diretos · ${globalLinks.length} links globais via terminal`,
          findings: [
            ...found.map((f) => ({ title: `${f.platform}: ${f.url}`, severity: 'info' as const, detail: f.displayName || '' })),
            ...globalLinks.slice(0, 8).map((g) => ({ title: `${g.platform}: ${g.url}`, severity: 'info' as const, detail: g.title })),
          ],
        });
      } else if (cmd === 'dns' || cmd === 'rdap' || cmd === 'subdomains') {
        if (!arg1) throw new Error(`Uso: ${cmd} <dominio_ou_ip>`);
        const res = await fetch('/api/osint', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ target: arg1 }),
        });
        const data = (await res.json()) as OsintResponse & { error?: string };
        if (!res.ok) throw new Error(data.error || 'Erro na consulta OSINT');

        const crawledCount = data.crawledPages?.length || 0;
        const out: Array<Omit<TerminalLine, 'id'>> = [
          {
            kind: 'ok',
            text: `Alvo: ${data.target} (${data.resolvedIps.map((i) => i.address).join(', ')}) · ${crawledCount} págs varridas · ${data.durationMs}ms`,
          },
        ];
        if (cmd === 'subdomains') {
          if (data.subdomains.length === 0) {
            out.push({ kind: 'muted', text: '  Nenhum subdomínio encontrado em CertSpotter/HackerTarget/URLScan.' });
          } else {
            data.subdomains.slice(0, 25).forEach((s) => out.push({ kind: 'out', text: `  ${s}` }));
          }
        } else if (cmd === 'dns') {
          if (data.dnsRecords.A.length) out.push({ kind: 'out', text: `  A:    ${data.dnsRecords.A.join(', ')}` });
          if (data.dnsRecords.AAAA.length) out.push({ kind: 'out', text: `  AAAA: ${data.dnsRecords.AAAA.join(', ')}` });
          if (data.dnsRecords.NS.length) out.push({ kind: 'out', text: `  NS:   ${data.dnsRecords.NS.join(', ')}` });
          if (data.dnsRecords.MX.length) {
            out.push({
              kind: 'out',
              text: `  MX:   ${data.dnsRecords.MX.map((m) => `${m.priority} ${m.exchange}`).join(', ')}`,
            });
          }
          if (data.dnsRecords.TXT.length) {
            data.dnsRecords.TXT.slice(0, 4).forEach((t) => out.push({ kind: 'out', text: `  TXT:  ${t}` }));
          }
          if (data.siteIntel.socialLinks.length) {
            out.push({
              kind: 'ok',
              text: `  Redes no site: ${data.siteIntel.socialLinks.slice(0, 6).map((s) => `${s.platform}`).join(', ')}`,
            });
          }
        } else {
          out.push({ kind: 'out', text: `  RDAP Nome:      ${data.rdap.name || 'N/D'}` });
          out.push({ kind: 'out', text: `  Registrar:      ${data.rdap.registrar || 'N/D'}` });
          out.push({ kind: 'out', text: `  Registo/Expira: ${data.rdap.created || 'N/D'} -> ${data.rdap.expires || 'N/D'}` });
          if (data.geoIp) {
            out.push({ kind: 'out', text: `  Geo/AS:         ${data.geoIp.country || ''} ${data.geoIp.city || ''} · ${data.geoIp.as || ''}` });
          }
          if (data.bgpInfo?.prefix) {
            const asnsLabel = data.bgpInfo.asns?.length ? ` · AS${data.bgpInfo.asns.join(', AS')}` : '';
            out.push({ kind: 'out', text: `  RIPEstat BGP:   ${data.bgpInfo.prefix}${asnsLabel}` });
          }
        }
        appendLines(out);
        onRecordAnalysis({
          id: crypto.randomUUID(),
          toolId: 'osint',
          toolName: 'OSINT Sites (theHarvester)',
          target: data.target,
          timestamp: new Date().toISOString(),
          durationMs: data.durationMs,
          status: 'completed',
          targetsCount: data.resolvedIps.length + crawledCount,
          findingsCount: data.subdomains.length + data.dnsRecords.A.length + data.siteIntel.socialLinks.length,
          summary: `${data.subdomains.length} subdomínios · ${crawledCount} págs varridas · ${data.resolvedIps[0]?.address || data.target}`,
          findings: [],
        });
      } else if (cmd === 'tls') {
        if (!arg1) throw new Error('Uso: tls <host> [porta]');
        const port = arg2 ? Number(arg2) : 443;
        const res = await fetch('/api/ssl-analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ host: arg1, port }),
        });
        const data = (await res.json()) as SslAnalyzeResponse & { error?: string };
        if (!res.ok) throw new Error(data.error || 'Erro TLS');
        appendLines([
          { kind: 'ok', text: `TLS ${data.host}:${data.port} (${data.resolvedIp}) · Nota ${data.grade} (${data.score}%)` },
          { kind: 'out', text: `  Protocolo: ${data.protocol || 'N/D'} · Cifra: ${data.cipher?.name || 'N/D'}` },
          { kind: 'out', text: `  Emissor:   ${data.certificate.issuer.O || data.certificate.issuer.CN || 'N/D'}` },
          { kind: 'out', text: `  Validade:  ${data.certificate.daysRemaining} dias restantes (${data.certificate.validTo})` },
        ]);
        onRecordAnalysis({
          id: crypto.randomUUID(),
          toolId: 'ssl',
          toolName: 'SSL/TLS Analyzer (SSLscan)',
          target: `${data.host}:${data.port}`,
          timestamp: new Date().toISOString(),
          durationMs: data.durationMs,
          status: data.findings.some((f) => f.severity === 'high' || f.severity === 'critical') ? 'warning' : 'completed',
          score: data.score,
          targetsCount: 1,
          findingsCount: data.findings.length,
          summary: `TLS ${data.protocol} · Nota ${data.grade} (${data.certificate.daysRemaining}d)`,
          findings: data.findings,
        });
      } else if (cmd === 'headers' || cmd === 'whatweb') {
        if (!arg1) throw new Error(`Uso: ${cmd} <url>`);
        const res = await fetch('/api/web-scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: arg1 }),
        });
        const data = (await res.json()) as WebScanResponse & { error?: string };
        if (!res.ok) throw new Error(data.error || 'Erro Web Scan');
        const missing = data.headerAudits.filter((h) => !h.present);
        appendLines([
          { kind: 'ok', text: `HTTP ${data.statusCode} · ${data.finalUrl} · Nota ${data.grade} (${data.score}%)` },
          ...(data.technologies.length
            ? [{ kind: 'ok' as const, text: `  Tecnologias: ${data.technologies.map((t) => t.name).join(', ')}` }]
            : []),
          ...data.headerAudits.map((h) => ({
            kind: (h.present ? 'out' : 'err') as 'out' | 'err',
            text: `  [${h.present ? 'OK' : 'AUSENTE'}] ${h.header}${h.value ? `: ${h.value.slice(0, 60)}` : ''}`,
          })),
        ]);
        onRecordAnalysis({
          id: crypto.randomUUID(),
          toolId: 'web',
          toolName: 'Web Scanner (WhatWeb)',
          target: data.finalUrl,
          timestamp: new Date().toISOString(),
          durationMs: data.durationMs,
          status: missing.length > 3 ? 'warning' : 'completed',
          score: data.score,
          targetsCount: 1,
          findingsCount: missing.length,
          summary: `HTTP ${data.statusCode} · Nota ${data.grade} · ${data.technologies.length} techs`,
          findings: missing.map((m) => ({
            title: `Cabeçalho ausente: ${m.header}`,
            severity: m.status === 'fail' ? 'medium' : 'low',
            detail: m.description,
            recommendation: m.recommendation,
          })),
        });
      } else if (cmd === 'dirs') {
        if (!arg1) throw new Error('Uso: dirs <url> [deep|all|standard|backups|dev]');
        const profile = ['deep', 'all', 'standard', 'backups', 'dev'].includes(arg2.toLowerCase())
          ? arg2.toLowerCase()
          : 'deep';
        const res = await fetch('/api/dir-scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: arg1, profile, maxDepth: profile === 'deep' ? 3 : 1, authorized: true }),
        });
        const data = (await res.json()) as DirScanResponse & { error?: string };
        if (!res.ok) throw new Error(data.error || 'Erro ao auditar diretórios');
        const exposed = data.entries.filter((e) => e.statusGroup === 'exposed');
        const restricted = data.entries.filter((e) => e.statusGroup === 'restricted');
        appendLines([
          {
            kind: 'ok',
            text: `Dir Audit [${data.profile}] ${data.origin} (${data.resolvedIp}) · ${data.exposedCount}/${data.totalChecked} acessíveis · ${data.directoryListingsCount} listagens abertas · ${data.recursiveHitsCount} recursivos (${data.durationMs}ms)`,
          },
          ...(data.soft404Detected
            ? [{ kind: 'muted' as const, text: `  [INFO] Catch-all SPA detetado (HTTP ${data.baselineStatus}) — falsos positivos filtrados.` }]
            : []),
          ...exposed.map((e) => ({
            kind: (e.directoryListing || e.severity === 'critical' || e.severity === 'high' ? 'err' : 'ok') as 'err' | 'ok',
            text: `  [${e.status}] [N${e.depth}:${e.discoveredVia}] ${e.path.padEnd(26)} ${e.directoryListing ? 'LISTAGEM ABERTA' : e.severity.toUpperCase()} · ${e.evidence || ''}`,
          })),
          ...restricted.map((e) => ({
            kind: 'muted' as const,
            text: `  [${e.status}] ${e.path.padEnd(24)} PROTEGIDO`,
          })),
        ]);
        const significant = exposed.filter((e) => e.findingTitle);
        onRecordAnalysis({
          id: crypto.randomUUID(),
          toolId: 'web',
          toolName: 'Web Scanner (Diretórios Expostos)',
          target: data.origin,
          timestamp: new Date().toISOString(),
          durationMs: data.durationMs,
          status: significant.some((s) => s.severity === 'critical' || s.severity === 'high' || s.severity === 'medium') ? 'warning' : 'completed',
          targetsCount: data.totalChecked,
          findingsCount: significant.length,
          summary: `${data.exposedCount}/${data.totalChecked} acessíveis · ${data.directoryListingsCount} listagens abertas`,
          findings: significant.map((s) => ({
            title: s.findingTitle || `Caminho acessível: ${s.path}`,
            severity: s.severity,
            detail: s.evidence || `HTTP ${s.status}`,
            recommendation: s.recommendation || undefined,
          })),
        });
      } else if (cmd === 'owasp' || cmd === 'vulnaudit') {
        if (!arg1) throw new Error(`Uso: ${cmd} <url> [professional|quick]`);
        const profile = arg2.toLowerCase() === 'quick' ? 'quick' : 'professional';
        const res = await fetch('/api/vuln-audit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: arg1, scanProfile: profile, authorized: true }),
        });
        const data = (await res.json()) as VulnAuditResponse & { error?: string };
        if (!res.ok) throw new Error(data.error || 'Erro na auditoria OWASP');
        appendLines([
          {
            kind: 'ok',
            text: `OWASP 10-Point Audit [${data.scanProfile}] ${data.finalUrl} (${data.resolvedIp}) · Nota ${data.grade} (${data.score}%) · ${data.coverage.pagesCrawled} págs · ${data.coverage.endpointsProbed} reqs · ${data.vulnerableCount} vulneráveis (${data.durationMs}ms)`,
          },
          ...data.checks.map((c) => ({
            kind: (c.status === 'vulnerable' ? 'err' : c.status === 'warning' ? 'out' : 'ok') as 'err' | 'out' | 'ok',
            text: `  [${c.status.toUpperCase().padEnd(10)}] ${c.title}: ${c.summary}`,
          })),
        ]);
        const findings = data.checks
          .filter((c) => c.status === 'vulnerable' || c.status === 'warning')
          .map((c) => ({
            title: `${c.title} (${c.owaspRef})`,
            severity: c.severity,
            detail: c.summary,
            recommendation: c.recommendation,
          }));
        onRecordAnalysis({
          id: crypto.randomUUID(),
          toolId: 'vuln-audit',
          toolName: 'Auditoria OWASP (18 Vetores)',
          target: data.finalUrl,
          timestamp: new Date().toISOString(),
          durationMs: data.durationMs,
          status: data.vulnerableCount > 0 ? 'warning' : 'completed',
          score: data.score,
          targetsCount: data.checks.length,
          findingsCount: findings.length,
          summary: `Nota ${data.grade} (${data.score}%) · ${data.vulnerableCount} vulneráveis · ${data.warningCount} atenção`,
          findings,
        });
      } else if (cmd === 'ports') {
        if (!arg1) throw new Error('Uso: ports <host> [80,443,22]');
        const ports = arg2
          ? arg2
              .split(',')
              .map((p) => Number(p.trim()))
              .filter((p) => Number.isInteger(p) && p > 0 && p <= 65535)
          : undefined;
        const res = await fetch('/api/service-check', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ host: arg1, ports, authorized: true }),
        });
        const data = (await res.json()) as ServiceCheckResponse & { error?: string };
        if (!res.ok) throw new Error(data.error || 'Erro na verificação');
        const openPorts = data.results.filter((r) => r.status === 'open');
        appendLines([
          { kind: 'ok', text: `Verificação TCP em ${data.host} (${data.resolvedIp}) · ${openPorts.length}/${data.results.length} abertas (${data.durationMs}ms)` },
          ...data.results.map((r) => ({
            kind: (r.status === 'open' ? 'ok' : 'muted') as 'ok' | 'muted',
            text: `  ${String(r.port).padEnd(6)} ${r.service.padEnd(16)} ${r.status.toUpperCase().padEnd(8)} ${r.latencyMs}ms ${r.banner ? `| ${r.banner}` : ''}`,
          })),
        ]);
        onRecordAnalysis({
          id: crypto.randomUUID(),
          toolId: 'ports',
          toolName: 'Port Scanner (Nmap TCP)',
          target: data.host,
          timestamp: new Date().toISOString(),
          durationMs: data.durationMs,
          status: 'completed',
          targetsCount: 1,
          findingsCount: openPorts.length,
          summary: `${openPorts.length} portas TCP abertas em ${data.host}`,
          findings: openPorts.map((o) => ({
            title: `Serviço ativo na porta ${o.port}/${o.service}`,
            severity: 'info',
            detail: o.banner ? `Banner: ${o.banner}` : `Latência TCP: ${o.latencyMs}ms`,
          })),
        });
      } else if (cmd === 'ai') {
        const recent = history.filter((h) => h.toolId !== 'ai-advisor').slice(0, 8);
        if (recent.length === 0 && !fullArg) {
          throw new Error('Execute primeiro uma análise (ex: whatweb, subdomains, tls) ou escreva: ai <pergunta>');
        }
        const res = await fetch('/api/ai-advisor', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mode: fullArg ? 'ask' : 'post-harvest',
            records: recent,
            question: fullArg || undefined,
          }),
        });
        const data = (await res.json()) as {
          durationMs?: number;
          executiveSummary?: string;
          postHarvestNextSteps?: Array<{ phase: string; action: string; recommendedToolId: string; safeVerificationHint: string }>;
          remediationPlan?: Array<{ priority: string; targetArea: string; hardeningAction: string }>;
          error?: string;
        };
        if (!res.ok) throw new Error(data.error || 'Erro ao consultar Consultor IA');
        const out: Array<Omit<TerminalLine, 'id'>> = [
          { kind: 'ok', text: `Consultor IA Pós-Recolha (${data.durationMs ?? 0}ms): ${data.executiveSummary || ''}` },
          ...(data.postHarvestNextSteps || []).slice(0, 4).map((s) => ({
            kind: 'out' as const,
            text: `  [NEXT ${s.recommendedToolId}] ${s.phase}: ${s.action} -> ${s.safeVerificationHint}`,
          })),
          ...(data.remediationPlan || []).slice(0, 3).map((r) => ({
            kind: 'muted' as const,
            text: `  [DEFESA ${r.priority.toUpperCase()}] ${r.targetArea}: ${r.hardeningAction}`,
          })),
        ];
        appendLines(out);
      } else {
        appendLines([{ kind: 'err', text: `Comando não reconhecido: "${cmd}". Escreva "help" para ajuda.` }]);
      }
    } catch (err) {
      appendLines([{ kind: 'err', text: `Erro: ${err instanceof Error ? err.message : 'Falha na execução'}` }]);
    } finally {
      setRunning(false);
    }
  };

  const exportLog = () => {
    const content = lines.map((l) => l.text).join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sebastian-terminal-${new Date().toISOString().slice(0, 10)}.log`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      void runCommand(input);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (cmdHistory.length > 0) {
        const nextIdx = Math.min(cmdHistory.length - 1, histIndex + 1);
        setHistIndex(nextIdx);
        setInput(cmdHistory[nextIdx]);
      }
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (histIndex > 0) {
        const nextIdx = histIndex - 1;
        setHistIndex(nextIdx);
        setInput(cmdHistory[nextIdx]);
      } else {
        setHistIndex(-1);
        setInput('');
      }
    }
  };

  return (
    <div className="bg-[#0a0f0c] border border-emerald-950/70 rounded-xl flex flex-col overflow-hidden">
      <div className="flex items-center justify-between px-4 py-2.5 bg-[#0e1511] border-b border-emerald-950/60">
        <div className="flex items-center gap-2.5 min-w-0">
          <Terminal className="w-4 h-4 text-emerald-400 shrink-0" />
          <span className="text-sm font-medium text-zinc-100 truncate">
            {compact ? 'Terminal Integrado' : 'Cyber Terminal — Consola Kali/OSINT Real'}
          </span>
        </div>
        <div className="flex items-center gap-1.5 shrink-0">
          {!compact && (
            <button
              type="button"
              onClick={exportLog}
              title="Exportar registo"
              className="px-2.5 py-1 text-xs text-zinc-300 hover:text-white bg-white/[0.04] hover:bg-white/[0.08] rounded-md transition-colors flex items-center gap-1.5 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              Exportar
            </button>
          )}
          <button
            type="button"
            onClick={() => setLines([])}
            title="Limpar terminal"
            className="p-1.5 text-zinc-400 hover:text-zinc-100 rounded-md hover:bg-white/[0.06] transition-colors"
          >
            <Trash2 className="w-3.5 h-3.5" />
          </button>
          {compact && onExpandTerminal && (
            <button
              type="button"
              onClick={onExpandTerminal}
              className="px-2.5 py-1 text-xs text-emerald-400 hover:text-emerald-300 hover:bg-emerald-500/10 rounded-md transition-colors whitespace-nowrap"
            >
              Expandir
            </button>
          )}
        </div>
      </div>

      {!compact && (
        <div className="flex flex-wrap items-center gap-2 px-4 py-2 bg-[#0b120e] border-b border-emerald-950/40 text-xs">
          <span className="text-zinc-400">Comandos Kali:</span>
          {['help', 'sherlock torvalds', 'subdomains github.com', 'whatweb https://example.com', 'dirs https://example.com', 'tls cloudflare.com'].map((ex) => (
            <button
              key={ex}
              type="button"
              onClick={() => void runCommand(ex)}
              className="px-2.5 py-1 rounded bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-300 font-mono transition-colors whitespace-nowrap"
            >
              {ex}
            </button>
          ))}
        </div>
      )}

      <div
        ref={scrollRef}
        className={`p-4 font-mono text-xs leading-relaxed overflow-y-auto space-y-1 ${
          compact ? 'h-48' : 'h-[440px]'
        }`}
      >
        {lines.map((line) => (
          <div
            key={line.id}
            className={
              line.kind === 'cmd'
                ? 'text-emerald-400 font-medium'
                : line.kind === 'ok'
                  ? 'text-emerald-300'
                  : line.kind === 'err'
                    ? 'text-red-400'
                    : line.kind === 'muted'
                      ? 'text-zinc-500'
                      : 'text-zinc-200'
            }
          >
            <span className="whitespace-pre-wrap break-all">{line.text}</span>
          </div>
        ))}
        {running && <div className="text-emerald-400/80">A executar consulta real...</div>}
      </div>

      <div className="flex items-center gap-2 px-4 py-2.5 bg-[#080d0a] border-t border-emerald-950/60">
        <span className="font-mono text-xs text-emerald-400 shrink-0">{operatorName}@kali:~$</span>
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={handleKeyDown}
          disabled={running}
          placeholder='Escreva um comando real (ex: "sherlock torvalds" ou "help")...'
          className="flex-1 bg-transparent font-mono text-xs text-zinc-100 placeholder-zinc-600 focus:outline-none"
        />
        <button
          type="button"
          onClick={() => void runCommand(input)}
          disabled={running || !input.trim()}
          className="px-2.5 py-1 text-xs font-medium bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-black rounded transition-colors flex items-center gap-1 whitespace-nowrap shrink-0"
        >
          <Play className="w-3 h-3" />
          Executar
        </button>
      </div>
    </div>
  );
};

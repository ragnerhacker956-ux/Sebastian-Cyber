import React, { useState, useEffect } from 'react';
import {
  FileText,
  Settings,
  HelpCircle,
  Download,
  Printer,
  Trash2,
  CheckCircle2,
  Save,
  BrainCircuit,
} from 'lucide-react';
import type { AnalysisRecord, AppSettings, ToolId } from '../types/cyber';

// ============================================================================
// 13. Report Center View
// ============================================================================

interface ReportCenterProps {
  history: AnalysisRecord[];
  settings: AppSettings;
  onNavigate?: (tool: ToolId) => void;
}

export const ReportCenterView: React.FC<ReportCenterProps> = ({ history, settings, onNavigate }) => {
  const [selectedIds, setSelectedIds] = useState<string[]>(() => history.map((h) => h.id));
  const [reportTitle, setReportTitle] = useState(
    `Relatório de Avaliação de Segurança — ${settings.courseName}`
  );
  const [execSummary, setExecSummary] = useState(
    'Este relatório compila exclusivamente os resultados reais obtidos durante os testes e auditorias executados no laboratório Sebastian Cyber Tools.'
  );

  const toggleId = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const selectedRecords = history.filter((h) => selectedIds.includes(h.id));

  const buildMarkdown = () => {
    const lines: string[] = [
      `# ${reportTitle}`,
      '',
      `- **Estudante / Operador:** ${settings.studentName} (${settings.operatorName})`,
      `- **Âmbito Autorizado:** ${settings.authorizationScope}`,
      `- **Data de Emissão:** ${new Date().toLocaleString('pt-PT')}`,
      `- **Total de Análises Incluídas:** ${selectedRecords.length}`,
      '',
      '## Sumário Executivo',
      execSummary,
      '',
      '## Resultados Técnicos Reais',
      '',
    ];

    selectedRecords.forEach((rec, i) => {
      lines.push(`### ${i + 1}. ${rec.toolName} — \`${rec.target}\``);
      lines.push(`- **Data/Hora:** ${new Date(rec.timestamp).toLocaleString('pt-PT')}`);
      lines.push(`- **Resumo:** ${rec.summary}`);
      if (typeof rec.score === 'number') {
        lines.push(`- **Pontuação:** ${rec.score}%`);
      }
      if (rec.findings.length > 0) {
        lines.push('- **Descobertas:**');
        rec.findings.forEach((f) => {
          lines.push(`  - **[${f.severity.toUpperCase()}] ${f.title}:** ${f.detail}`);
          if (f.recommendation) lines.push(`    - *Recomendação:* ${f.recommendation}`);
        });
      }
      lines.push('');
    });

    return lines.join('\n');
  };

  const downloadFile = (content: string, filename: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 no-print">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
          <div className="flex items-center gap-2.5">
            <FileText className="w-5 h-5 text-emerald-400" />
            <h1 className="text-lg font-semibold text-white">Report Center — Gerador de Relatórios Reais</h1>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={selectedRecords.length === 0}
              onClick={() =>
                downloadFile(
                  buildMarkdown(),
                  `relatorio-pentest-${new Date().toISOString().slice(0, 10)}.md`,
                  'text/markdown;charset=utf-8'
                )
              }
              className="px-3.5 py-2 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-black text-xs font-semibold rounded-lg flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" />
              Exportar Markdown (.md)
            </button>
            <button
              type="button"
              disabled={selectedRecords.length === 0}
              onClick={() =>
                downloadFile(
                  JSON.stringify({ reportTitle, execSummary, settings, records: selectedRecords }, null, 2),
                  `relatorio-pentest-${new Date().toISOString().slice(0, 10)}.json`,
                  'application/json'
                )
              }
              className="px-3.5 py-2 bg-white/10 hover:bg-white/15 disabled:opacity-40 text-white text-xs font-medium rounded-lg flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" />
              Exportar JSON
            </button>
            <button
              type="button"
              disabled={selectedRecords.length === 0}
              onClick={() => window.print()}
              className="px-3.5 py-2 bg-white/10 hover:bg-white/15 disabled:opacity-40 text-white text-xs font-medium rounded-lg flex items-center gap-1.5"
            >
              <Printer className="w-3.5 h-3.5" />
              Imprimir / Guardar PDF
            </button>
            {onNavigate && (
              <button
                type="button"
                onClick={() => onNavigate('ai-advisor')}
                className="px-3.5 py-2 bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-600/40 text-emerald-300 text-xs font-medium rounded-lg flex items-center gap-1.5"
              >
                <BrainCircuit className="w-3.5 h-3.5" />
                Analisar Pós-Recolha com IA
              </button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="space-y-3">
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Título do Relatório</label>
              <input
                type="text"
                value={reportTitle}
                onChange={(e) => setReportTitle(e.target.value)}
                className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg px-3 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Sumário Executivo</label>
              <textarea
                value={execSummary}
                onChange={(e) => setExecSummary(e.target.value)}
                rows={3}
                className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg px-3 py-2 text-xs text-zinc-200 focus:border-emerald-500 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between mb-1.5">
              <span className="text-xs text-zinc-400">
                Análises Reais Disponíveis ({history.length})
              </span>
              {history.length > 0 && (
                <button
                  type="button"
                  onClick={() =>
                    setSelectedIds(selectedIds.length === history.length ? [] : history.map((h) => h.id))
                  }
                  className="text-xs text-emerald-400 hover:underline"
                >
                  {selectedIds.length === history.length ? 'Desmarcar Todas' : 'Selecionar Todas'}
                </button>
              )}
            </div>
            {history.length === 0 ? (
              <div className="p-4 bg-[#070b09] border border-emerald-950/60 rounded-lg text-xs text-zinc-500">
                Ainda não existem análises executadas. Utilize as ferramentas do menu lateral para gerar evidências reais.
              </div>
            ) : (
              <div className="max-h-40 overflow-y-auto bg-[#070b09] border border-emerald-950/60 rounded-lg divide-y divide-emerald-950/40">
                {history.map((h) => (
                  <label key={h.id} className="flex items-center gap-2.5 p-2.5 text-xs cursor-pointer hover:bg-white/[0.02]">
                    <input
                      type="checkbox"
                      checked={selectedIds.includes(h.id)}
                      onChange={() => toggleId(h.id)}
                      className="rounded border-emerald-700 bg-[#070b09] text-emerald-500"
                    />
                    <span className="font-medium text-zinc-200">{h.toolName}</span>
                    <span className="font-mono text-emerald-300 truncate">{h.target}</span>
                  </label>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Printable Preview */}
      {selectedRecords.length > 0 && (
        <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-6 space-y-5 print:border-none print:bg-white print:text-black">
          <div className="border-b border-emerald-950/60 pb-4 print:border-zinc-300">
            <h2 className="text-xl font-bold text-white print:text-black">{reportTitle}</h2>
            <div className="text-xs text-zinc-400 print:text-zinc-600 mt-1">
              Operador: {settings.studentName} · Emitido em {new Date().toLocaleString('pt-PT')} · Âmbito: {settings.authorizationScope}
            </div>
            <p className="text-sm text-zinc-300 print:text-zinc-800 mt-3">{execSummary}</p>
          </div>

          <div className="space-y-4">
            {selectedRecords.map((rec, idx) => (
              <div key={rec.id} className="p-4 bg-[#080d0a] border border-emerald-950/50 rounded-lg print:bg-zinc-50 print:border-zinc-300">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold text-white print:text-black">
                    {idx + 1}. {rec.toolName} — <span className="font-mono text-emerald-400 print:text-emerald-700">{rec.target}</span>
                  </h3>
                  <span className="text-xs font-mono text-zinc-500 tabular-nums">
                    {new Date(rec.timestamp).toLocaleString('pt-PT')}
                  </span>
                </div>
                <p className="text-xs text-zinc-300 print:text-zinc-700 mt-1">{rec.summary}</p>
                {rec.findings.length > 0 && (
                  <ul className="mt-2.5 space-y-1.5 text-xs">
                    {rec.findings.map((f, fIdx) => (
                      <li key={fIdx} className="text-zinc-300 print:text-zinc-800">
                        <strong className="text-amber-300 print:text-amber-700 uppercase">[{f.severity}]</strong> {f.title}: {f.detail}
                        {f.recommendation && (
                          <div className="text-zinc-400 print:text-zinc-600 ml-3">Recomendação: {f.recommendation}</div>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

// ============================================================================
// 14. Settings View
// ============================================================================

interface SettingsViewProps {
  settings: AppSettings;
  historyCount: number;
  onSaveSettings: (s: AppSettings) => Promise<void>;
  onClearHistory: () => Promise<void>;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  settings,
  historyCount,
  onSaveSettings,
  onClearHistory,
}) => {
  const [form, setForm] = useState<AppSettings>(settings);
  const [savedMsg, setSavedMsg] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);

  useEffect(() => {
    setForm(settings);
  }, [settings]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    await onSaveSettings(form);
    setSavedMsg(true);
    setTimeout(() => setSavedMsg(false), 3000);
  };

  return (
    <div className="space-y-5 max-w-3xl">
      <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
        <div className="flex items-center gap-2.5 mb-4">
          <Settings className="w-5 h-5 text-emerald-400" />
          <h1 className="text-lg font-semibold text-white">Definições do Laboratório</h1>
        </div>

        <form onSubmit={(e) => void handleSave(e)} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Nome do Operador (Terminal/Header)</label>
              <input
                type="text"
                value={form.operatorName}
                onChange={(e) => setForm({ ...form, operatorName: e.target.value })}
                className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg px-3 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Nome Completo / Equipa (Relatórios)</label>
              <input
                type="text"
                value={form.studentName}
                onChange={(e) => setForm({ ...form, studentName: e.target.value })}
                className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg px-3 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Nome do Curso / Projeto</label>
              <input
                type="text"
                value={form.courseName}
                onChange={(e) => setForm({ ...form, courseName: e.target.value })}
                className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg px-3 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Timeout de Rede (ms)</label>
              <input
                type="number"
                min={2000}
                max={20000}
                step={500}
                value={form.requestTimeoutMs}
                onChange={(e) => setForm({ ...form, requestTimeoutMs: Number(e.target.value) })}
                className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg px-3 py-2 text-sm font-mono text-white focus:border-emerald-500 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs text-zinc-400 mb-1">User-Agent das Auditorias HTTP</label>
            <input
              type="text"
              value={form.customUserAgent}
              onChange={(e) => setForm({ ...form, customUserAgent: e.target.value })}
              className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg px-3 py-2 text-xs font-mono text-white focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs text-zinc-400 mb-1">Declaração de Âmbito Autorizado</label>
            <input
              type="text"
              value={form.authorizationScope}
              onChange={(e) => setForm({ ...form, authorizationScope: e.target.value })}
              className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg px-3 py-2 text-xs text-white focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div className="flex items-center gap-3 pt-2">
            <button
              type="submit"
              className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-black text-xs font-semibold rounded-lg flex items-center gap-1.5"
            >
              <Save className="w-3.5 h-3.5" />
              Guardar Definições
            </button>
            {savedMsg && (
              <span className="text-xs text-emerald-400 flex items-center gap-1">
                <CheckCircle2 className="w-3.5 h-3.5" />
                Guardado no servidor.
              </span>
            )}
          </div>
        </form>
      </div>

      <div className="bg-[#0c120f] border border-red-950/60 rounded-xl p-5">
        <h2 className="text-sm font-semibold text-white mb-1">Gestão de Dados Reais ({historyCount} registos)</h2>
        <p className="text-xs text-zinc-400 mb-3">
          Limpa todos os resultados de análises armazenados para iniciar uma nova avaliação do zero.
        </p>

        {!confirmClear ? (
          <button
            type="button"
            disabled={historyCount === 0}
            onClick={() => setConfirmClear(true)}
            className="px-4 py-2 bg-red-950/50 hover:bg-red-900/60 disabled:opacity-40 border border-red-800/60 text-red-300 text-xs font-medium rounded-lg flex items-center gap-1.5"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Limpar Histórico de Análises
          </button>
        ) : (
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={async () => {
                await onClearHistory();
                setConfirmClear(false);
              }}
              className="px-4 py-2 bg-red-600 hover:bg-red-500 text-white text-xs font-semibold rounded-lg"
            >
              Confirmar Limpeza Definitiva
            </button>
            <button
              type="button"
              onClick={() => setConfirmClear(false)}
              className="px-4 py-2 bg-white/10 hover:bg-white/15 text-zinc-200 text-xs rounded-lg"
            >
              Cancelar
            </button>
          </div>
        )}
      </div>
    </div>
  );
};

// ============================================================================
// 15. Help / Documentation View
// ============================================================================

export const HelpView: React.FC = () => {
  return (
    <div className="space-y-5 max-w-4xl">
      <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
        <div className="flex items-center gap-2.5 mb-2">
          <HelpCircle className="w-5 h-5 text-emerald-400" />
          <h1 className="text-lg font-semibold text-white">Guia do Projeto Final — Sebastian Cyber Tools</h1>
        </div>
        <p className="text-sm text-zinc-400">
          Todas as ferramentas deste painel funcionam com dados reais — nenhum resultado, vulnerabilidade, dispositivo ou rede Wi-Fi é inventado ou simulado.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-2">
          <h2 className="text-sm font-semibold text-emerald-400">OSINT Avançado (Surface Web & Kali Equivalentes)</h2>
          <ul className="text-xs text-zinc-300 space-y-1.5 leading-relaxed">
            <li><strong className="text-white">OSINT Sites (theHarvester / Subfinder):</strong> DNS real, subdomínios via CertSpotter, RDAP/WHOIS, e-mails, telefones, redes e fotos publicadas.</li>
            <li><strong className="text-white">OSINT Pessoas (Sherlock / PhoneInfoga):</strong> Procura usernames em 16 plataformas públicas, fotos/avatares (GitHub, Gravatar, Bluesky, Mastodon, Wikimedia), variações Gmail/OpenPGP e análise de números na Web Aberta (sem dark/deep web).</li>
            <li><strong className="text-white">Web Scanner (WhatWeb / OWASP):</strong> Deteção real de tecnologias web, ficheiros padrão e 8 cabeçalhos defensivos OWASP.</li>
            <li><strong className="text-white">SSL/TLS & Port Scanner (SSLscan / Nmap TCP):</strong> Handshake TLS direto e verificação TCP de serviços públicos autorizados.</li>
          </ul>
        </div>

        <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-2">
          <h2 className="text-sm font-semibold text-emerald-400">Forense, Capturas Locais & Auditoria</h2>
          <ul className="text-xs text-zinc-300 space-y-1.5 leading-relaxed">
            <li><strong className="text-white">Network Scanner (Nmap / ipcalc):</strong> Importe <code className="font-mono text-emerald-300">nmap -oX scan.xml</code>, <code className="font-mono text-emerald-300">arp -a</code> ou <code className="font-mono text-emerald-300">ss -tulnp</code> + calculadora CIDR real.</li>
            <li><strong className="text-white">WiFi Analyzer (nmcli / netsh):</strong> Importe <code className="font-mono text-emerald-300">nmcli -t -f SSID,BSSID,CHAN,SIGNAL,SECURITY dev wifi</code> ou <code className="font-mono text-emerald-300">netsh wlan show networks mode=bssid</code>.</li>
            <li><strong className="text-white">Digital Forensics (ExifTool / xxd):</strong> MD5/SHA256/SHA512, Magic Bytes, EXIF/GPS, strings e dump hexadecimal real.</li>
            <li><strong className="text-white">Malware &amp; Password (YARA / John):</strong> Análise estática PE/ELF, regras YARA personalizadas, auditor de wordlist local e HIBP k-Anonymity.</li>
            <li><strong className="text-white">Consultor IA Pós-Recolha (PTES / OWASP):</strong> Correlaciona achados reais da colheita, sugere os próximos passos autorizados, explica riscos teoricamente e gera plano de hardening defensivo (uso estritamente educacional).</li>
          </ul>
        </div>
      </div>
    </div>
  );
};

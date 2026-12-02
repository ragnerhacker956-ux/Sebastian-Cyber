import React, { useState } from 'react';
import {
  KeyRound,
  Fingerprint,
  ShieldAlert,
  Upload,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  RefreshCw,
  Loader2,
  Eye,
  EyeOff,
} from 'lucide-react';
import type { AnalysisRecord, FindingItem } from '../types/cyber';
import {
  analyzeArtifactStatically,
  calculateByteEntropy,
  computeAllHashes,
  detectMagicSignature,
  extractFileMetadata,
  extractPrintableStrings,
  md5Bytes,
  type ExtractedMetadata,
  type MagicSignatureResult,
  type StaticBinaryAnalysis,
} from '../utils/cryptoForensics';
import {
  auditPasswordLocally,
  generateSecurePassword,
  identifyHashFormat,
  type PasswordAuditResult,
} from '../utils/parsers';

interface ToolProps {
  onRecordAnalysis: (record: AnalysisRecord) => void;
}

// ============================================================================
// 7. Password Auditor View (John / HashID / HIBP / Hash Generator & Wordlist Check)
// ============================================================================

export const PasswordAuditorView: React.FC<ToolProps> = ({ onRecordAnalysis }) => {
  const [password, setPassword] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [audit, setAudit] = useState<PasswordAuditResult | null>(null);
  const [hibpCount, setHibpCount] = useState<number | null>(null);
  const [hibpLoading, setHibpLoading] = useState(false);
  const [hibpError, setHibpError] = useState<string | null>(null);

  const [hashInput, setHashInput] = useState('');
  const [genLength, setGenLength] = useState(18);
  const [genResult, setGenResult] = useState('');

  // Offline lab hash wordlist verifier
  const [targetHash, setTargetHash] = useState('');
  const [wordlistText, setWordlistText] = useState('');
  const [crackMatch, setCrackMatch] = useState<string | null>(null);
  const [crackChecked, setCrackChecked] = useState<number>(0);

  const handleAudit = async (val: string) => {
    setPassword(val);
    setHibpCount(null);
    setHibpError(null);
    if (!val) {
      setAudit(null);
      return;
    }
    const res = await auditPasswordLocally(val);
    setAudit(res);
  };

  const checkHibpKAnonymity = async () => {
    if (!audit) return;
    setHibpLoading(true);
    setHibpError(null);
    try {
      const prefix = audit.sha1Hex.slice(0, 5);
      const suffix = audit.sha1Hex.slice(5);
      const res = await fetch('/api/hibp-range', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ prefix }),
      });
      const data = (await res.json()) as { rangeText?: string; error?: string };
      if (!res.ok || !data.rangeText) throw new Error(data.error || 'Falha HIBP');

      const lines = data.rangeText.split(/\r?\n/);
      let count = 0;
      for (const line of lines) {
        const [hashSuffix, occ] = line.split(':');
        if (hashSuffix?.trim().toUpperCase() === suffix) {
          count = Number(occ?.trim() || 0);
          break;
        }
      }
      setHibpCount(count);
      onRecordAnalysis({
        id: crypto.randomUUID(),
        toolId: 'password',
        toolName: 'Password Auditor (John/HIBP)',
        target: `Auditoria k-Anonymity (${audit.length} chars)`,
        timestamp: new Date().toISOString(),
        durationMs: 120,
        status: count > 0 || audit.entropyBits < 45 ? 'warning' : 'completed',
        score: count > 0 ? Math.min(audit.score, 20) : audit.score,
        targetsCount: 1,
        findingsCount: count > 0 ? 1 : 0,
        summary: `Entropia ${audit.entropyBits} bits (${audit.strengthLabel}) · HIBP: ${count} exposições`,
        findings:
          count > 0
            ? [
                {
                  title: 'Palavra-passe encontrada em fugas de dados públicas (HIBP)',
                  severity: 'critical',
                  detail: `Este hash apareceu ${count.toLocaleString('pt-PT')} vezes em bases comprometidas.`,
                  recommendation: 'Substitua imediatamente por uma palavra-passe única gerada aleatoriamente.',
                },
              ]
            : [],
      });
    } catch (err) {
      setHibpError(err instanceof Error ? err.message : 'Erro HIBP');
    } finally {
      setHibpLoading(false);
    }
  };

  const runWordlistCheck = async () => {
    const cleanTarget = targetHash.trim().toLowerCase();
    const words = wordlistText.split(/\r?\n/).map((w) => w.trim()).filter(Boolean).slice(0, 5000);
    if (!cleanTarget || words.length === 0) return;

    setCrackMatch(null);
    setCrackChecked(words.length);

    const isMd5 = cleanTarget.length === 32;
    const isSha1 = cleanTarget.length === 40;
    const isSha256 = cleanTarget.length === 64;
    const isSha512 = cleanTarget.length === 128;

    for (const word of words) {
      const bytes = new TextEncoder().encode(word);
      let hex = '';
      if (isMd5) {
        hex = md5Bytes(bytes);
      } else if (isSha1 || isSha256 || isSha512) {
        const alg = isSha1 ? 'SHA-1' : isSha256 ? 'SHA-256' : 'SHA-512';
        const digest = await crypto.subtle.digest(alg, bytes);
        hex = Array.from(new Uint8Array(digest))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
      }
      if (hex === cleanTarget) {
        setCrackMatch(word);
        return;
      }
    }
    setCrackMatch('__NONE__');
  };

  const hashMatches = hashInput.trim() ? identifyHashFormat(hashInput) : [];

  return (
    <div className="space-y-5">
      <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
        <div className="flex items-center gap-2.5 mb-2">
          <KeyRound className="w-5 h-5 text-emerald-400" />
          <h1 className="text-lg font-semibold text-white">Password Auditor (HashID · John Wordlist · HIBP)</h1>
        </div>
        <p className="text-sm text-zinc-400 mb-4">
          Toda a análise de entropia e NIST SP 800-63B ocorre localmente no navegador. A verificação em fugas públicas usa k-Anonymity (apenas os primeiros 5 caracteres do hash SHA-1 são enviados).
        </p>

        <div className="relative">
          <input
            type={showPass ? 'text' : 'password'}
            value={password}
            onChange={(e) => void handleAudit(e.target.value)}
            placeholder="Introduza uma palavra-passe para auditar localmente..."
            className="w-full bg-[#070b09] border border-emerald-950/80 focus:border-emerald-500 rounded-lg px-3.5 py-2.5 pr-11 text-sm font-mono text-white placeholder-zinc-600 focus:outline-none"
          />
          <button
            type="button"
            onClick={() => setShowPass((v) => !v)}
            className="absolute right-3 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-white"
            aria-label="Alternar visibilidade"
          >
            {showPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
          </button>
        </div>

        {audit && (
          <div className="mt-4 space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <div className="bg-[#070b09] border border-emerald-950/60 rounded-lg p-3">
                <div className="text-xs text-zinc-500">Força / Entropia</div>
                <div className="text-base font-bold text-emerald-400 tabular-nums mt-0.5">
                  {audit.strengthLabel} · {audit.entropyBits} bits
                </div>
              </div>
              <div className="bg-[#070b09] border border-emerald-950/60 rounded-lg p-3">
                <div className="text-xs text-zinc-500">Espaço de Caracteres</div>
                <div className="text-base font-mono text-zinc-200 tabular-nums mt-0.5">
                  {audit.length} chars (pool {audit.poolSize})
                </div>
              </div>
              <div className="bg-[#070b09] border border-emerald-950/60 rounded-lg p-3">
                <div className="text-xs text-zinc-500">Quebra Offline (GPU MD5)</div>
                <div className="text-sm font-mono text-zinc-200 mt-1">{audit.crackTimeOfflineFast}</div>
              </div>
              <div className="bg-[#070b09] border border-emerald-950/60 rounded-lg p-3">
                <div className="text-xs text-zinc-500">Quebra Argon2id</div>
                <div className="text-sm font-mono text-emerald-300 mt-1">{audit.crackTimeArgon2}</div>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
              {audit.checks.map((c, idx) => (
                <div key={idx} className="flex items-center gap-2 text-zinc-300">
                  {c.passed ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  ) : (
                    <XCircle className="w-4 h-4 text-red-400 shrink-0" />
                  )}
                  <span>{c.label}</span>
                </div>
              ))}
            </div>

            <div className="text-[11px] font-mono text-zinc-400 bg-[#070b09] p-2.5 rounded border border-emerald-950/50 space-y-1">
              <div className="break-all"><span className="text-emerald-400">SHA-256:</span> {audit.sha256Hex}</div>
              <div className="break-all"><span className="text-emerald-400">MD5:</span> {md5Bytes(new TextEncoder().encode(password))}</div>
            </div>

            <div className="flex flex-wrap items-center gap-3 pt-2 border-t border-emerald-950/50">
              <button
                type="button"
                onClick={() => void checkHibpKAnonymity()}
                disabled={hibpLoading}
                className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-black font-semibold text-xs rounded-lg transition-colors flex items-center gap-2"
              >
                {hibpLoading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                Verificar Fugas HIBP (k-Anonymity)
              </button>
              {hibpCount !== null && (
                <span className={`text-xs font-medium ${hibpCount > 0 ? 'text-red-400' : 'text-emerald-400'}`}>
                  {hibpCount > 0
                    ? `Comprometida: encontrada ${hibpCount.toLocaleString('pt-PT')} vezes em fugas públicas.`
                    : 'Nenhuma ocorrência encontrada na base Have I Been Pwned.'}
                </span>
              )}
              {hibpError && <span className="text-xs text-amber-400">{hibpError}</span>}
            </div>
          </div>
        )}
      </div>

      {/* Generator + HashID + Offline Wordlist Verifier */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-4">
          <div className="space-y-2">
            <h2 className="text-sm font-semibold text-zinc-100">Gerador Criptográfico (CSPRNG)</h2>
            <div className="flex items-center gap-3">
              <label className="text-xs text-zinc-400 whitespace-nowrap">Comprimento: {genLength}</label>
              <input
                type="range"
                min={12}
                max={36}
                value={genLength}
                onChange={(e) => setGenLength(Number(e.target.value))}
                className="flex-1 accent-emerald-500"
              />
              <button
                type="button"
                onClick={() => setGenResult(generateSecurePassword(genLength, true))}
                className="px-3.5 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-black text-xs font-semibold rounded-lg flex items-center gap-1.5"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Gerar
              </button>
            </div>
            {genResult && (
              <div className="p-3 bg-[#070b09] border border-emerald-950/60 rounded-lg font-mono text-sm text-emerald-300 break-all">
                {genResult}
              </div>
            )}
          </div>

          <div className="pt-3 border-t border-emerald-950/50 space-y-2">
            <h2 className="text-sm font-semibold text-zinc-100">Identificador de Formato (HashID)</h2>
            <input
              type="text"
              value={hashInput}
              onChange={(e) => setHashInput(e.target.value)}
              placeholder="Cole um hash MD5, SHA-1, SHA-256, bcrypt ou Argon2..."
              className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg px-3 py-2 text-xs font-mono text-white placeholder-zinc-600 focus:border-emerald-500 focus:outline-none"
            />
            {hashInput.trim() && (
              <div className="text-xs text-zinc-300">
                {hashMatches.length > 0
                  ? `Algoritmos compatíveis: ${hashMatches.join(' · ')}`
                  : 'Formato de hash não reconhecido pelos padrões comuns.'}
              </div>
            )}
          </div>
        </div>

        <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
          <h2 className="text-sm font-semibold text-zinc-100">Auditor de Dicionário Local (Estilo John / Hashcat)</h2>
          <p className="text-xs text-zinc-400">
            Teste localmente se um hash MD5, SHA-1, SHA-256 ou SHA-512 do seu laboratório corresponde a alguma palavra da sua wordlist.
          </p>
          <input
            type="text"
            value={targetHash}
            onChange={(e) => setTargetHash(e.target.value)}
            placeholder="Hash alvo (MD5 / SHA-1 / SHA-256 / SHA-512)..."
            className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg px-3 py-2 text-xs font-mono text-white placeholder-zinc-600 focus:border-emerald-500 focus:outline-none"
          />
          <textarea
            value={wordlistText}
            onChange={(e) => setWordlistText(e.target.value)}
            rows={3}
            placeholder="Cole palavras candidatas (uma por linha)..."
            className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg p-2.5 text-xs font-mono text-zinc-200 placeholder-zinc-600 focus:border-emerald-500 focus:outline-none"
          />
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => void runWordlistCheck()}
              disabled={!targetHash.trim() || !wordlistText.trim()}
              className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-black text-xs font-semibold rounded-lg"
            >
              Testar Wordlist Local
            </button>
            {crackMatch && (
              <span className={`text-xs font-mono ${crackMatch === '__NONE__' ? 'text-zinc-400' : 'text-emerald-400 font-semibold'}`}>
                {crackMatch === '__NONE__'
                  ? `Sem correspondência em ${crackChecked} palavras.`
                  : `Correspondência encontrada: "${crackMatch}"`}
              </span>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

// ============================================================================
// 8. Digital Forensics View (ExifTool · Magic Bytes · Strings · xxd Hex Dump)
// ============================================================================

function formatHexDump(bytes: Uint8Array, maxBytes = 1024): Array<{ offset: string; hex: string; ascii: string }> {
  const limit = Math.min(bytes.length, maxBytes);
  const rows: Array<{ offset: string; hex: string; ascii: string }> = [];
  for (let i = 0; i < limit; i += 16) {
    const slice = bytes.slice(i, Math.min(i + 16, limit));
    const hex = Array.from(slice)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join(' ')
      .padEnd(47, ' ');
    const ascii = Array.from(slice)
      .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.'))
      .join('');
    rows.push({
      offset: i.toString(16).padStart(8, '0'),
      hex,
      ascii,
    });
  }
  return rows;
}

export const DigitalForensicsView: React.FC<ToolProps> = ({ onRecordAnalysis }) => {
  const [fileName, setFileName] = useState<string | null>(null);
  const [fileSize, setFileSize] = useState<number>(0);
  const [hashes, setHashes] = useState<{ md5: string; sha1: string; sha256: string; sha512: string } | null>(null);
  const [magic, setMagic] = useState<MagicSignatureResult | null>(null);
  const [metadata, setMetadata] = useState<ExtractedMetadata | null>(null);
  const [entropy, setEntropy] = useState<number>(0);
  const [strings, setStrings] = useState<Array<{ offset: number; value: string }>>([]);
  const [hexRows, setHexRows] = useState<Array<{ offset: string; hex: string; ascii: string }>>([]);
  const [stringFilter, setStringFilter] = useState('');

  const handleFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const t0 = performance.now();
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);

    const [h, mag] = await Promise.all([
      computeAllHashes(bytes),
      Promise.resolve(detectMagicSignature(bytes, file.name)),
    ]);
    const meta = extractFileMetadata(bytes, mag.mimeGuess);
    const ent = calculateByteEntropy(bytes);
    const strs = extractPrintableStrings(bytes, 5, 350);

    setFileName(file.name);
    setFileSize(file.size);
    setHashes(h);
    setMagic(mag);
    setMetadata(meta);
    setEntropy(ent);
    setStrings(strs);
    setHexRows(formatHexDump(bytes, 1024));

    const findings: FindingItem[] = [];
    if (mag.extensionMismatch) {
      findings.push({
        title: 'Discrepância de Extensão / Magic Bytes (Possível Spoofing)',
        severity: 'high',
        detail: `O ficheiro "${file.name}" tem assinatura real de "${mag.detectedType}".`,
      });
    }
    if (meta.gps) {
      findings.push({
        title: 'Metadados GPS encontrados na imagem',
        severity: 'medium',
        detail: `Latitude ${meta.gps.latitude}, Longitude ${meta.gps.longitude}`,
      });
    }
    if (ent > 7.4) {
      findings.push({
        title: `Entropia elevada (${ent} bits/byte)`,
        severity: 'info',
        detail: 'Ficheiro comprimido, cifrado ou empacotado.',
      });
    }

    onRecordAnalysis({
      id: crypto.randomUUID(),
      toolId: 'forensics',
      toolName: 'Digital Forensics (ExifTool/xxd)',
      target: file.name,
      timestamp: new Date().toISOString(),
      durationMs: Math.round(performance.now() - t0),
      status: mag.extensionMismatch ? 'warning' : 'completed',
      targetsCount: 1,
      findingsCount: findings.length,
      summary: `${mag.detectedType} · Entropia ${ent} · SHA256 ${h.sha256.slice(0, 12)}...`,
      findings,
    });
  };

  const filteredStrings = strings.filter((s) =>
    stringFilter ? s.value.toLowerCase().includes(stringFilter.toLowerCase()) : true
  );

  return (
    <div className="space-y-5">
      <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
        <div className="flex items-center gap-2.5 mb-2">
          <Fingerprint className="w-5 h-5 text-emerald-400" />
          <h1 className="text-lg font-semibold text-white">Digital Forensics (ExifTool · file · strings · xxd)</h1>
        </div>
        <p className="text-sm text-zinc-400 mb-4">
          Carregue qualquer ficheiro (imagem JPEG/PNG, PDF, executável, documento ou captura) para calcular hashes, verificar Magic Bytes, extrair metadados EXIF/GPS, strings e inspecionar o dump hexadecimal.
        </p>

        <label className="inline-flex items-center gap-2 px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-black font-semibold text-sm rounded-lg cursor-pointer transition-colors">
          <Upload className="w-4 h-4" />
          Selecionar Ficheiro para Análise Forense
          <input type="file" onChange={handleFile} className="hidden" />
        </label>
      </div>

      {hashes && magic && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
              <h2 className="text-sm font-semibold text-zinc-100">Assinatura e Hashes ({fileName})</h2>
              <div className="grid grid-cols-2 gap-3 text-xs">
                <div>
                  <div className="text-zinc-500">Tipo Real (Magic Bytes)</div>
                  <div className="text-emerald-300 font-medium mt-0.5">{magic.detectedType}</div>
                </div>
                <div>
                  <div className="text-zinc-500">Tamanho / Entropia</div>
                  <div className="font-mono text-zinc-200 tabular-nums mt-0.5">
                    {(fileSize / 1024).toFixed(2)} KB · {entropy} bits/byte
                  </div>
                </div>
                <div className="col-span-2">
                  <div className="text-zinc-500">Cabeçalho Hex (16 bytes)</div>
                  <div className="font-mono text-zinc-300 mt-0.5">{magic.hexHeader}</div>
                </div>
              </div>

              {magic.extensionMismatch && (
                <div className="p-2.5 rounded-lg bg-red-950/40 border border-red-800/60 text-xs text-red-300 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  Extensão do ficheiro não corresponde à assinatura binária real!
                </div>
              )}

              <div className="space-y-1.5 text-[11px] font-mono pt-2 border-t border-emerald-950/50">
                <div className="break-all"><span className="text-emerald-400">MD5:</span> {hashes.md5}</div>
                <div className="break-all"><span className="text-emerald-400">SHA-1:</span> {hashes.sha1}</div>
                <div className="break-all"><span className="text-emerald-400">SHA-256:</span> {hashes.sha256}</div>
                <div className="break-all"><span className="text-emerald-400">SHA-512:</span> {hashes.sha512}</div>
              </div>
            </div>

            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
              <h2 className="text-sm font-semibold text-zinc-100">
                Metadados Extraídos ({metadata?.format})
              </h2>
              {metadata && metadata.entries.length > 0 ? (
                <dl className="divide-y divide-emerald-950/40 text-xs max-h-64 overflow-y-auto">
                  {metadata.entries.map((entry, idx) => (
                    <div key={idx} className="py-2 flex justify-between gap-4">
                      <dt className="text-zinc-400">{entry.key}</dt>
                      <dd className="font-mono text-zinc-200 text-right break-all">{entry.value}</dd>
                    </div>
                  ))}
                </dl>
              ) : (
                <p className="text-xs text-zinc-500">Nenhum metadado EXIF/PNG/PDF estruturado encontrado neste ficheiro.</p>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-3">
                <h2 className="text-sm font-semibold text-zinc-100">
                  Strings Legíveis ({filteredStrings.length})
                </h2>
                <input
                  type="text"
                  value={stringFilter}
                  onChange={(e) => setStringFilter(e.target.value)}
                  placeholder="Filtrar strings..."
                  className="bg-[#070b09] border border-emerald-950/80 rounded-lg px-3 py-1.5 text-xs font-mono text-white placeholder-zinc-600 focus:border-emerald-500 focus:outline-none"
                />
              </div>
              <div className="max-h-60 overflow-y-auto bg-[#070b09] border border-emerald-950/50 rounded-lg p-3 font-mono text-[11px] text-zinc-300 space-y-1">
                {filteredStrings.map((s, idx) => (
                  <div key={idx} className="break-all">
                    <span className="text-zinc-600 mr-2">0x{s.offset.toString(16).padStart(6, '0')}</span>
                    {s.value}
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
              <h2 className="text-sm font-semibold text-zinc-100 mb-3">
                Dump Hexadecimal — xxd (primeiros 1024 bytes)
              </h2>
              <div className="max-h-60 overflow-y-auto bg-[#070b09] border border-emerald-950/50 rounded-lg p-3 font-mono text-[11px] text-zinc-300 space-y-0.5 overflow-x-auto">
                {hexRows.map((r) => (
                  <div key={r.offset} className="whitespace-pre">
                    <span className="text-emerald-400">{r.offset}:</span> {r.hex}{' '}
                    <span className="text-zinc-400">|{r.ascii}|</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

// ============================================================================
// 9. Malware Analyzer View (YARA · PEview · Strings · MalwareBazaar)
// ============================================================================

export const MalwareAnalyzerView: React.FC<ToolProps> = ({ onRecordAnalysis }) => {
  const [fileName, setFileName] = useState<string | null>(null);
  const [sha256, setSha256] = useState<string | null>(null);
  const [rawTextCache, setRawTextCache] = useState<string>('');
  const [analysis, setAnalysis] = useState<StaticBinaryAnalysis | null>(null);
  const [bazaarResult, setBazaarResult] = useState<Record<string, unknown> | null>(null);
  const [bazaarLoading, setBazaarLoading] = useState(false);
  const [customRuleRegex, setCustomRuleRegex] = useState('');
  const [customMatches, setCustomMatches] = useState<string[] | null>(null);

  const handleFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setBazaarResult(null);
    setCustomMatches(null);
    const bytes = new Uint8Array(await file.arrayBuffer());
    const hashes = await computeAllHashes(bytes);
    const stat = analyzeArtifactStatically(bytes);

    setFileName(file.name);
    setSha256(hashes.sha256);
    setRawTextCache(new TextDecoder('latin1').decode(bytes.slice(0, Math.min(bytes.length, 2 * 1024 * 1024))));
    setAnalysis(stat);

    const findings: FindingItem[] = stat.indicators.map((ind) => ({
      title: `Regra estática: ${ind.rule} (${ind.matchCount}x)`,
      severity: ind.severity,
      detail: ind.description,
    }));

    onRecordAnalysis({
      id: crypto.randomUUID(),
      toolId: 'malware',
      toolName: 'Malware Analyzer (YARA/PE)',
      target: file.name,
      timestamp: new Date().toISOString(),
      durationMs: 25,
      status: findings.some((f) => f.severity === 'high') ? 'warning' : 'completed',
      targetsCount: 1,
      findingsCount: findings.length,
      summary: `${stat.format} · Entropia ${stat.overallEntropy} · ${stat.indicators.length} regras acionadas`,
      findings,
    });
  };

  const queryMalwareBazaar = async () => {
    if (!sha256) return;
    setBazaarLoading(true);
    try {
      const res = await fetch('/api/threat-intel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ indicator: sha256 }),
      });
      const data = (await res.json()) as Record<string, unknown>;
      setBazaarResult(data);
    } finally {
      setBazaarLoading(false);
    }
  };

  const runCustomYaraRegex = () => {
    if (!customRuleRegex.trim() || !rawTextCache) return;
    try {
      const re = new RegExp(customRuleRegex, 'gi');
      const matches = rawTextCache.match(re) || [];
      setCustomMatches([...new Set(matches)].slice(0, 30));
    } catch {
      setCustomMatches(['Regex inválida']);
    }
  };

  return (
    <div className="space-y-5">
      <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
        <div className="flex items-center gap-2.5 mb-2">
          <ShieldAlert className="w-5 h-5 text-emerald-400" />
          <h1 className="text-lg font-semibold text-white">Malware Analyzer (YARA Estático · PE/ELF · MalwareBazaar)</h1>
        </div>
        <p className="text-sm text-zinc-400 mb-4">
          Inspeciona ficheiros suspeitos (scripts <code className="text-emerald-300">.ps1/.sh/.js/.py</code>, binários PE/ELF) de forma segura e estática sem executar código: analisa secções, entropia, regras YARA personalizadas e IOCs embutidos.
        </p>

        <label className="inline-flex items-center gap-2 px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-black font-semibold text-sm rounded-lg cursor-pointer transition-colors">
          <Upload className="w-4 h-4" />
          Carregar Artefacto para Análise Estática
          <input type="file" onChange={handleFile} className="hidden" />
        </label>
      </div>

      {analysis && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Artefacto / Formato</div>
              <div className="text-sm font-semibold text-white truncate mt-1">
                {fileName} · {analysis.format}
              </div>
            </div>
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Arquitetura</div>
              <div className="text-sm font-mono text-zinc-200 mt-1">{analysis.architecture || 'Texto/Outro'}</div>
            </div>
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Entropia Global</div>
              <div className={`text-base font-mono font-semibold tabular-nums mt-1 ${analysis.overallEntropy > 7.2 ? 'text-amber-400' : 'text-emerald-400'}`}>
                {analysis.overallEntropy} / 8.0
              </div>
            </div>
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Regras Acionadas</div>
              <div className="text-base font-mono font-semibold text-white tabular-nums mt-1">
                {analysis.indicators.length}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-zinc-100">Indicadores Heurísticos (Estilo YARA)</h2>
                <button
                  type="button"
                  onClick={() => void queryMalwareBazaar()}
                  disabled={bazaarLoading}
                  className="px-3 py-1 bg-white/10 hover:bg-white/15 text-xs text-emerald-300 rounded-lg transition-colors"
                >
                  {bazaarLoading ? 'A consultar...' : 'Consultar Hash MalwareBazaar'}
                </button>
              </div>
              {analysis.indicators.length === 0 ? (
                <p className="text-xs text-emerald-400">Nenhum padrão estático suspeito identificado pelas regras locais.</p>
              ) : (
                <div className="space-y-2">
                  {analysis.indicators.map((ind) => (
                    <div key={ind.rule} className="p-3 bg-[#080d0a] border border-emerald-950/60 rounded-lg text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-semibold text-amber-300">{ind.rule}</span>
                        <span className="text-zinc-400 tabular-nums">{ind.matchCount} ocorrências</span>
                      </div>
                      <p className="text-zinc-400 mt-1">{ind.description}</p>
                    </div>
                  ))}
                </div>
              )}

              {/* Custom YARA Regex Tester */}
              <div className="pt-3 border-t border-emerald-950/50 space-y-2">
                <div className="text-xs font-semibold text-zinc-300">Testar Assinatura Regex Personalizada</div>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={customRuleRegex}
                    onChange={(e) => setCustomRuleRegex(e.target.value)}
                    placeholder="ex: powershell|cmd\.exe|socket"
                    className="flex-1 bg-[#070b09] border border-emerald-950/80 rounded-lg px-3 py-1.5 text-xs font-mono text-white"
                  />
                  <button
                    type="button"
                    onClick={runCustomYaraRegex}
                    className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-black text-xs font-semibold rounded-lg"
                  >
                    Procurar
                  </button>
                </div>
                {customMatches && (
                  <div className="text-xs font-mono text-emerald-300">
                    {customMatches.length === 0
                      ? '0 correspondências.'
                      : `${customMatches.length} encontradas: ${customMatches.join(', ')}`}
                  </div>
                )}
              </div>

              {bazaarResult && (
                <div className="p-3 bg-[#070b09] border border-emerald-950/60 rounded-lg text-xs font-mono text-zinc-300">
                  <div className="text-emerald-400 mb-1">Resposta MalwareBazaar:</div>
                  <pre className="whitespace-pre-wrap break-all max-h-40 overflow-y-auto">
                    {JSON.stringify(bazaarResult.malwareBazaar || bazaarResult.sourceNote, null, 2)}
                  </pre>
                </div>
              )}
            </div>

            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
              <h2 className="text-sm font-semibold text-zinc-100">IOCs Extraídos e Secções</h2>
              {analysis.sections.length > 0 && (
                <table className="w-full text-xs text-left mb-3">
                  <thead className="text-zinc-500 border-b border-emerald-950/60">
                    <tr>
                      <th className="py-1.5">Secção</th>
                      <th className="py-1.5">Tamanho</th>
                      <th className="py-1.5">Entropia</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-emerald-950/40 font-mono">
                    {analysis.sections.map((s, idx) => (
                      <tr key={idx}>
                        <td className="py-1.5 text-zinc-200">{s.name}</td>
                        <td className="py-1.5 text-zinc-400 tabular-nums">{s.size} B</td>
                        <td className={`py-1.5 tabular-nums ${s.entropy > 7.2 ? 'text-amber-400' : 'text-emerald-400'}`}>
                          {s.entropy}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
              <div className="text-xs font-mono space-y-2 max-h-52 overflow-y-auto">
                <div>
                  <span className="text-emerald-400">URLs ({analysis.extractedIocs.urls.length}):</span>{' '}
                  <span className="text-zinc-300 break-all">{analysis.extractedIocs.urls.join(' · ') || '—'}</span>
                </div>
                <div>
                  <span className="text-emerald-400">IPs ({analysis.extractedIocs.ipv4s.length}):</span>{' '}
                  <span className="text-zinc-300">{analysis.extractedIocs.ipv4s.join(', ') || '—'}</span>
                </div>
                <div>
                  <span className="text-emerald-400">Registo Windows ({analysis.extractedIocs.registryKeys.length}):</span>{' '}
                  <span className="text-zinc-300 break-all">{analysis.extractedIocs.registryKeys.join(' · ') || '—'}</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

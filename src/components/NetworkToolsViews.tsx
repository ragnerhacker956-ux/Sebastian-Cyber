import React, { useState } from 'react';
import {
  Search,
  Network,
  Globe,
  Wifi,
  Crosshair,
  Lock,
  Upload,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Loader2,
  Info,
  UserSearch,
  ExternalLink,
  Image as ImageIcon,
  Mail,
  Phone,
  Calculator,
  FolderSearch,
  BookOpen,
} from 'lucide-react';
import type {
  AnalysisRecord,
  DirAuditEntry,
  DirAuditProfile,
  DirScanResponse,
  FindingItem,
  OsintResponse,
  PersonOsintResponse,
  ServiceCheckResponse,
  SslAnalyzeResponse,
  WebScanResponse,
} from '../types/cyber';
import { parseNetworkCapture, parseWifiOutput, type ParsedHost, type WifiAccessPoint } from '../utils/parsers';

interface ToolProps {
  onRecordAnalysis: (record: AnalysisRecord) => void;
}

// ============================================================================
// 1. OSINT Intelligence View (Sites/theHarvester + People/Sherlock/Photos/Gmail/Phone)
// ============================================================================

export const OsintView: React.FC<ToolProps> = ({ onRecordAnalysis }) => {
  const [mode, setMode] = useState<'site' | 'person'>('site');

  // Site OSINT state
  const [target, setTarget] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<OsintResponse | null>(null);

  // Person OSINT state
  const [personQuery, setPersonQuery] = useState('');
  const [personPhone, setPersonPhone] = useState('');
  const [personLoading, setPersonLoading] = useState(false);
  const [personError, setPersonError] = useState<string | null>(null);
  const [personResult, setPersonResult] = useState<PersonOsintResponse | null>(null);

  const runOsint = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (!target.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/osint', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: target.trim() }),
      });
      const data = (await res.json()) as OsintResponse & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Erro na consulta OSINT');
      setResult(data);

      const findings: FindingItem[] = [];
      if (!data.isIp && !data.wellKnown.securityTxtPresent) {
        findings.push({
          title: 'Ausência de /.well-known/security.txt',
          severity: 'info',
          detail: 'O domínio não publica um ficheiro security.txt (RFC 9116).',
          recommendation: 'Publique /.well-known/security.txt com contacto de segurança.',
        });
      }
      if (!data.isIp && data.dnsRecords.CAA.length === 0) {
        findings.push({
          title: 'Registo DNS CAA ausente',
          severity: 'low',
          detail: 'Sem restrição CAA para autoridades certificadoras.',
        });
      }
      if (data.siteIntel.emails.length > 0) {
        findings.push({
          title: `${data.siteIntel.emails.length} e-mails publicados no site`,
          severity: 'info',
          detail: data.siteIntel.emails.slice(0, 5).join(', '),
        });
      }

      onRecordAnalysis({
        id: crypto.randomUUID(),
        toolId: 'osint',
        toolName: 'OSINT Sites (theHarvester)',
        target: data.target,
        timestamp: new Date().toISOString(),
        durationMs: data.durationMs,
        status: 'completed',
        targetsCount: data.resolvedIps.length || 1,
        findingsCount: findings.length + data.subdomains.length,
        summary: `${data.subdomains.length} subdomínios · ${data.siteIntel.emails.length} e-mails · ${data.siteIntel.socialLinks.length} redes`,
        findings,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro desconhecido');
    } finally {
      setLoading(false);
    }
  };

  const runPersonOsint = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!personQuery.trim() && !personPhone.trim()) return;
    setPersonLoading(true);
    setPersonError(null);
    try {
      const res = await fetch('/api/osint-person', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: personQuery.trim(), phone: personPhone.trim() }),
      });
      const data = (await res.json()) as PersonOsintResponse & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Erro na pesquisa OSINT');
      setPersonResult(data);

      const foundProfiles = data.socialProfiles.filter((p) => p.found);
      const foundEmails = data.emailChecks.filter((ec) => ec.gravatarFound || ec.openPgpFound);

      onRecordAnalysis({
        id: crypto.randomUUID(),
        toolId: 'osint',
        toolName: 'OSINT Pessoas (Sherlock)',
        target: data.query,
        timestamp: new Date().toISOString(),
        durationMs: data.durationMs,
        status: 'completed',
        targetsCount: data.socialProfiles.length,
        findingsCount: foundProfiles.length + data.publicPhotos.length + foundEmails.length,
        summary: `${foundProfiles.length} perfis públicos · ${data.publicPhotos.length} fotos · ${foundEmails.length} e-mails verificados`,
        findings: foundProfiles.map((p) => ({
          title: `Perfil público encontrado: ${p.platform}`,
          severity: 'info',
          detail: `${p.url}${p.displayName ? ` (${p.displayName})` : ''}`,
        })),
      });
    } catch (err) {
      setPersonError(err instanceof Error ? err.message : 'Erro');
    } finally {
      setPersonLoading(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Mode Switcher */}
      <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
          <div className="flex items-center gap-2.5">
            {mode === 'site' ? (
              <Search className="w-5 h-5 text-emerald-400" />
            ) : (
              <UserSearch className="w-5 h-5 text-emerald-400" />
            )}
            <div>
              <h1 className="text-lg font-semibold text-white">
                {mode === 'site'
                  ? 'OSINT Global de Sites (Crawler Completo · URLScan · RIPEstat · Web Mundial)'
                  : 'OSINT de Redes Sociais, Pessoas, Fotos & Gmail (Facebook · TikTok · Instagram + 23 Plataformas)'}
              </h1>
              <p className="text-xs text-zinc-400">
                {mode === 'site'
                  ? 'Basculha o site completo (sitemap, páginas internas, bundles JS, documentos), DNS/RDAP/BGP, subdomínios multi-fonte, URLScan, Wayback e Web Mundial.'
                  : 'Pesquisa direta em 23 plataformas (YouTube, TikTok, Pinterest, Twitch, SoundCloud, GitHub, Telegram...) + busca global no Facebook, Instagram, TikTok, LinkedIn e X na Web Aberta.'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1 p-1 bg-[#070b09] border border-emerald-950/70 rounded-lg shrink-0">
            <button
              type="button"
              onClick={() => setMode('site')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                mode === 'site' ? 'bg-emerald-600 text-black font-semibold' : 'text-zinc-400 hover:text-white'
              }`}
            >
              Sites e Domínios
            </button>
            <button
              type="button"
              onClick={() => setMode('person')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                mode === 'person' ? 'bg-emerald-600 text-black font-semibold' : 'text-zinc-400 hover:text-white'
              }`}
            >
              Pessoas, Fotos e Redes
            </button>
          </div>
        </div>

        {mode === 'site' ? (
          <>
            <form onSubmit={runOsint} className="flex flex-col sm:flex-row gap-3">
              <input
                type="text"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="Ex: example.com, github.com ou 8.8.8.8"
                className="flex-1 bg-[#070b09] border border-emerald-950/80 focus:border-emerald-500 rounded-lg px-3.5 py-2.5 text-sm text-white placeholder-zinc-500 font-mono focus:outline-none"
              />
              <button
                type="submit"
                disabled={loading || !target.trim()}
                className="px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-black font-semibold text-sm rounded-lg transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
              >
                {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
                Basculhar Site &amp; Web Mundial
              </button>
            </form>
            {error && (
              <div className="mt-4 p-3 rounded-lg bg-red-950/40 border border-red-800/60 text-sm text-red-300 flex items-center gap-2">
                <XCircle className="w-4 h-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}
          </>
        ) : (
          <>
            <form onSubmit={runPersonOsint} className="space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-zinc-400 mb-1">Nome, Username (@perfil) ou E-mail</label>
                  <input
                    type="text"
                    value={personQuery}
                    onChange={(e) => setPersonQuery(e.target.value)}
                    placeholder="Ex: nasa, Cristiano Ronaldo ou nome@gmail.com"
                    className="w-full bg-[#070b09] border border-emerald-950/80 focus:border-emerald-500 rounded-lg px-3.5 py-2.5 text-sm text-white placeholder-zinc-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs text-zinc-400 mb-1">Número de Telefone (Opcional)</label>
                  <input
                    type="text"
                    value={personPhone}
                    onChange={(e) => setPersonPhone(e.target.value)}
                    placeholder="Ex: +351 912 345 678 ou +55 11 99999-9999"
                    className="w-full bg-[#070b09] border border-emerald-950/80 focus:border-emerald-500 rounded-lg px-3.5 py-2.5 text-sm font-mono text-white placeholder-zinc-500 focus:outline-none"
                  />
                </div>
              </div>
              <button
                type="submit"
                disabled={personLoading || (!personQuery.trim() && !personPhone.trim())}
                className="px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-black font-semibold text-sm rounded-lg transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
              >
                {personLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : <UserSearch className="w-4 h-4" />}
                Buscar Redes Sociais, Fotos &amp; Web Aberta
              </button>
            </form>
            {personError && (
              <div className="mt-4 p-3 rounded-lg bg-red-950/40 border border-red-800/60 text-sm text-red-300 flex items-center gap-2">
                <XCircle className="w-4 h-4 shrink-0" />
                <span>{personError}</span>
              </div>
            )}
          </>
        )}
      </div>

      {/* SITE OSINT RESULTS */}
      {mode === 'site' && result && (
        <div className="space-y-4">
          {/* Global Summary / Google Web Index + URLScan */}
          {(result.globalWebIntel?.summary || (result.globalWebIntel?.webHits?.length ?? 0) > 0) && (
            <div className="bg-[#0c120f] border border-emerald-900/60 rounded-xl p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-white">
                  Presença Global na Web Mundial ({result.globalWebIntel?.webHits.length ?? 0} referências indexadas)
                </h2>
                <span className="text-[11px] font-mono text-emerald-400">Índice Web Aberta Mundial</span>
              </div>
              {result.globalWebIntel?.summary && (
                <p className="text-xs text-zinc-200 leading-relaxed bg-[#080d0a] border border-emerald-950/60 rounded-lg p-3 whitespace-pre-line">
                  {result.globalWebIntel.summary}
                </p>
              )}
              {(result.globalWebIntel?.webHits.length ?? 0) > 0 && (
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2">
                  {result.globalWebIntel!.webHits.map((hit, idx) => (
                    <a
                      key={idx}
                      href={hit.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="p-2.5 bg-[#080d0a] hover:bg-[#0e1913] border border-emerald-950/60 hover:border-emerald-500/40 rounded-lg text-xs transition-colors"
                    >
                      <div className="flex items-center justify-between gap-2 text-emerald-400 font-semibold">
                        <span>{hit.platform}</span>
                        <ExternalLink className="w-3 h-3 shrink-0" />
                      </div>
                      <div className="text-zinc-200 truncate mt-0.5">{hit.title}</div>
                      <div className="font-mono text-[10px] text-zinc-500 truncate">{hit.url}</div>
                    </a>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Infrastructure: RDAP, GeoIP, BGP RIPEstat, Wayback, Subdomains */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-4">
              <h2 className="text-sm font-semibold text-zinc-100">Resolução, RDAP, BGP RIPEstat e Arquivo Histórico</h2>
              <div className="grid grid-cols-2 gap-3 text-xs">
                <div>
                  <div className="text-zinc-500">Alvo</div>
                  <div className="font-mono text-emerald-300 mt-0.5">{result.target}</div>
                </div>
                <div>
                  <div className="text-zinc-500">Duração Total</div>
                  <div className="font-mono text-zinc-200 tabular-nums mt-0.5">{result.durationMs} ms</div>
                </div>
                <div className="col-span-2">
                  <div className="text-zinc-500">IPs Resolvidos &amp; Reverse DNS</div>
                  <div className="font-mono text-zinc-200 mt-0.5">
                    {result.resolvedIps.map((i) => i.address).join(', ') || '—'}
                    {result.reverseDns.length > 0 ? ` (PTR: ${result.reverseDns.join(', ')})` : ''}
                  </div>
                </div>
                {result.geoIp && (
                  <>
                    <div>
                      <div className="text-zinc-500">Localização</div>
                      <div className="text-zinc-200 mt-0.5">
                        {[result.geoIp.city, result.geoIp.region, result.geoIp.country].filter(Boolean).join(', ')}
                      </div>
                    </div>
                    <div>
                      <div className="text-zinc-500">ASN / ISP</div>
                      <div className="text-zinc-200 mt-0.5">{result.geoIp.as || result.geoIp.isp || '—'}</div>
                    </div>
                  </>
                )}
                {result.bgpInfo?.prefix && (
                  <div>
                    <div className="text-zinc-500">Prefixo BGP (RIPEstat)</div>
                    <div className="font-mono text-zinc-200 mt-0.5">
                      {result.bgpInfo.prefix} {result.bgpInfo.asns?.length ? `(AS${result.bgpInfo.asns.join(', AS')})` : ''}
                    </div>
                  </div>
                )}
                {result.wayback && (
                  <div>
                    <div className="text-zinc-500">Wayback Machine</div>
                    <div className="mt-0.5">
                      {result.wayback.available && result.wayback.snapshotUrl ? (
                        <a
                          href={result.wayback.snapshotUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-emerald-400 hover:underline inline-flex items-center gap-1"
                        >
                          Snapshot ({result.wayback.timestamp?.slice(0, 8)})
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      ) : (
                        <span className="text-zinc-500">Sem captura recente</span>
                      )}
                    </div>
                  </div>
                )}
              </div>

              <div className="pt-3 border-t border-emerald-950/60">
                <h3 className="text-xs font-semibold text-zinc-300 mb-2">Registo RDAP</h3>
                <dl className="grid grid-cols-2 gap-2 text-xs">
                  <div>
                    <dt className="text-zinc-500">Entidade</dt>
                    <dd className="font-mono text-zinc-200">{result.rdap.name || result.rdap.handle || '—'}</dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">Registrar</dt>
                    <dd className="text-zinc-200">{result.rdap.registrar || '—'}</dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">Criado</dt>
                    <dd className="font-mono text-zinc-300">{result.rdap.created?.slice(0, 10) || '—'}</dd>
                  </div>
                  <div>
                    <dt className="text-zinc-500">Expira</dt>
                    <dd className="font-mono text-zinc-300">{result.rdap.expires?.slice(0, 10) || '—'}</dd>
                  </div>
                </dl>
              </div>
            </div>

            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
              <h2 className="text-sm font-semibold text-zinc-100">
                Subdomínios Multi-Fonte ({result.subdomains.length} — CertSpotter · HackerTarget · URLScan)
              </h2>
              {result.subdomains.length === 0 ? (
                <p className="text-xs text-zinc-500">Nenhum subdomínio adicional encontrado nas fontes consultadas.</p>
              ) : (
                <div className="max-h-44 overflow-y-auto bg-[#070b09] p-3 rounded-lg border border-emerald-950/50 grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-xs font-mono text-emerald-300">
                  {result.subdomains.map((sub) => (
                    <div key={sub} className="truncate">{sub}</div>
                  ))}
                </div>
              )}

              <div className="pt-2 border-t border-emerald-950/50 text-xs font-mono space-y-1">
                <div><span className="text-emerald-400">NS:</span> {result.dnsRecords.NS.join(', ') || '—'}</div>
                <div><span className="text-emerald-400">MX:</span> {result.dnsRecords.MX.map((m) => m.exchange).join(', ') || '—'}</div>
                <div><span className="text-emerald-400">TXT ({result.dnsRecords.TXT.length}):</span> {result.dnsRecords.TXT.slice(0, 2).join(' | ') || '—'}</div>
                <div>
                  <span className="text-emerald-400">Descoberta:</span>{' '}
                  robots.txt ({result.wellKnown.robotsTxtPresent ? 'Sim' : 'Não'}) · sitemap.xml ({result.wellKnown.sitemapPresent ? `${result.wellKnown.sitemapUrlsCount ?? 0} URLs` : 'Não'}) · security.txt ({result.wellKnown.securityTxtPresent ? 'Sim' : 'Não'})
                </div>
              </div>
            </div>
          </div>

          {/* Deep Whole-Site Crawl Pages & Surface Map */}
          {(result.crawledPages?.length ?? 0) > 0 && (
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-zinc-100">
                  Varredura Completa do Site — Páginas Basculhadas ({result.crawledPages!.length})
                </h2>
                <div className="text-xs font-mono text-zinc-400 tabular-nums">
                  {result.siteIntel.internalRoutes?.length ?? 0} rotas · {result.siteIntel.jsEndpoints?.length ?? 0} endpoints JS · {result.siteIntel.documents?.length ?? 0} documentos · {result.siteIntel.externalDomains?.length ?? 0} domínios externos
                </div>
              </div>

              <div className="overflow-x-auto max-h-56 overflow-y-auto border border-emerald-950/60 rounded-lg bg-[#070b09]">
                <table className="w-full text-xs text-left">
                  <thead className="text-zinc-500 border-b border-emerald-950/60 bg-[#090f0c] sticky top-0">
                    <tr>
                      <th className="py-2 px-3">URL Basculhado</th>
                      <th className="py-2 px-3">HTTP</th>
                      <th className="py-2 px-3">Título</th>
                      <th className="py-2 px-3">E-mails</th>
                      <th className="py-2 px-3">Links</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-emerald-950/40 font-mono">
                    {result.crawledPages!.map((pg, idx) => (
                      <tr key={idx}>
                        <td className="py-1.5 px-3 text-emerald-300 max-w-xs truncate">{pg.url}</td>
                        <td className="py-1.5 px-3 text-zinc-200 tabular-nums">{pg.status}</td>
                        <td className="py-1.5 px-3 font-sans text-zinc-300 max-w-xs truncate">{pg.title || '—'}</td>
                        <td className="py-1.5 px-3 text-zinc-300 tabular-nums">{pg.emailsCount}</td>
                        <td className="py-1.5 px-3 text-zinc-400 tabular-nums">{pg.linksCount}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
                <div>
                  <div className="text-zinc-400 font-semibold mb-1.5">
                    Rotas Internas &amp; Endpoints JS ({(result.siteIntel.internalRoutes?.length ?? 0) + (result.siteIntel.jsEndpoints?.length ?? 0)})
                  </div>
                  <div className="max-h-36 overflow-y-auto bg-[#070b09] p-2.5 rounded-lg border border-emerald-950/50 font-mono space-y-1 text-zinc-300">
                    {(result.siteIntel.jsEndpoints || []).map((ep) => (
                      <div key={`ep-${ep}`} className="text-amber-300 truncate">[API/JS] {ep}</div>
                    ))}
                    {(result.siteIntel.internalRoutes || []).slice(0, 30).map((rt) => (
                      <div key={`rt-${rt}`} className="truncate">{rt}</div>
                    ))}
                    {(result.siteIntel.internalRoutes?.length ?? 0) === 0 && (result.siteIntel.jsEndpoints?.length ?? 0) === 0 && (
                      <div className="text-zinc-500">Sem rotas adicionais.</div>
                    )}
                  </div>
                </div>

                <div>
                  <div className="text-zinc-400 font-semibold mb-1.5">
                    Documentos &amp; Ficheiros Ligados ({result.siteIntel.documents?.length ?? 0})
                  </div>
                  <div className="max-h-36 overflow-y-auto bg-[#070b09] p-2.5 rounded-lg border border-emerald-950/50 font-mono space-y-1">
                    {(result.siteIntel.documents?.length ?? 0) === 0 ? (
                      <div className="text-zinc-500">Nenhum PDF/XML/DOC encontrado nos links.</div>
                    ) : (
                      result.siteIntel.documents!.map((doc) => (
                        <a
                          key={doc}
                          href={doc}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="block text-emerald-400 hover:underline truncate"
                        >
                          {doc}
                        </a>
                      ))
                    )}
                  </div>
                </div>

                <div>
                  <div className="text-zinc-400 font-semibold mb-1.5">
                    Domínios Externos Referenciados ({result.siteIntel.externalDomains?.length ?? 0})
                  </div>
                  <div className="max-h-36 overflow-y-auto bg-[#070b09] p-2.5 rounded-lg border border-emerald-950/50 font-mono space-y-1 text-zinc-300">
                    {(result.siteIntel.externalDomains?.length ?? 0) === 0 ? (
                      <div className="text-zinc-500">Nenhum domínio externo detetado.</div>
                    ) : (
                      result.siteIntel.externalDomains!.map((dom) => (
                        <div key={dom} className="truncate">{dom}</div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* URLScan.io Global Captures */}
          {(result.urlScanHits?.length ?? 0) > 0 && (
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
              <h2 className="text-sm font-semibold text-zinc-100">
                Registos Globais no URLScan.io ({result.urlScanHits!.length})
              </h2>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2.5 text-xs">
                {result.urlScanHits!.slice(0, 9).map((hit, idx) => (
                  <div key={idx} className="p-3 bg-[#080d0a] border border-emerald-950/60 rounded-lg space-y-1">
                    <div className="font-mono text-emerald-300 truncate">{hit.url}</div>
                    <div className="text-zinc-300 truncate">{hit.title || 'Sem título'}</div>
                    <div className="text-[11px] font-mono text-zinc-500">
                      {[hit.ip, hit.country, hit.server].filter(Boolean).join(' · ') || 'URLScan'}
                    </div>
                    {hit.reportUrl && (
                      <a
                        href={hit.reportUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-emerald-400 hover:underline inline-flex items-center gap-1 pt-0.5"
                      >
                        Ver Relatório URLScan <ExternalLink className="w-3 h-3" />
                      </a>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Site Extracted Contacts, Socials & Photos */}
          <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-4">
            <h2 className="text-sm font-semibold text-zinc-100">
              Contactos, Redes Sociais e Imagens Extraídas de Todo o Site
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
              <div>
                <div className="text-zinc-400 font-semibold mb-1.5">E-mails Publicados ({result.siteIntel.emails.length})</div>
                {result.siteIntel.emails.length === 0 ? (
                  <p className="text-zinc-500">Nenhum encontrado nas páginas basculhadas.</p>
                ) : (
                  <ul className="space-y-1 font-mono text-emerald-300 max-h-44 overflow-y-auto">
                    {result.siteIntel.emails.map((em) => (
                      <li key={em} className="truncate">{em}</li>
                    ))}
                  </ul>
                )}
              </div>
              <div>
                <div className="text-zinc-400 font-semibold mb-1.5">Telefones Publicados ({result.siteIntel.phones.length})</div>
                {result.siteIntel.phones.length === 0 ? (
                  <p className="text-zinc-500">Nenhum encontrado nas páginas basculhadas.</p>
                ) : (
                  <ul className="space-y-1 font-mono text-zinc-200 max-h-44 overflow-y-auto">
                    {result.siteIntel.phones.map((ph) => (
                      <li key={ph}>{ph}</li>
                    ))}
                  </ul>
                )}
              </div>
              <div>
                <div className="text-zinc-400 font-semibold mb-1.5">Redes Sociais Ligadas ({result.siteIntel.socialLinks.length})</div>
                {result.siteIntel.socialLinks.length === 0 ? (
                  <p className="text-zinc-500">Nenhuma ligação social encontrada.</p>
                ) : (
                  <ul className="space-y-1 max-h-44 overflow-y-auto">
                    {result.siteIntel.socialLinks.map((s, idx) => (
                      <li key={idx} className="truncate">
                        <a
                          href={s.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-emerald-400 hover:underline inline-flex items-center gap-1"
                        >
                          {s.platform}: {s.url}
                          <ExternalLink className="w-3 h-3 shrink-0" />
                        </a>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>

            {result.siteIntel.images.length > 0 && (
              <div className="pt-3 border-t border-emerald-950/50">
                <div className="text-xs font-semibold text-zinc-400 mb-2">Imagens Encontradas no Site ({result.siteIntel.images.length})</div>
                <div className="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-6 gap-2.5">
                  {result.siteIntel.images.map((img, i) => (
                    <a
                      key={i}
                      href={img}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="bg-[#070b09] border border-emerald-950/60 rounded-lg p-1.5 flex items-center justify-center h-20 overflow-hidden hover:border-emerald-500/50"
                    >
                      <img src={img} alt="Imagem do site" referrerPolicy="no-referrer" className="max-h-full max-w-full object-contain" />
                    </a>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* PERSON OSINT RESULTS */}
      {mode === 'person' && personResult && (
        <div className="space-y-4">
          {/* Global Social Networks (Facebook, Instagram, TikTok, X, LinkedIn, Threads) */}
          {(personResult.globalSocialIntel?.summary || (personResult.globalSocialIntel?.discoveredLinks?.length ?? 0) > 0) && (
            <div className="bg-[#0c120f] border border-emerald-900/60 rounded-xl p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-white">
                  Redes Sociais Mundiais (Facebook · Instagram · TikTok · X · LinkedIn · Web Aberta)
                </h2>
                <span className="text-xs font-mono text-emerald-400 tabular-nums">
                  {personResult.globalSocialIntel?.discoveredLinks.length ?? 0} resultados indexados
                </span>
              </div>
              {personResult.globalSocialIntel?.summary && (
                <p className="text-xs text-zinc-200 leading-relaxed bg-[#080d0a] border border-emerald-950/60 rounded-lg p-3 whitespace-pre-line">
                  {personResult.globalSocialIntel.summary}
                </p>
              )}
              {(personResult.globalSocialIntel?.discoveredLinks.length ?? 0) > 0 && (
                <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2.5">
                  {personResult.globalSocialIntel!.discoveredLinks.map((lnk, idx) => (
                    <a
                      key={idx}
                      href={lnk.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="p-3 bg-[#080d0a] hover:bg-[#0e1913] border border-emerald-800/50 rounded-lg text-xs transition-colors"
                    >
                      <div className="flex items-center justify-between gap-2 text-emerald-400 font-semibold">
                        <span>{lnk.platform}</span>
                        <ExternalLink className="w-3.5 h-3.5 shrink-0" />
                      </div>
                      <div className="text-zinc-200 truncate mt-0.5">{lnk.title}</div>
                      <div className="font-mono text-[10px] text-zinc-500 truncate mt-0.5">{lnk.url}</div>
                    </a>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Sherlock Social & Dev Platforms */}
          <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
              <h2 className="text-sm font-semibold text-zinc-100">
                Motor Sherlock Direto (23 Plataformas) —{' '}
                <span className="font-mono text-emerald-400">@{personResult.usernameUsed || personResult.query}</span>
              </h2>
              <span className="text-xs font-mono text-zinc-400 tabular-nums">
                {personResult.socialProfiles.filter((p) => p.found).length} / {personResult.socialProfiles.length} encontrados · {personResult.durationMs} ms
              </span>
            </div>

            {personResult.socialProfiles.filter((p) => p.found).length === 0 ? (
              <p className="text-xs text-zinc-400">
                Nenhum perfil exato encontrado com o username "{personResult.usernameUsed}" nas 23 plataformas diretas. Verifique os resultados globais de Facebook/Instagram/TikTok acima ou os links abaixo.
              </p>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
                {personResult.socialProfiles
                  .filter((p) => p.found)
                  .map((p) => (
                    <a
                      key={p.platform}
                      href={p.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="p-3.5 bg-[#080d0a] hover:bg-[#0e1913] border border-emerald-800/50 rounded-xl flex items-start gap-3 transition-colors"
                    >
                      {p.avatarUrl ? (
                        <img
                          src={p.avatarUrl}
                          alt={p.displayName || p.platform}
                          referrerPolicy="no-referrer"
                          className="w-12 h-12 rounded-lg object-cover border border-emerald-700/40 shrink-0 bg-[#050806]"
                        />
                      ) : (
                        <div className="w-12 h-12 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400 font-bold text-sm shrink-0">
                          {p.platform.slice(0, 2).toUpperCase()}
                        </div>
                      )}
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-emerald-400">{p.platform}</span>
                          <ExternalLink className="w-3.5 h-3.5 text-zinc-500 shrink-0" />
                        </div>
                        <div className="text-sm font-medium text-white truncate">{p.displayName || personResult.usernameUsed}</div>
                        {p.bio && <div className="text-xs text-zinc-400 line-clamp-2 mt-0.5">{p.bio}</div>}
                        {p.extra && <div className="text-[11px] font-mono text-zinc-500 mt-1 truncate">{p.extra}</div>}
                      </div>
                    </a>
                  ))}
              </div>
            )}

            {/* Checked platforms summary */}
            <div className="mt-4 pt-3 border-t border-emerald-950/50 flex flex-wrap gap-x-4 gap-y-1 text-[11px] font-mono text-zinc-500">
              <span>Não encontrados nas diretas:</span>
              {personResult.socialProfiles
                .filter((p) => !p.found)
                .map((p) => (
                  <span key={p.platform}>{p.platform}</span>
                ))}
            </div>
          </div>

          {/* Public Photos Gallery */}
          {personResult.publicPhotos.length > 0 && (
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
              <div className="flex items-center gap-2 mb-3">
                <ImageIcon className="w-4 h-4 text-emerald-400" />
                <h2 className="text-sm font-semibold text-zinc-100">
                  Fotos e Avatares Públicos Encontrados ({personResult.publicPhotos.length})
                </h2>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-6 gap-3">
                {personResult.publicPhotos.map((ph, idx) => (
                  <a
                    key={idx}
                    href={ph.pageUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="bg-[#080d0a] border border-emerald-950/60 hover:border-emerald-500/50 rounded-xl overflow-hidden flex flex-col transition-colors"
                  >
                    <div className="h-28 bg-[#050806] flex items-center justify-center overflow-hidden">
                      <img
                        src={ph.imageUrl}
                        alt={ph.title}
                        referrerPolicy="no-referrer"
                        className="w-full h-full object-cover"
                      />
                    </div>
                    <div className="p-2 text-[11px]">
                      <div className="text-emerald-400 font-semibold truncate">{ph.source}</div>
                      <div className="text-zinc-300 truncate">{ph.title}</div>
                    </div>
                  </a>
                ))}
              </div>
            </div>
          )}

          {/* Similar Gmail / Email Verification & Phone Analysis */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {personResult.emailChecks.length > 0 && (
              <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
                <div className="flex items-center gap-2 mb-3">
                  <Mail className="w-4 h-4 text-emerald-400" />
                  <h2 className="text-sm font-semibold text-zinc-100">
                    Gmail e E-mails Parecidos (Verificação Gravatar · OpenPGP · MX)
                  </h2>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="text-zinc-500 border-b border-emerald-950/60">
                      <tr>
                        <th className="py-2 pr-3">E-mail Candidato</th>
                        <th className="py-2 pr-3">MX</th>
                        <th className="py-2 pr-3">Gravatar</th>
                        <th className="py-2">OpenPGP</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-emerald-950/40 font-mono">
                      {personResult.emailChecks.map((ec) => (
                        <tr key={ec.email}>
                          <td className="py-2 pr-3 text-zinc-200">{ec.email}</td>
                          <td className={`py-2 pr-3 ${ec.mxValid ? 'text-emerald-400' : 'text-zinc-500'}`}>
                            {ec.mxValid ? 'OK' : 'Não'}
                          </td>
                          <td className="py-2 pr-3">
                            {ec.gravatarFound ? (
                              <a
                                href={ec.gravatarProfileUrl || '#'}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="text-emerald-300 hover:underline inline-flex items-center gap-1"
                              >
                                {ec.gravatarName || 'Perfil Ativo'}
                              </a>
                            ) : (
                              <span className="text-zinc-500">—</span>
                            )}
                          </td>
                          <td className={ec.openPgpFound ? 'text-emerald-400' : 'text-zinc-500'}>
                            {ec.openPgpFound ? 'Chave Pública' : '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-4">
              {personResult.phoneAnalysis && (
                <div>
                  <div className="flex items-center gap-2 mb-2">
                    <Phone className="w-4 h-4 text-emerald-400" />
                    <h2 className="text-sm font-semibold text-zinc-100">Análise de Número Publicado (PhoneInfoga)</h2>
                  </div>
                  <div className="grid grid-cols-2 gap-2 text-xs bg-[#080d0a] p-3 rounded-lg border border-emerald-950/60">
                    <div>
                      <div className="text-zinc-500">E.164 Normalizado</div>
                      <div className="font-mono text-emerald-300">{personResult.phoneAnalysis.e164}</div>
                    </div>
                    <div>
                      <div className="text-zinc-500">País / Prefixo</div>
                      <div className="text-zinc-200">{personResult.phoneAnalysis.countryGuess}</div>
                    </div>
                    <div className="col-span-2 flex flex-wrap gap-3 pt-1">
                      <a
                        href={personResult.phoneAnalysis.whatsappLink}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-emerald-400 hover:underline inline-flex items-center gap-1"
                      >
                        Verificar WhatsApp Público <ExternalLink className="w-3 h-3" />
                      </a>
                      <a
                        href={personResult.phoneAnalysis.telegramHint}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-emerald-400 hover:underline inline-flex items-center gap-1"
                      >
                        Verificar Telegram Público <ExternalLink className="w-3 h-3" />
                      </a>
                    </div>
                  </div>
                </div>
              )}

              <div>
                <h2 className="text-sm font-semibold text-zinc-100 mb-2">
                  Motores de Busca da Web Aberta (Surface Web — Sem Dark/Deep Web)
                </h2>
                <div className="space-y-2">
                  {personResult.surfaceDorks.map((d, idx) => (
                    <a
                      key={idx}
                      href={d.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="block p-2.5 bg-[#080d0a] hover:bg-[#0e1913] border border-emerald-950/60 hover:border-emerald-500/40 rounded-lg text-xs transition-colors"
                    >
                      <div className="flex items-center justify-between text-emerald-400 font-medium">
                        <span>{d.label} ({d.engine})</span>
                        <ExternalLink className="w-3.5 h-3.5 shrink-0" />
                      </div>
                      <div className="font-mono text-[11px] text-zinc-400 truncate mt-0.5">{d.query}</div>
                    </a>
                  ))}
                </div>
              </div>
            </div>
          </div>

          {/* Knowledge & Wikipedia / GitHub Search Matches */}
          {(personResult.knowledgeSummary.abstract ||
            personResult.knowledgeSummary.wikiResults.length > 0 ||
            personResult.githubSearchMatches.length > 0) && (
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
              <h2 className="text-sm font-semibold text-zinc-100">Referências Públicas Indexadas</h2>
              {personResult.knowledgeSummary.abstract && (
                <div className="p-3 bg-[#080d0a] border border-emerald-950/50 rounded-lg text-xs text-zinc-300">
                  <div className="font-semibold text-white mb-1">{personResult.knowledgeSummary.title}</div>
                  <p>{personResult.knowledgeSummary.abstract}</p>
                </div>
              )}
              {personResult.knowledgeSummary.wikiResults.length > 0 && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                  {personResult.knowledgeSummary.wikiResults.map((w, i) => (
                    <a
                      key={i}
                      href={w.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="p-3 bg-[#080d0a] border border-emerald-950/50 hover:border-emerald-500/40 rounded-lg text-xs"
                    >
                      <div className="font-semibold text-emerald-400">{w.title}</div>
                      <div className="text-zinc-400 mt-0.5 line-clamp-2">{w.snippet}</div>
                    </a>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

// ============================================================================
// 2. Network Scanner View (Nmap XML/ARP/ss + Live Public RDAP + ipcalc CIDR)
// ============================================================================

function computeIpCalc(cidrInput: string) {
  const m = cidrInput.trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  const prefix = Number(m[5]);
  if (octets.some((o) => o < 0 || o > 255) || prefix < 0 || prefix > 32) return null;

  const ipInt = ((octets[0] << 24) >>> 0) + (octets[1] << 16) + (octets[2] << 8) + octets[3];
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  const wildcard = (~mask) >>> 0;
  const network = (ipInt & mask) >>> 0;
  const broadcast = (network | wildcard) >>> 0;

  const toIp = (n: number) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  const totalHosts = Math.pow(2, 32 - prefix);
  const usableHosts = prefix >= 31 ? totalHosts : Math.max(0, totalHosts - 2);

  return {
    cidr: `${toIp(network)}/${prefix}`,
    network: toIp(network),
    broadcast: toIp(broadcast),
    netmask: toIp(mask),
    wildcard: toIp(wildcard),
    firstHost: prefix >= 31 ? toIp(network) : toIp(network + 1),
    lastHost: prefix >= 31 ? toIp(broadcast) : toIp(broadcast - 1),
    usableHosts,
  };
}

export const NetworkScannerView: React.FC<ToolProps> = ({ onRecordAnalysis }) => {
  const [rawInput, setRawInput] = useState('');
  const [parsed, setParsed] = useState<{ sourceFormat: string; hosts: ParsedHost[] } | null>(null);
  const [selectedIp, setSelectedIp] = useState<string | null>(null);
  const [publicTarget, setPublicTarget] = useState('');
  const [publicResult, setPublicResult] = useState<OsintResponse | null>(null);
  const [loadingPublic, setLoadingPublic] = useState(false);
  const [errorPublic, setErrorPublic] = useState<string | null>(null);
  const [cidrInput, setCidrInput] = useState('192.168.1.0/24');

  const ipCalcResult = computeIpCalc(cidrInput);

  const handleAnalyzeCapture = (text: string, sourceName = 'Captura colada') => {
    const res = parseNetworkCapture(text);
    setParsed(res);
    setSelectedIp(res.hosts[0]?.ip ?? null);
    if (res.hosts.length > 0) {
      const totalOpen = res.hosts.reduce(
        (acc, h) => acc + h.ports.filter((p) => p.state === 'open').length,
        0
      );
      onRecordAnalysis({
        id: crypto.randomUUID(),
        toolId: 'network',
        toolName: 'Network Scanner (Nmap)',
        target: `${sourceName} (${res.sourceFormat})`,
        timestamp: new Date().toISOString(),
        durationMs: 12,
        status: 'completed',
        targetsCount: res.hosts.length,
        findingsCount: totalOpen,
        summary: `${res.hosts.length} hosts identificados · ${totalOpen} portas abertas (${res.sourceFormat})`,
        findings: res.hosts.slice(0, 15).map((h) => ({
          title: `Host ativo: ${h.ip}${h.hostname ? ` (${h.hostname})` : ''}`,
          severity: 'info',
          detail: `${h.ports.filter((p) => p.state === 'open').length} portas abertas${h.os ? ` · SO: ${h.os}` : ''}`,
        })),
      });
    }
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setRawInput(text);
    handleAnalyzeCapture(text, file.name);
  };

  const runPublicLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!publicTarget.trim()) return;
    setLoadingPublic(true);
    setErrorPublic(null);
    try {
      const res = await fetch('/api/osint', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: publicTarget.trim() }),
      });
      const data = (await res.json()) as OsintResponse & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Erro ao consultar rede pública');
      setPublicResult(data);
    } catch (err) {
      setErrorPublic(err instanceof Error ? err.message : 'Erro');
    } finally {
      setLoadingPublic(false);
    }
  };

  const selectedHost = parsed?.hosts.find((h) => h.ip === selectedIp) || null;

  return (
    <div className="space-y-5">
      <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
        <div className="flex items-center gap-2.5 mb-2">
          <Network className="w-5 h-5 text-emerald-400" />
          <h1 className="text-lg font-semibold text-white">Network Scanner (Nmap · ARP · ipcalc)</h1>
        </div>
        <p className="text-sm text-zinc-400 mb-4">
          Importe ficheiros reais de <code className="text-emerald-300">nmap -oX scan.xml</code>, saída normal do Nmap,{' '}
          <code className="text-emerald-300">arp -a</code> ou <code className="text-emerald-300">ss -tulnp</code> do seu Kali Linux para mapear hosts, portas e topologia real.
        </p>

        <div className="flex flex-wrap items-center gap-3 mb-3">
          <label className="px-4 py-2 bg-[#09120d] hover:bg-[#102018] border border-emerald-700/50 rounded-lg text-xs font-medium text-emerald-300 cursor-pointer flex items-center gap-2 transition-colors">
            <Upload className="w-4 h-4" />
            Carregar Ficheiro Nmap XML / TXT / ARP
            <input type="file" accept=".xml,.txt,.log,.gnmap" onChange={handleFileUpload} className="hidden" />
          </label>
          <button
            type="button"
            onClick={() => handleAnalyzeCapture(rawInput)}
            disabled={!rawInput.trim()}
            className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-black font-semibold text-xs rounded-lg transition-colors"
          >
            Processar Saída Colada
          </button>
        </div>

        <textarea
          value={rawInput}
          onChange={(e) => setRawInput(e.target.value)}
          rows={5}
          placeholder="Cole aqui o conteúdo de `nmap -oX resultado.xml ...`, `nmap -sV 192.168.1.0/24`, `arp -a` ou `ss -tulnp`..."
          className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg p-3 text-xs font-mono text-zinc-200 placeholder-zinc-600 focus:border-emerald-500 focus:outline-none"
        />
      </div>

      {parsed && parsed.hosts.length === 0 && (
        <div className="bg-amber-950/30 border border-amber-800/50 rounded-xl p-4 text-sm text-amber-300">
          Não foi possível identificar hosts nesta saída. Formatos suportados: Nmap XML (<code className="font-mono">-oX</code>), Nmap texto normal, <code className="font-mono">ss -tulnp</code> e <code className="font-mono">arp -a</code>.
        </div>
      )}

      {parsed && parsed.hosts.length > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-5 bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
            <h2 className="text-sm font-semibold text-zinc-100 mb-3">
              Mapa de Topologia ({parsed.hosts.length} hosts · {parsed.sourceFormat})
            </h2>
            <svg viewBox="0 0 360 300" className="w-full h-72 bg-[#070b09] rounded-lg border border-emerald-950/50">
              <circle cx="180" cy="150" r="24" fill="#0d2417" stroke="#22c55e" strokeWidth="2" />
              <text x="180" y="153" textAnchor="middle" className="fill-emerald-300 text-[10px] font-mono font-semibold">
                GATEWAY
              </text>
              {parsed.hosts.slice(0, 12).map((h, i, arr) => {
                const angle = (i / arr.length) * Math.PI * 2 - Math.PI / 2;
                const x = 180 + Math.cos(angle) * 108;
                const y = 150 + Math.sin(angle) * 102;
                const active = h.ip === selectedIp;
                return (
                  <g key={h.ip + i} onClick={() => setSelectedIp(h.ip)} className="cursor-pointer">
                    <line
                      x1="180"
                      y1="150"
                      x2={x}
                      y2={y}
                      stroke={active ? '#4ade80' : '#1b3826'}
                      strokeWidth={active ? '2' : '1.2'}
                    />
                    <circle
                      cx={x}
                      cy={y}
                      r={active ? 16 : 13}
                      fill={active ? '#166534' : '#0f1c15'}
                      stroke={active ? '#4ade80' : '#22c55e'}
                      strokeWidth="1.5"
                    />
                    <text x={x} y={y + 3} textAnchor="middle" className="fill-white text-[9px] font-mono">
                      {h.ports.filter((p) => p.state === 'open').length}p
                    </text>
                    <text x={x} y={y + 25} textAnchor="middle" className="fill-zinc-300 text-[9px] font-mono">
                      {h.ip.length > 15 ? h.ip.slice(0, 15) : h.ip}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="lg:col-span-7 bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 flex flex-col">
            <h2 className="text-sm font-semibold text-zinc-100 mb-3">Inventário de Dispositivos</h2>
            <div className="flex flex-wrap gap-2 mb-4">
              {parsed.hosts.map((h) => (
                <button
                  key={h.ip}
                  type="button"
                  onClick={() => setSelectedIp(h.ip)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-mono border transition-colors ${
                    selectedIp === h.ip
                      ? 'bg-emerald-600/20 border-emerald-500 text-emerald-300'
                      : 'bg-[#080d0a] border-emerald-950/60 text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  {h.ip}
                </button>
              ))}
            </div>

            {selectedHost && (
              <div className="space-y-3 flex-1">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs bg-[#080d0a] p-3 rounded-lg border border-emerald-950/50">
                  <div>
                    <div className="text-zinc-500">IP</div>
                    <div className="font-mono text-emerald-300">{selectedHost.ip}</div>
                  </div>
                  <div>
                    <div className="text-zinc-500">Hostname</div>
                    <div className="font-mono text-zinc-200">{selectedHost.hostname || '—'}</div>
                  </div>
                  <div>
                    <div className="text-zinc-500">MAC / Vendor</div>
                    <div className="font-mono text-zinc-200">{selectedHost.mac || '—'}</div>
                  </div>
                  <div>
                    <div className="text-zinc-500">Sistema</div>
                    <div className="text-zinc-200 truncate">{selectedHost.os || '—'}</div>
                  </div>
                </div>

                {selectedHost.ports.length > 0 ? (
                  <div className="overflow-x-auto max-h-60">
                    <table className="w-full text-xs text-left">
                      <thead className="text-zinc-500 border-b border-emerald-950/60">
                        <tr>
                          <th className="py-2 pr-3">Porta</th>
                          <th className="py-2 pr-3">Estado</th>
                          <th className="py-2 pr-3">Serviço</th>
                          <th className="py-2">Versão / Produto</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-emerald-950/40 font-mono">
                        {selectedHost.ports.map((p, idx) => (
                          <tr key={idx}>
                            <td className="py-2 pr-3 text-emerald-300 tabular-nums">
                              {p.port}/{p.protocol}
                            </td>
                            <td className="py-2 pr-3 text-zinc-200">{p.state}</td>
                            <td className="py-2 pr-3 text-zinc-200">{p.service}</td>
                            <td className="py-2 text-zinc-400">{p.product || '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="text-xs text-zinc-500">Nenhuma porta registada para este host.</p>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ipcalc CIDR Calculator + Public RDAP */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Calculator className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-zinc-100">Calculadora de Sub-rede CIDR (ipcalc)</h2>
          </div>
          <input
            type="text"
            value={cidrInput}
            onChange={(e) => setCidrInput(e.target.value)}
            placeholder="192.168.1.0/24"
            className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg px-3.5 py-2 text-sm font-mono text-white focus:border-emerald-500 focus:outline-none"
          />
          {ipCalcResult ? (
            <div className="grid grid-cols-2 gap-2 text-xs font-mono bg-[#070b09] p-3 rounded-lg border border-emerald-950/50">
              <div><span className="text-zinc-500">Rede:</span> <span className="text-emerald-300">{ipCalcResult.network}</span></div>
              <div><span className="text-zinc-500">Broadcast:</span> <span className="text-zinc-200">{ipCalcResult.broadcast}</span></div>
              <div><span className="text-zinc-500">Máscara:</span> <span className="text-zinc-200">{ipCalcResult.netmask}</span></div>
              <div><span className="text-zinc-500">Wildcard:</span> <span className="text-zinc-400">{ipCalcResult.wildcard}</span></div>
              <div><span className="text-zinc-500">Hosts:</span> <span className="text-emerald-300 tabular-nums">{ipCalcResult.usableHosts.toLocaleString('pt-PT')}</span></div>
              <div><span className="text-zinc-500">Gama:</span> <span className="text-zinc-200">{ipCalcResult.firstHost}–{ipCalcResult.lastHost}</span></div>
            </div>
          ) : (
            <p className="text-xs text-amber-400">Formato inválido. Use IP/máscara (ex: 10.0.0.0/16).</p>
          )}
        </div>

        <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
          <h2 className="text-sm font-semibold text-zinc-100">Consulta Direta de Bloco IP / ASN Público (RDAP)</h2>
          <form onSubmit={runPublicLookup} className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={publicTarget}
              onChange={(e) => setPublicTarget(e.target.value)}
              placeholder="IP público ou domínio (ex: 1.1.1.1)"
              className="flex-1 bg-[#070b09] border border-emerald-950/80 rounded-lg px-3.5 py-2 text-sm font-mono text-white placeholder-zinc-600 focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={loadingPublic || !publicTarget.trim()}
              className="px-4 py-2 bg-white/10 hover:bg-white/15 disabled:opacity-40 text-white text-xs font-medium rounded-lg transition-colors whitespace-nowrap"
            >
              {loadingPublic ? 'A consultar...' : 'Inspecionar Bloco'}
            </button>
          </form>
          {errorPublic && <p className="text-xs text-red-400">{errorPublic}</p>}
          {publicResult && (
            <div className="grid grid-cols-2 gap-3 text-xs bg-[#070b09] p-3 rounded-lg border border-emerald-950/50">
              <div>
                <div className="text-zinc-500">IP Primário</div>
                <div className="font-mono text-emerald-300">{publicResult.resolvedIps[0]?.address}</div>
              </div>
              <div>
                <div className="text-zinc-500">CIDR</div>
                <div className="font-mono text-zinc-200">{publicResult.rdap.cidr || '—'}</div>
              </div>
              <div>
                <div className="text-zinc-500">ASN / Organização</div>
                <div className="text-zinc-200">{publicResult.geoIp?.as || publicResult.rdap.name || '—'}</div>
              </div>
              <div>
                <div className="text-zinc-500">PTR</div>
                <div className="font-mono text-zinc-200 truncate">{publicResult.reverseDns[0] || '—'}</div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

// ============================================================================
// 3. Web Scanner View (WhatWeb + OWASP Headers + Exposed Directory Audit)
// ============================================================================

export const WebScannerView: React.FC<ToolProps> = ({ onRecordAnalysis }) => {
  const [mode, setMode] = useState<'headers' | 'dirs'>('headers');

  // OWASP / WhatWeb state
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<WebScanResponse | null>(null);

  // Exposed Directory Audit state
  const [dirUrl, setDirUrl] = useState('');
  const [dirProfile, setDirProfile] = useState<DirAuditProfile>('deep');
  const [dirMaxDepth, setDirMaxDepth] = useState<number>(3);
  const [customPathsInput, setCustomPathsInput] = useState('');
  const [dirAuthorized, setDirAuthorized] = useState(false);
  const [dirLoading, setDirLoading] = useState(false);
  const [dirError, setDirError] = useState<string | null>(null);
  const [dirResult, setDirResult] = useState<DirScanResponse | null>(null);
  const [dirFilter, setDirFilter] = useState<'all' | 'exposed' | 'restricted' | 'other'>('all');
  const [showAttackerImpact, setShowAttackerImpact] = useState(false);

  const getHeaderAttackerImpact = (headerName: string) => {
    const key = headerName.toLowerCase();
    if (key.includes('strict-transport-security')) {
      return 'Um hacker na mesma rede Wi-Fi pode tentar forçar o navegador a abrir a versão sem encriptação (HTTP) para espiar senhas ou dados.';
    }
    if (key.includes('content-security-policy')) {
      return 'Se houver alguma brecha para injetar código, um hacker consegue correr scripts no navegador da vítima para roubar a sessão ou alterar a página.';
    }
    if (key.includes('x-frame-options')) {
      return 'Um hacker pode colocar o seu site dentro de uma moldura invisível por cima de outra página para enganar utilizadores e fazê-los clicar em botões sem saber (Clickjacking).';
    }
    if (key.includes('x-content-type-options')) {
      return 'Um hacker pode tentar disfarçar um ficheiro de texto ou imagem para que o navegador o interprete e execute como código perigoso.';
    }
    if (key.includes('referrer-policy')) {
      return 'Ao clicar em links externos, o navegador pode enviar para outros sites o endereço completo da página onde o utilizador estava (podendo vazar parâmetros internos).';
    }
    if (key.includes('permissions-policy')) {
      return 'Scripts externos carregados na página podem tentar pedir acesso a recursos do dispositivo (como câmara, microfone ou localização) sem bloqueio preventivo.';
    }
    return 'A ausência desta proteção reduz as defesas do navegador contra leitura indevida ou interação maliciosa vinda de outros sites abertos.';
  };

  const getDirAttackerImpact = (item: DirAuditEntry) => {
    if (item.directoryListing) {
      return 'Um hacker pode navegar diretamente por esta pasta pública, ver a lista completa de ficheiros e descarregar documentos, backups ou código guardado lá dentro.';
    }
    if (item.category === 'backup' || item.category === 'config') {
      return 'Um hacker pode descarregar este ficheiro para tentar encontrar palavras-passe da base de dados, chaves secretas, configurações internas ou todo o código-fonte do site.';
    }
    if (item.category === 'api') {
      return 'Um hacker pode ver todas as rotas internas da aplicação e descobrir funções que deveriam exigir login ou estar escondidas.';
    }
    return 'Um hacker pode usar o conteúdo encontrado nesta rota para mapear áreas internas do sistema e preparar tentativas de invasão mais precisas.';
  };

  const runScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/web-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: url.trim() }),
      });
      const data = (await res.json()) as WebScanResponse & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Erro ao auditar URL');
      setResult(data);

      const missing = data.headerAudits.filter((h) => !h.present);
      const findings: FindingItem[] = missing.map((m) => ({
        title: `Cabeçalho de segurança ausente: ${m.header}`,
        severity: m.status === 'fail' ? 'medium' : 'low',
        detail: m.description,
        recommendation: m.recommendation,
      }));
      if (!data.isHttps) {
        findings.unshift({
          title: 'Tráfego não cifrado (HTTP)',
          severity: 'high',
          detail: 'O destino final não utiliza HTTPS.',
          recommendation: 'Ative TLS/HTTPS e redirecione HTTP para HTTPS.',
        });
      }

      onRecordAnalysis({
        id: crypto.randomUUID(),
        toolId: 'web',
        toolName: 'Web Scanner (WhatWeb)',
        target: data.finalUrl,
        timestamp: new Date().toISOString(),
        durationMs: data.durationMs,
        status: findings.some((f) => f.severity === 'high' || f.severity === 'medium') ? 'warning' : 'completed',
        score: data.score,
        targetsCount: 1,
        findingsCount: findings.length,
        summary: `HTTP ${data.statusCode} · Nota ${data.grade} (${data.score}%) · ${data.technologies.length} techs · ${missing.length} headers em falta`,
        findings,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro');
    } finally {
      setLoading(false);
    }
  };

  const runDirScan = async (e: React.FormEvent) => {
    e.preventDefault();
    const targetCandidate = dirUrl.trim() || url.trim();
    if (!targetCandidate) return;
    if (!dirUrl.trim()) setDirUrl(targetCandidate);
    setDirLoading(true);
    setDirError(null);
    try {
      const customPaths = customPathsInput
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean)
        .slice(0, 8);

      const res = await fetch('/api/dir-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: targetCandidate,
          profile: dirProfile,
          maxDepth: dirMaxDepth,
          customPaths,
          authorized: dirAuthorized,
        }),
      });
      const data = (await res.json()) as DirScanResponse & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Erro ao procurar diretórios expostos');
      setDirResult(data);
      setDirFilter(data.exposedCount > 0 ? 'exposed' : 'all');

      const significant = data.entries.filter((item) => item.statusGroup === 'exposed' && item.findingTitle);
      const findings: FindingItem[] = significant.map((item) => ({
        title: item.findingTitle || `Caminho acessível: ${item.path}`,
        severity: item.severity,
        detail: item.directoryListing
          ? `${item.evidence || 'Listagem aberta'} (${item.listedEntries.slice(0, 4).join(', ')})`
          : item.evidence || `HTTP ${item.status}`,
        recommendation: item.recommendation || undefined,
      }));

      const hasHighOrCritical = findings.some((f) => f.severity === 'critical' || f.severity === 'high' || f.severity === 'medium');
      onRecordAnalysis({
        id: crypto.randomUUID(),
        toolId: 'web',
        toolName: 'Web Scanner (Diretórios Expostos)',
        target: data.origin,
        timestamp: new Date().toISOString(),
        durationMs: data.durationMs,
        status: hasHighOrCritical ? 'warning' : 'completed',
        targetsCount: data.totalChecked,
        findingsCount: findings.length,
        summary: `${data.exposedCount}/${data.totalChecked} acessíveis · ${data.directoryListingsCount} listagens abertas · ${data.restrictedCount} protegidos`,
        findings,
      });
    } catch (err) {
      setDirError(err instanceof Error ? err.message : 'Erro na auditoria de diretórios');
    } finally {
      setDirLoading(false);
    }
  };

  const filteredDirEntries = (dirResult?.entries || []).filter((entry) => {
    if (dirFilter === 'exposed') return entry.statusGroup === 'exposed' || entry.directoryListing;
    if (dirFilter === 'restricted') return entry.statusGroup === 'restricted' || entry.statusGroup === 'redirect';
    if (dirFilter === 'other') return entry.statusGroup === 'missing' || entry.statusGroup === 'soft404' || entry.statusGroup === 'error';
    return true;
  });

  const severityBadgeClass = (sev: FindingItem['severity']) => {
    if (sev === 'critical') return 'bg-red-500/20 text-red-300 border-red-700/60';
    if (sev === 'high') return 'bg-orange-500/20 text-orange-300 border-orange-700/60';
    if (sev === 'medium') return 'bg-amber-500/20 text-amber-300 border-amber-700/60';
    if (sev === 'low') return 'bg-sky-500/20 text-sky-300 border-sky-700/60';
    return 'bg-zinc-800/70 text-zinc-400 border-zinc-700/60';
  };

  return (
    <div className="space-y-5">
      <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
          <div className="flex items-center gap-2.5">
            {mode === 'headers' ? (
              <Globe className="w-5 h-5 text-emerald-400" />
            ) : (
              <FolderSearch className="w-5 h-5 text-emerald-400" />
            )}
            <div>
              <h1 className="text-lg font-semibold text-white">
                {mode === 'headers'
                  ? 'Web Scanner (WhatWeb · Auditoria Passiva OWASP)'
                  : 'Busca de Diretórios Expostos (Index of / · Backups · Configs)'}
              </h1>
              <p className="text-xs text-zinc-400">
                {mode === 'headers'
                  ? 'Identifica tecnologias web (CMS, frameworks, CDN/WAF), ficheiros padrão publicados, redirecionamentos, flags de cookies e 8 cabeçalhos defensivos OWASP.'
                  : 'Audita diretórios com listagem aberta (Directory Indexing), pastas de backup, ficheiros .git/.env, APIs e rotas em robots.txt com calibração automática anti Soft-404.'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1 p-1 bg-[#070b09] border border-emerald-950/70 rounded-lg shrink-0">
            <button
              type="button"
              onClick={() => setMode('headers')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                mode === 'headers' ? 'bg-emerald-600 text-black font-semibold' : 'text-zinc-400 hover:text-white'
              }`}
            >
              Auditoria OWASP
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('dirs');
                if (!dirUrl && url) setDirUrl(url);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                mode === 'dirs' ? 'bg-emerald-600 text-black font-semibold' : 'text-zinc-400 hover:text-white'
              }`}
            >
              Diretórios Expostos
            </button>
          </div>
        </div>

        {mode === 'headers' ? (
          <>
            <form onSubmit={runScan} className="flex flex-col sm:flex-row gap-3">
              <input
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://example.com"
                className="flex-1 bg-[#070b09] border border-emerald-950/80 focus:border-emerald-500 rounded-lg px-3.5 py-2.5 text-sm font-mono text-white placeholder-zinc-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={loading || !url.trim()}
                className="px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-black font-semibold text-sm rounded-lg transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
              >
                {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Globe className="w-4 h-4" />}
                Analisar Aplicação Web
              </button>
            </form>

            {error && (
              <div className="mt-4 p-3 rounded-lg bg-red-950/40 border border-red-800/60 text-sm text-red-300">
                {error}
              </div>
            )}
          </>
        ) : (
          <>
            <form onSubmit={runDirScan} className="space-y-3">
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
                <div className="lg:col-span-4">
                  <label className="block text-xs text-zinc-400 mb-1">URL do Alvo Autorizado</label>
                  <input
                    type="text"
                    value={dirUrl}
                    onChange={(e) => setDirUrl(e.target.value)}
                    placeholder="https://example.com"
                    className="w-full bg-[#070b09] border border-emerald-950/80 focus:border-emerald-500 rounded-lg px-3.5 py-2 text-sm font-mono text-white placeholder-zinc-500 focus:outline-none"
                  />
                </div>
                <div className="lg:col-span-3">
                  <label className="block text-xs text-zinc-400 mb-1">Perfil de Auditoria</label>
                  <select
                    value={dirProfile}
                    onChange={(e) => setDirProfile(e.target.value as DirAuditProfile)}
                    className="w-full bg-[#070b09] border border-emerald-950/80 focus:border-emerald-500 rounded-lg px-3 py-2 text-sm text-white focus:outline-none"
                  >
                    <option value="deep">Busca Profunda (Recursiva · HTML · Sitemap)</option>
                    <option value="all">Padrão Equilibrado (+robots.txt)</option>
                    <option value="standard">Listagens &amp; Metadados (/uploads, /backup)</option>
                    <option value="backups">Repositórios &amp; Backups (.git, .env, .sql)</option>
                    <option value="dev">APIs &amp; Dev (/swagger, /graphql, /metrics)</option>
                  </select>
                </div>
                <div className="lg:col-span-2">
                  <label className="block text-xs text-zinc-400 mb-1">Profundidade</label>
                  <select
                    value={dirMaxDepth}
                    onChange={(e) => setDirMaxDepth(Number(e.target.value))}
                    className="w-full bg-[#070b09] border border-emerald-950/80 focus:border-emerald-500 rounded-lg px-3 py-2 text-sm text-white focus:outline-none"
                  >
                    <option value={1}>1 nível</option>
                    <option value={2}>2 níveis</option>
                    <option value={3}>3 níveis (Máx)</option>
                  </select>
                </div>
                <div className="lg:col-span-3">
                  <label className="block text-xs text-zinc-400 mb-1">Caminhos Extras (máx. 10)</label>
                  <input
                    type="text"
                    value={customPathsInput}
                    onChange={(e) => setCustomPathsInput(e.target.value)}
                    placeholder="/staging/, /docs/, /portal/"
                    className="w-full bg-[#070b09] border border-emerald-950/80 focus:border-emerald-500 rounded-lg px-3.5 py-2 text-sm font-mono text-white placeholder-zinc-600 focus:outline-none"
                  />
                </div>
              </div>

              <label className="flex items-center gap-2.5 text-xs text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={dirAuthorized}
                  onChange={(e) => setDirAuthorized(e.target.checked)}
                  className="rounded border-emerald-700 bg-[#070b09] text-emerald-500 focus:ring-emerald-500"
                />
                Confirmo que possuo autorização explícita para executar auditoria profunda de diretórios neste alvo.
              </label>

              <button
                type="submit"
                disabled={dirLoading || !dirUrl.trim() || !dirAuthorized}
                className="px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-black font-semibold text-sm rounded-lg transition-colors flex items-center gap-2 whitespace-nowrap"
              >
                {dirLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : <FolderSearch className="w-4 h-4" />}
                {dirProfile === 'deep' ? 'Executar Busca Profunda de Diretórios' : 'Procurar Diretórios Expostos'}
              </button>
            </form>

            {dirError && (
              <div className="mt-4 p-3 rounded-lg bg-red-950/40 border border-red-800/60 text-sm text-red-300">
                {dirError}
              </div>
            )}
          </>
        )}
      </div>

      {/* OWASP / WHATWEB RESULTS */}
      {mode === 'headers' && result && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Classificação</div>
              <div className="text-2xl font-bold text-emerald-400 tabular-nums mt-0.5">
                {result.grade} <span className="text-sm text-zinc-400">({result.score}%)</span>
              </div>
            </div>
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Estado HTTP</div>
              <div className="text-lg font-mono font-semibold text-white tabular-nums mt-1">
                {result.statusCode} {result.statusText}
              </div>
            </div>
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">IP Resolvido</div>
              <div className="text-sm font-mono text-zinc-200 mt-1.5">{result.resolvedIp}</div>
            </div>
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Tecnologias (WhatWeb)</div>
              <div className="text-lg font-mono text-emerald-300 tabular-nums mt-1">{result.technologies.length}</div>
            </div>
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Latência</div>
              <div className="text-lg font-mono text-zinc-200 tabular-nums mt-1">{result.durationMs} ms</div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
              <h2 className="text-sm font-semibold text-zinc-100 mb-3">
                Tecnologias Detetadas — WhatWeb ({result.technologies.length})
              </h2>
              {result.technologies.length === 0 ? (
                <p className="text-xs text-zinc-500">Nenhuma assinatura tecnológica exposta nos cabeçalhos ou HTML.</p>
              ) : (
                <div className="divide-y divide-emerald-950/40 text-xs">
                  {result.technologies.map((t, i) => (
                    <div key={i} className="py-2 flex items-center justify-between gap-3">
                      <div>
                        <span className="font-semibold text-emerald-300">{t.name}</span>
                        <span className="text-zinc-500 ml-2">· {t.category}</span>
                      </div>
                      <span className="font-mono text-zinc-400 text-[11px] truncate max-w-[200px]">{t.evidence}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
              <h2 className="text-sm font-semibold text-zinc-100 mb-3">Ficheiros de Metadados Descobertos</h2>
              <div className="divide-y divide-emerald-950/40 text-xs font-mono">
                {result.discoveredPaths.map((p) => (
                  <div key={p.path} className="py-2 flex items-center justify-between">
                    <span className="text-zinc-200">{p.path}</span>
                    <span className={p.present ? 'text-emerald-400' : 'text-zinc-500'}>
                      {p.present ? `HTTP ${p.status} (Disponível)` : p.status ? `HTTP ${p.status}` : 'Ausente'}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
              <h2 className="text-sm font-semibold text-zinc-100">Cabeçalhos de Segurança HTTP</h2>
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
            </div>
            <div className="divide-y divide-emerald-950/50">
              {result.headerAudits.map((h) => (
                <div key={h.header} className="py-3">
                  <div className="flex items-center gap-2">
                    {h.status === 'pass' ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                    ) : h.status === 'warn' ? (
                      <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                    ) : (
                      <XCircle className="w-4 h-4 text-red-400 shrink-0" />
                    )}
                    <span className="font-mono text-xs font-semibold text-white">{h.header}</span>
                    <span className="text-xs text-zinc-500">· {h.present ? 'Presente' : 'Ausente'}</span>
                  </div>
                  <p className="text-xs text-zinc-400 mt-1">{h.present ? h.description : h.recommendation}</p>
                  {showAttackerImpact && !h.present && (
                    <p className="text-xs text-amber-300/90 mt-1">
                      <span className="font-semibold">O que um hacker pode fazer:</span> {getHeaderAttackerImpact(h.header)}
                    </p>
                  )}
                  {h.value && (
                    <div className="mt-1 font-mono text-[11px] text-emerald-300/90 break-all bg-[#070b09] px-2.5 py-1 rounded">
                      {h.value}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>

          {result.cookies.length > 0 && (
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
              <h2 className="text-sm font-semibold text-zinc-100 mb-3">Auditoria de Cookies ({result.cookies.length})</h2>
              <table className="w-full text-xs text-left">
                <thead className="text-zinc-500 border-b border-emerald-950/60">
                  <tr>
                    <th className="py-2">Cookie</th>
                    <th className="py-2">HttpOnly</th>
                    <th className="py-2">Secure</th>
                    <th className="py-2">SameSite</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-emerald-950/40 font-mono">
                  {result.cookies.map((c, idx) => (
                    <tr key={idx}>
                      <td className="py-2 text-zinc-200">{c.name}</td>
                      <td className={`py-2 ${c.httpOnly ? 'text-emerald-400' : 'text-red-400'}`}>
                        {c.httpOnly ? 'Sim' : 'Não'}
                      </td>
                      <td className={`py-2 ${c.secure ? 'text-emerald-400' : 'text-red-400'}`}>
                        {c.secure ? 'Sim' : 'Não'}
                      </td>
                      <td className="py-2 text-zinc-300">{c.sameSite || 'Não definido'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* EXPOSED DIRECTORY AUDIT RESULTS */}
      {mode === 'dirs' && dirResult && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Caminhos Auditados</div>
              <div className="text-2xl font-bold text-white tabular-nums mt-0.5">{dirResult.totalChecked}</div>
            </div>
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Acessíveis (HTTP 2xx)</div>
              <div className={`text-2xl font-bold tabular-nums mt-0.5 ${dirResult.exposedCount > 0 ? 'text-amber-400' : 'text-emerald-400'}`}>
                {dirResult.exposedCount}
              </div>
            </div>
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Listagens Abertas</div>
              <div className={`text-2xl font-bold tabular-nums mt-0.5 ${dirResult.directoryListingsCount > 0 ? 'text-red-400' : 'text-emerald-400'}`}>
                {dirResult.directoryListingsCount}
              </div>
            </div>
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Protegidos (401/403)</div>
              <div className="text-2xl font-bold text-emerald-300 tabular-nums mt-0.5">{dirResult.restrictedCount}</div>
            </div>
            <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4">
              <div className="text-xs text-zinc-500">Latência Total</div>
              <div className="text-lg font-mono text-zinc-200 tabular-nums mt-1">{dirResult.durationMs} ms</div>
            </div>
          </div>

          <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="space-y-1">
              <div>
                <span className="text-zinc-500">Origem:</span>{' '}
                <span className="font-mono text-emerald-300">{dirResult.origin}</span>{' '}
                <span className="font-mono text-zinc-500">({dirResult.resolvedIp})</span>
              </div>
              <div className="text-zinc-400">
                Calibração Soft-404:{' '}
                {dirResult.soft404Detected ? (
                  <span className="text-amber-300">
                    Catch-all SPA detetado (HTTP {dirResult.baselineStatus} em rota inexistente — falsos positivos filtrados)
                  </span>
                ) : (
                  <span className="text-emerald-400">
                    Resposta padrão HTTP {dirResult.baselineStatus || 404} para caminhos inexistentes
                  </span>
                )}
              </div>
              {dirResult.robotsDisallowedFound.length > 0 && (
                <div className="text-zinc-400 font-mono">
                  robots.txt Disallow auditados ({dirResult.robotsDisallowedFound.length}): {dirResult.robotsDisallowedFound.join(', ')}
                </div>
              )}
              {(dirResult.htmlDirsFound?.length > 0 || dirResult.sitemapDirsFound?.length > 0 || dirResult.recursiveHitsCount > 0) && (
                <div className="text-emerald-300/90 font-mono">
                  Descoberta profunda: {dirResult.htmlDirsFound?.length ?? 0} dirs via HTML · {dirResult.sitemapDirsFound?.length ?? 0} dirs via Sitemap · {dirResult.recursiveHitsCount ?? 0} subdirs recursivos (até {dirResult.maxDepth} níveis)
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-1 p-1 bg-[#070b09] border border-emerald-950/70 rounded-lg">
              {(
                [
                  { id: 'all', label: `Todos (${dirResult.entries.length})` },
                  { id: 'exposed', label: `Expostos (${dirResult.exposedCount})` },
                  { id: 'restricted', label: `Protegidos/Redir (${dirResult.entries.filter((e) => e.statusGroup === 'restricted' || e.statusGroup === 'redirect').length})` },
                  { id: 'other', label: 'Ausentes / Soft-404' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setDirFilter(tab.id)}
                  className={`px-2.5 py-1 text-xs rounded-md transition-colors whitespace-nowrap ${
                    dirFilter === tab.id ? 'bg-emerald-600 text-black font-semibold' : 'text-zinc-400 hover:text-white'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 overflow-x-auto">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
              <h2 className="text-sm font-semibold text-zinc-100">
                Resultados da Auditoria de Diretórios ({filteredDirEntries.length})
              </h2>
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
            </div>
            {filteredDirEntries.length === 0 ? (
              <p className="text-xs text-zinc-500">Nenhum resultado neste filtro.</p>
            ) : (
              <table className="w-full text-xs text-left">
                <thead className="text-zinc-500 border-b border-emerald-950/60">
                  <tr>
                    <th className="py-2 pr-3">Caminho</th>
                    <th className="py-2 pr-3">HTTP</th>
                    <th className="py-2 pr-3">Origem / Nível</th>
                    <th className="py-2 pr-3">Risco</th>
                    <th className="py-2">Evidência / Itens Listados / Recomendação</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-emerald-950/40">
                  {filteredDirEntries.map((item) => (
                    <tr key={item.path} className="align-top">
                      <td className="py-2.5 pr-3 font-mono whitespace-nowrap">
                        {item.statusGroup === 'exposed' ? (
                          <a
                            href={item.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-emerald-300 hover:underline inline-flex items-center gap-1"
                          >
                            {item.path}
                            <ExternalLink className="w-3 h-3 shrink-0" />
                          </a>
                        ) : (
                          <span className="text-zinc-300">{item.path}</span>
                        )}
                      </td>
                      <td
                        className={`py-2.5 pr-3 font-mono tabular-nums font-semibold ${
                          item.statusGroup === 'exposed'
                            ? 'text-amber-300'
                            : item.statusGroup === 'restricted'
                              ? 'text-emerald-400'
                              : 'text-zinc-500'
                        }`}
                      >
                        {item.status || 'ERR'}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-zinc-400 text-[11px] whitespace-nowrap">
                        <span className="uppercase">{item.discoveredVia || item.category}</span>
                        <span className="text-zinc-500"> · N{item.depth ?? 0}</span>
                      </td>
                      <td className="py-2.5 pr-3 whitespace-nowrap">
                        {item.directoryListing ? (
                          <span className="px-2 py-0.5 rounded border bg-red-500/20 text-red-300 border-red-700/60 font-mono text-[11px]">
                            LISTAGEM ABERTA
                          </span>
                        ) : (
                          <span className={`px-2 py-0.5 rounded border font-mono text-[11px] uppercase ${severityBadgeClass(item.severity)}`}>
                            {item.severity}
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 space-y-1">
                        <div className="text-zinc-200">
                          {item.findingTitle ? <span className="font-medium text-white">{item.findingTitle} · </span> : null}
                          <span className="text-zinc-400">{item.evidence || '—'}</span>
                        </div>
                        {item.listedEntries.length > 0 && (
                          <div className="font-mono text-[11px] text-amber-300/90 bg-[#070b09] px-2.5 py-1 rounded border border-amber-900/40">
                            Itens visíveis: {item.listedEntries.join(' · ')}
                          </div>
                        )}
                        {showAttackerImpact && (item.statusGroup === 'exposed' || item.directoryListing) && (
                          <div className="text-[11px] text-amber-300/95 bg-amber-950/20 border border-amber-900/40 rounded px-2.5 py-1">
                            <span className="font-semibold">O que um hacker pode fazer:</span> {getDirAttackerImpact(item)}
                          </div>
                        )}
                        {item.recommendation && (
                          <div className="text-[11px] text-emerald-300/90">
                            Mitigação: {item.recommendation}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

// ============================================================================
// 4. WiFi Analyzer View (Real Wireless Survey Capture Parser)
// ============================================================================

export const WifiAnalyzerView: React.FC<ToolProps> = ({ onRecordAnalysis }) => {
  const [rawWifi, setRawWifi] = useState('');
  const [parsed, setParsed] = useState<{ format: string; networks: WifiAccessPoint[] } | null>(null);

  const runParse = (text: string, source = 'Captura Wi-Fi') => {
    const res = parseWifiOutput(text);
    setParsed(res);
    if (res.networks.length > 0) {
      const risky = res.networks.filter((n) => n.risk === 'critical' || n.risk === 'high');
      const avgScore = Math.max(0, Math.round(100 - (risky.length / res.networks.length) * 100));
      onRecordAnalysis({
        id: crypto.randomUUID(),
        toolId: 'wifi',
        toolName: 'WiFi Analyzer (airodump/nmcli)',
        target: `${source} (${res.format})`,
        timestamp: new Date().toISOString(),
        durationMs: 10,
        status: risky.length > 0 ? 'warning' : 'completed',
        score: avgScore,
        targetsCount: res.networks.length,
        findingsCount: risky.length,
        summary: `${res.networks.length} BSSIDs analisados · ${risky.length} com cifragem fraca/aberta`,
        findings: risky.map((r) => ({
          title: `Rede insegura: ${r.ssid} (${r.bssid})`,
          severity: r.risk === 'critical' ? 'high' : 'medium',
          detail: `${r.security} · Canal ${r.channel} (${r.band})`,
          recommendation: r.riskNote,
        })),
      });
    }
  };

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const text = await f.text();
    setRawWifi(text);
    runParse(text, f.name);
  };

  const channelCounts = new Map<number, number>();
  parsed?.networks.forEach((n) => {
    if (n.channel > 0) channelCounts.set(n.channel, (channelCounts.get(n.channel) || 0) + 1);
  });

  return (
    <div className="space-y-5">
      <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
        <div className="flex items-center gap-2.5 mb-2">
          <Wifi className="w-5 h-5 text-emerald-400" />
          <h1 className="text-lg font-semibold text-white">WiFi Analyzer (nmcli · netsh · airodump audit)</h1>
        </div>
        <div className="mb-4 p-3 rounded-lg bg-[#080d0a] border border-emerald-950/60 text-xs text-zinc-300 flex items-start gap-2.5">
          <Info className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          <div>
            Por limitações de segurança dos navegadores web (sem acesso direto ao adaptador 802.11), esta ferramenta nunca inventa redes falsas: execute um comando real no seu computador/Kali e cole ou carregue o ficheiro abaixo:
            <div className="mt-1.5 font-mono text-emerald-300 space-y-0.5">
              <div>Kali / Linux: nmcli -t -f SSID,BSSID,CHAN,SIGNAL,SECURITY dev wifi &gt; wifi.txt</div>
              <div>Windows: netsh wlan show networks mode=bssid &gt; wifi.txt</div>
              <div>macOS: airport -s &gt; wifi.txt</div>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 mb-3">
          <label className="px-4 py-2 bg-[#09120d] hover:bg-[#102018] border border-emerald-700/50 rounded-lg text-xs font-medium text-emerald-300 cursor-pointer flex items-center gap-2 transition-colors">
            <Upload className="w-4 h-4" />
            Carregar Ficheiro Wi-Fi (.txt)
            <input type="file" accept=".txt,.log,.csv" onChange={handleUpload} className="hidden" />
          </label>
          <button
            type="button"
            onClick={() => runParse(rawWifi)}
            disabled={!rawWifi.trim()}
            className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-black font-semibold text-xs rounded-lg transition-colors"
          >
            Analisar Captura Wi-Fi
          </button>
        </div>

        <textarea
          value={rawWifi}
          onChange={(e) => setRawWifi(e.target.value)}
          rows={5}
          placeholder="Cole aqui a saída real do netsh wlan, nmcli ou airport -s..."
          className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg p-3 text-xs font-mono text-zinc-200 placeholder-zinc-600 focus:border-emerald-500 focus:outline-none"
        />
      </div>

      {parsed && parsed.networks.length === 0 && (
        <div className="bg-amber-950/30 border border-amber-800/50 rounded-xl p-4 text-sm text-amber-300">
          Nenhum ponto de acesso reconhecido. Verifique se colou a saída completa de <code className="font-mono">netsh wlan show networks mode=bssid</code>, <code className="font-mono">nmcli</code> ou <code className="font-mono">airport -s</code>.
        </div>
      )}

      {parsed && parsed.networks.length > 0 && (
        <div className="space-y-4">
          <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
            <h2 className="text-sm font-semibold text-zinc-100 mb-3">
              Congestionamento por Canal ({parsed.networks.length} BSSIDs · {parsed.format})
            </h2>
            <div className="flex items-end gap-3 h-32 pt-4">
              {Array.from(channelCounts.entries())
                .sort((a, b) => a[0] - b[0])
                .map(([ch, cnt]) => {
                  const maxC = Math.max(...channelCounts.values(), 1);
                  const pct = Math.round((cnt / maxC) * 100);
                  return (
                    <div key={ch} className="flex flex-col items-center gap-1 flex-1 max-w-[52px]">
                      <span className="text-[11px] font-mono text-emerald-300 tabular-nums">{cnt}</span>
                      <div className="w-full bg-[#070b09] rounded-t h-20 flex items-end overflow-hidden border border-emerald-950/40">
                        <div className="w-full bg-emerald-500/80 rounded-t transition-all" style={{ height: `${pct}%` }} />
                      </div>
                      <span className="text-[11px] font-mono text-zinc-400">Ch {ch}</span>
                    </div>
                  );
                })}
            </div>
          </div>

          <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-zinc-500 border-b border-emerald-950/60">
                <tr>
                  <th className="py-2 pr-3">SSID</th>
                  <th className="py-2 pr-3">BSSID</th>
                  <th className="py-2 pr-3">Banda / Canal</th>
                  <th className="py-2 pr-3">Sinal</th>
                  <th className="py-2 pr-3">Segurança</th>
                  <th className="py-2">Avaliação</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-emerald-950/40">
                {parsed.networks.map((n, idx) => (
                  <tr key={idx}>
                    <td className="py-2.5 pr-3 font-medium text-white">{n.ssid}</td>
                    <td className="py-2.5 pr-3 font-mono text-zinc-300">{n.bssid}</td>
                    <td className="py-2.5 pr-3 font-mono text-zinc-300 tabular-nums">
                      {n.band} · Ch {n.channel}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-emerald-300 tabular-nums">{n.signalPercent}%</td>
                    <td className="py-2.5 pr-3 font-mono text-zinc-200">{n.security}</td>
                    <td
                      className={`py-2.5 font-medium ${
                        n.risk === 'critical'
                          ? 'text-red-400'
                          : n.risk === 'high'
                            ? 'text-amber-400'
                            : n.risk === 'medium'
                              ? 'text-yellow-300'
                              : 'text-emerald-400'
                      }`}
                    >
                      {n.riskNote}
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
};

// ============================================================================
// 5. Port Scanner View (Nmap TCP / Netcat)
// ============================================================================

export const PortScannerView: React.FC<ToolProps> = ({ onRecordAnalysis }) => {
  const [host, setHost] = useState('');
  const [customPorts, setCustomPorts] = useState('21,22,25,53,80,110,143,443,587,993,3306,5432,8080,8443');
  const [authorized, setAuthorized] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ServiceCheckResponse | null>(null);

  const runCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!host.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const ports = customPorts
        .split(',')
        .map((p) => Number(p.trim()))
        .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);

      const res = await fetch('/api/service-check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host: host.trim(), ports, authorized }),
      });
      const data = (await res.json()) as ServiceCheckResponse & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Erro ao verificar portas');
      setResult(data);

      const openPorts = data.results.filter((r) => r.status === 'open');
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
        summary: `${openPorts.length} de ${data.results.length} portas TCP abertas em ${data.host}`,
        findings: openPorts.map((o) => ({
          title: `Porta ${o.port} (${o.service}) aberta`,
          severity: o.port === 21 || o.port === 3306 || o.port === 6379 ? 'medium' : 'info',
          detail: o.banner ? `Banner: ${o.banner}` : `Tempo de resposta TCP: ${o.latencyMs}ms`,
        })),
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
        <div className="flex items-center gap-2.5 mb-2">
          <Crosshair className="w-5 h-5 text-emerald-400" />
          <h1 className="text-lg font-semibold text-white">Port Scanner (Nmap TCP Connect · Banner Grabbing)</h1>
        </div>
        <p className="text-sm text-zinc-400 mb-4">
          Executa handshakes TCP reais para verificar disponibilidade de serviços públicos (máximo 20 portas por pedido) e lê banners passivos quando expostos.
        </p>

        <form onSubmit={runCheck} className="space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Domínio ou IP Público</label>
              <input
                type="text"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="ex: scanme.nmap.org ou seu-dominio.com"
                className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg px-3.5 py-2 text-sm font-mono text-white placeholder-zinc-600 focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Portas TCP (separadas por vírgula, máx. 20)</label>
              <input
                type="text"
                value={customPorts}
                onChange={(e) => setCustomPorts(e.target.value)}
                className="w-full bg-[#070b09] border border-emerald-950/80 rounded-lg px-3.5 py-2 text-sm font-mono text-white focus:border-emerald-500 focus:outline-none"
              />
            </div>
          </div>

          <label className="flex items-center gap-2.5 text-xs text-zinc-300 cursor-pointer">
            <input
              type="checkbox"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
              className="rounded border-emerald-700 bg-[#070b09] text-emerald-500 focus:ring-emerald-500"
            />
            Confirmo que possuo autorização explícita para testar a disponibilidade de serviços neste alvo público.
          </label>

          <button
            type="submit"
            disabled={loading || !host.trim() || !authorized}
            className="px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-black font-semibold text-sm rounded-lg transition-colors flex items-center gap-2"
          >
            {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Crosshair className="w-4 h-4" />}
            Verificar Serviços TCP
          </button>
        </form>

        {error && (
          <div className="mt-4 p-3 rounded-lg bg-red-950/40 border border-red-800/60 text-sm text-red-300">
            {error}
          </div>
        )}
      </div>

      {result && (
        <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
            <h2 className="text-sm font-semibold text-zinc-100">
              Resultados para <span className="font-mono text-emerald-300">{result.host}</span> ({result.resolvedIp})
            </h2>
            <span className="text-xs font-mono text-zinc-400 tabular-nums">Concluído em {result.durationMs} ms</span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-zinc-500 border-b border-emerald-950/60">
                <tr>
                  <th className="py-2 pr-4">Porta</th>
                  <th className="py-2 pr-4">Serviço</th>
                  <th className="py-2 pr-4">Estado</th>
                  <th className="py-2 pr-4">Latência</th>
                  <th className="py-2">Banner Recebido</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-emerald-950/40 font-mono">
                {result.results.map((r) => (
                  <tr key={r.port}>
                    <td className="py-2.5 pr-4 text-white tabular-nums">{r.port}/tcp</td>
                    <td className="py-2.5 pr-4 text-zinc-300">{r.service}</td>
                    <td
                      className={`py-2.5 pr-4 font-semibold ${
                        r.status === 'open'
                          ? 'text-emerald-400'
                          : r.status === 'timeout'
                            ? 'text-amber-400'
                            : 'text-zinc-500'
                      }`}
                    >
                      {r.status === 'open' ? 'ABERTA' : r.status === 'timeout' ? 'FILTRADA / TIMEOUT' : 'FECHADA'}
                    </td>
                    <td className="py-2.5 pr-4 text-zinc-400 tabular-nums">{r.latencyMs} ms</td>
                    <td className="py-2.5 text-emerald-300/90 break-all">{r.banner || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};

// ============================================================================
// 6. SSL/TLS Analyzer View (SSLscan / testssl.sh)
// ============================================================================

export const SslAnalyzerView: React.FC<ToolProps> = ({ onRecordAnalysis }) => {
  const [host, setHost] = useState('');
  const [port, setPort] = useState('443');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<SslAnalyzeResponse | null>(null);

  const runSsl = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!host.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/ssl-analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host: host.trim(), port: Number(port) || 443 }),
      });
      const data = (await res.json()) as SslAnalyzeResponse & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Erro ao analisar SSL/TLS');
      setResult(data);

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
        summary: `${data.protocol} · Nota ${data.grade} · Expira em ${data.certificate.daysRemaining}d`,
        findings: data.findings,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5">
        <div className="flex items-center gap-2.5 mb-2">
          <Lock className="w-5 h-5 text-emerald-400" />
          <h1 className="text-lg font-semibold text-white">SSL/TLS Analyzer (SSLscan · testssl)</h1>
        </div>
        <p className="text-sm text-zinc-400 mb-4">
          Estabelece uma ligação TLS real para inspecionar versão de protocolo, cipher suite, cadeia X.509, SANs, impressão SHA-256 e dias até expiração.
        </p>

        <form onSubmit={runSsl} className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            value={host}
            onChange={(e) => setHost(e.target.value)}
            placeholder="ex: github.com"
            className="flex-1 bg-[#070b09] border border-emerald-950/80 rounded-lg px-3.5 py-2.5 text-sm font-mono text-white placeholder-zinc-600 focus:border-emerald-500 focus:outline-none"
          />
          <input
            type="number"
            value={port}
            onChange={(e) => setPort(e.target.value)}
            min={1}
            max={65535}
            className="w-28 bg-[#070b09] border border-emerald-950/80 rounded-lg px-3.5 py-2.5 text-sm font-mono text-white focus:border-emerald-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={loading || !host.trim()}
            className="px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-black font-semibold text-sm rounded-lg transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
          >
            {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Lock className="w-4 h-4" />}
            Analisar Certificado
          </button>
        </form>

        {error && (
          <div className="mt-4 p-3 rounded-lg bg-red-950/40 border border-red-800/60 text-sm text-red-300">
            {error}
          </div>
        )}
      </div>

      {result && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-zinc-100">Resumo TLS</h2>
              <span className="text-xl font-bold text-emerald-400 tabular-nums">
                {result.grade} ({result.score}%)
              </span>
            </div>
            <dl className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <dt className="text-zinc-500">Protocolo</dt>
                <dd className="font-mono text-emerald-300 mt-0.5">{result.protocol || '—'}</dd>
              </div>
              <div>
                <dt className="text-zinc-500">Cifra Negociada</dt>
                <dd className="font-mono text-zinc-200 mt-0.5">{result.cipher?.name || '—'}</dd>
              </div>
              <div>
                <dt className="text-zinc-500">Validade Restante</dt>
                <dd className={`font-mono mt-0.5 tabular-nums ${result.certificate.expired ? 'text-red-400' : 'text-emerald-300'}`}>
                  {result.certificate.daysRemaining} dias
                </dd>
              </div>
              <div>
                <dt className="text-zinc-500">Cadeia Confiança</dt>
                <dd className={`mt-0.5 ${result.authorized ? 'text-emerald-400' : 'text-red-400'}`}>
                  {result.authorized ? `Válida (${result.chainLength} certs)` : result.authorizationError || 'Não confiável'}
                </dd>
              </div>
              <div>
                <dt className="text-zinc-500">Chave Pública</dt>
                <dd className="font-mono text-zinc-200 mt-0.5">
                  {result.certificate.keyType} {result.certificate.bits ? `${result.certificate.bits} bits` : ''}
                </dd>
              </div>
              <div>
                <dt className="text-zinc-500">Emissor (CA)</dt>
                <dd className="text-zinc-200 mt-0.5">{result.certificate.issuer.O || result.certificate.issuer.CN || '—'}</dd>
              </div>
              <div className="col-span-2">
                <dt className="text-zinc-500">Fingerprint SHA-256</dt>
                <dd className="font-mono text-[11px] text-zinc-300 break-all mt-0.5">{result.certificate.fingerprint256}</dd>
              </div>
            </dl>
          </div>

          <div className="bg-[#0c120f] border border-emerald-950/70 rounded-xl p-5 space-y-3">
            <h2 className="text-sm font-semibold text-zinc-100">
              Subject Alternative Names ({result.certificate.subjectAltNames.length})
            </h2>
            <div className="max-h-40 overflow-y-auto bg-[#070b09] p-3 rounded-lg border border-emerald-950/50 text-xs font-mono text-zinc-300 space-y-1">
              {result.certificate.subjectAltNames.map((san, idx) => (
                <div key={idx}>{san}</div>
              ))}
            </div>
            {result.findings.length > 0 && (
              <div className="space-y-2 pt-2">
                <h3 className="text-xs font-semibold text-zinc-300">Observações e Recomendações</h3>
                {result.findings.map((f, idx) => (
                  <div key={idx} className="p-2.5 rounded-lg bg-[#080d0a] border border-emerald-950/60 text-xs">
                    <div className="font-semibold text-amber-300">{f.title}</div>
                    <div className="text-zinc-400 mt-0.5">{f.detail}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

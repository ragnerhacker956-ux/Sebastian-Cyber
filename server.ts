import express from 'express';
import type { Request, Response } from 'express';
import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GoogleGenAI, Type, ThinkingLevel } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = 3000;
const DATA_DIR = path.resolve(__dirname, '.data');
const STATE_FILE = path.resolve(DATA_DIR, 'lab-state.json');
const SERVER_STARTED_AT = new Date().toISOString();

interface StoredState {
  history: Array<Record<string, unknown>>;
  settings: {
    operatorName: string;
    requestTimeoutMs: number;
    customUserAgent: string;
    courseName: string;
    studentName: string;
    authorizationScope: string;
  };
}

const DEFAULT_STATE: StoredState = {
  history: [],
  settings: {
    operatorName: 'admin',
    requestTimeoutMs: 8000,
    customUserAgent: 'SebastianCyberTools/1.0 (Defensive-Audit)',
    courseName: 'Projeto Final — Cibersegurança e Pentest',
    studentName: 'Sebastian',
    authorizationScope: 'Apenas alvos autorizados e artefactos locais do laboratório',
  },
};

async function loadState(): Promise<StoredState> {
  try {
    await fs.mkdir(DATA_DIR, { recursive: true });
    const raw = await fs.readFile(STATE_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<StoredState>;
    return {
      history: Array.isArray(parsed.history) ? parsed.history : [],
      settings: {
        ...DEFAULT_STATE.settings,
        ...(parsed.settings ?? {}),
      },
    };
  } catch {
    return structuredClone(DEFAULT_STATE);
  }
}

async function saveState(state: StoredState): Promise<void> {
  await fs.mkdir(DATA_DIR, { recursive: true });
  const tmpFile = path.resolve(DATA_DIR, `lab-state.${crypto.randomUUID()}.tmp`);
  await fs.writeFile(tmpFile, JSON.stringify(state, null, 2), 'utf8');
  await fs.rename(tmpFile, STATE_FILE);
}

// ============================================================================
// SSRF & Input Validation Guards
// ============================================================================

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) {
    return -1;
  }
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

function inCidr(ipInt: number, baseIp: string, prefix: number): boolean {
  const baseInt = ipv4ToInt(baseIp);
  if (ipInt < 0 || baseInt < 0) return true;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

function isPrivateOrReservedIP(rawIp: string): boolean {
  let ip = rawIp.trim().toLowerCase();
  if (ip.startsWith('[') && ip.endsWith(']')) {
    ip = ip.slice(1, -1);
  }
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice(7);
    if (net.isIPv4(mapped)) ip = mapped;
  }

  if (net.isIPv4(ip)) {
    const ipInt = ipv4ToInt(ip);
    return (
      inCidr(ipInt, '0.0.0.0', 8) ||
      inCidr(ipInt, '10.0.0.0', 8) ||
      inCidr(ipInt, '100.64.0.0', 10) ||
      inCidr(ipInt, '127.0.0.0', 8) ||
      inCidr(ipInt, '169.254.0.0', 16) ||
      inCidr(ipInt, '172.16.0.0', 12) ||
      inCidr(ipInt, '192.0.0.0', 24) ||
      inCidr(ipInt, '192.0.2.0', 24) ||
      inCidr(ipInt, '192.168.0.0', 16) ||
      inCidr(ipInt, '198.18.0.0', 15) ||
      inCidr(ipInt, '198.51.100.0', 24) ||
      inCidr(ipInt, '203.0.113.0', 24) ||
      inCidr(ipInt, '224.0.0.0', 4) ||
      inCidr(ipInt, '240.0.0.0', 4)
    );
  }

  if (net.isIPv6(ip)) {
    const normalized = ip.split('%')[0];
    if (normalized === '::' || normalized === '::1') return true;
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true;
    if (
      normalized.startsWith('fe8') ||
      normalized.startsWith('fe9') ||
      normalized.startsWith('fea') ||
      normalized.startsWith('feb')
    ) {
      return true;
    }
    if (normalized.startsWith('ff')) return true;
    return false;
  }

  return true;
}

function cleanHostname(input: string): string {
  const trimmed = input.trim().toLowerCase();
  if (!trimmed || trimmed.length > 253) {
    throw new Error('Host inválido ou demasiado longo.');
  }
  if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
    const u = new URL(trimmed);
    return u.hostname.toLowerCase();
  }
  const hostOnly = trimmed.split('/')[0].split(':')[0];
  if (
    hostOnly === 'localhost' ||
    hostOnly.endsWith('.local') ||
    hostOnly.endsWith('.internal') ||
    hostOnly.endsWith('.onion') ||
    /[\s@\\]/.test(hostOnly)
  ) {
    throw new Error('Hosts locais, privados ou .onion não são permitidos.');
  }
  if (!net.isIP(hostOnly) && !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(hostOnly)) {
    throw new Error('Formato de domínio ou IP inválido.');
  }
  return hostOnly;
}

async function resolveAndValidatePublicHost(hostInput: string): Promise<{
  host: string;
  isIp: boolean;
  addresses: Array<{ address: string; family: number }>;
}> {
  const host = cleanHostname(hostInput);
  const ipVersion = net.isIP(host);
  if (ipVersion !== 0) {
    if (isPrivateOrReservedIP(host)) {
      throw new Error('Endereços IP privados, loopback ou reservados estão bloqueados.');
    }
    return { host, isIp: true, addresses: [{ address: host, family: ipVersion }] };
  }

  const resolved = await dns.lookup(host, { all: true });
  if (!resolved || resolved.length === 0) {
    throw new Error(`Não foi possível resolver DNS para ${host}.`);
  }
  for (const addr of resolved) {
    if (isPrivateOrReservedIP(addr.address)) {
      throw new Error(`O domínio ${host} resolve para um IP privado/reservado (${addr.address}), bloqueado por segurança.`);
    }
  }
  return { host, isIp: false, addresses: resolved };
}

function validateHttpUrl(rawUrl: string): URL {
  let candidate = rawUrl.trim();
  if (!candidate.startsWith('http://') && !candidate.startsWith('https://')) {
    candidate = `https://${candidate}`;
  }
  const parsed = new URL(candidate);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Apenas esquemas http:// ou https:// são permitidos.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Credenciais embutidas no URL não são permitidas.');
  }
  if (parsed.hostname.toLowerCase().endsWith('.onion')) {
    throw new Error('Domínios da dark web (.onion) não são suportados.');
  }
  return parsed;
}

async function safeFetchPublic(
  rawUrl: string,
  timeoutMs = 8000,
  userAgent = 'SebastianCyberTools/1.0',
  extraHeaders?: Record<string, string>,
  opts?: { method?: 'GET' | 'HEAD' | 'OPTIONS'; followRedirects?: boolean }
): Promise<{
  response: globalThis.Response;
  finalUrl: string;
  resolvedIp: string;
  redirects: Array<{ from: string; to: string; status: number }>;
}> {
  const redirects: Array<{ from: string; to: string; status: number }> = [];
  let currentUrl = validateHttpUrl(rawUrl);
  let lastIp = '';
  const method = opts?.method ?? 'GET';
  const followRedirects = opts?.followRedirects ?? true;

  for (let hop = 0; hop <= 5; hop++) {
    const validated = await resolveAndValidatePublicHost(currentUrl.hostname);
    lastIp = validated.addresses[0].address;

    const resp = await fetch(currentUrl.toString(), {
      method,
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        'User-Agent': userAgent,
        Accept: 'text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.8',
        ...extraHeaders,
      },
    });

    if (followRedirects && resp.status >= 300 && resp.status < 400) {
      const location = resp.headers.get('location');
      if (!location) {
        return { response: resp, finalUrl: currentUrl.toString(), resolvedIp: lastIp, redirects };
      }
      const nextUrl = new URL(location, currentUrl);
      if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
        throw new Error('Redirecionamento para protocolo não permitido.');
      }
      redirects.push({ from: currentUrl.toString(), to: nextUrl.toString(), status: resp.status });
      currentUrl = nextUrl;
      continue;
    }

    return { response: resp, finalUrl: currentUrl.toString(), resolvedIp: lastIp, redirects };
  }

  throw new Error('Demasiados redirecionamentos HTTP (> 5).');
}

// ============================================================================
// RDAP, GeoIP, Subdomains & Site Intel Helpers
// ============================================================================

async function fetchRdap(target: string, isIp: boolean, timeoutMs = 8000) {
  const endpoint = isIp
    ? `https://rdap.org/ip/${encodeURIComponent(target)}`
    : `https://rdap.org/domain/${encodeURIComponent(target)}`;

  try {
    const resp = await fetch(endpoint, {
      signal: AbortSignal.timeout(timeoutMs),
      headers: { Accept: 'application/rdap+json, application/json' },
    });
    if (!resp.ok) {
      return { error: `RDAP retornou HTTP ${resp.status}` };
    }
    const data = (await resp.json()) as Record<string, unknown>;
    const events = Array.isArray(data.events) ? (data.events as Array<Record<string, string>>) : [];
    const created = events.find((e) => e.eventAction === 'registration')?.eventDate;
    const updated = events.find((e) => e.eventAction === 'last changed')?.eventDate;
    const expires = events.find((e) => e.eventAction === 'expiration')?.eventDate;

    const entities = Array.isArray(data.entities) ? (data.entities as Array<Record<string, unknown>>) : [];
    let registrar: string | undefined;
    const abuseEmails: string[] = [];

    for (const ent of entities) {
      const roles = Array.isArray(ent.roles) ? (ent.roles as string[]) : [];
      const vcardArray = Array.isArray(ent.vcardArray) ? (ent.vcardArray as unknown[]) : [];
      const vcardProps = Array.isArray(vcardArray[1]) ? (vcardArray[1] as Array<unknown[]>) : [];

      if (roles.includes('registrar') && !registrar) {
        const fnProp = vcardProps.find((p) => p[0] === 'fn');
        if (fnProp && typeof fnProp[3] === 'string') {
          registrar = fnProp[3];
        }
      }
      if (roles.includes('abuse')) {
        for (const p of vcardProps) {
          if (p[0] === 'email' && typeof p[3] === 'string') {
            abuseEmails.push(p[3]);
          }
        }
      }
    }

    const nameservers = Array.isArray(data.nameservers)
      ? (data.nameservers as Array<Record<string, string>>).map((ns) => ns.ldhName).filter(Boolean)
      : undefined;

    const cidrs = Array.isArray(data.cidr0_cidrs)
      ? (data.cidr0_cidrs as Array<Record<string, unknown>>)
          .map((c) => `${c.v4prefix ?? c.v6prefix ?? ''}/${c.length ?? ''}`)
          .filter((s) => s !== '/')
      : undefined;

    return {
      handle: typeof data.handle === 'string' ? data.handle : undefined,
      name: typeof data.name === 'string' ? data.name : typeof data.ldhName === 'string' ? data.ldhName : undefined,
      registrar,
      country: typeof data.country === 'string' ? data.country : undefined,
      status: Array.isArray(data.status) ? (data.status as string[]) : undefined,
      created,
      updated,
      expires,
      nameservers,
      cidr: cidrs && cidrs.length > 0 ? cidrs.join(', ') : undefined,
      abuseEmails: abuseEmails.length > 0 ? [...new Set(abuseEmails)] : undefined,
    };
  } catch (err) {
    return { error: err instanceof Error ? err.message : 'Falha ao consultar RDAP' };
  }
}

async function fetchGeoIp(ip: string, timeoutMs = 5000) {
  try {
    const resp = await fetch(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,regionName,city,isp,org,as,lat,lon`,
      { signal: AbortSignal.timeout(timeoutMs) }
    );
    if (!resp.ok) return null;
    const data = (await resp.json()) as Record<string, unknown>;
    if (data.status !== 'success') return null;
    return {
      country: typeof data.country === 'string' ? data.country : undefined,
      region: typeof data.regionName === 'string' ? data.regionName : undefined,
      city: typeof data.city === 'string' ? data.city : undefined,
      isp: typeof data.isp === 'string' ? data.isp : undefined,
      org: typeof data.org === 'string' ? data.org : undefined,
      as: typeof data.as === 'string' ? data.as : undefined,
      lat: typeof data.lat === 'number' ? data.lat : undefined,
      lon: typeof data.lon === 'number' ? data.lon : undefined,
    };
  } catch {
    return null;
  }
}

async function fetchSubdomainsAndUrlScan(domain: string): Promise<{
  subdomains: string[];
  urlScanHits: Array<{
    url: string;
    ip?: string;
    country?: string;
    server?: string;
    title?: string;
    screenshotUrl?: string;
    reportUrl?: string;
  }>;
}> {
  const subSet = new Set<string>();
  const urlScanHits: Array<{
    url: string;
    ip?: string;
    country?: string;
    server?: string;
    title?: string;
    screenshotUrl?: string;
    reportUrl?: string;
  }> = [];

  const [certRes, htRes, urlScanRes] = await Promise.allSettled([
    fetch(
      `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`,
      { signal: AbortSignal.timeout(6500) }
    ).then(async (r) => (r.ok ? ((await r.json()) as Array<{ dns_names?: string[] }>) : [])),
    fetch(`https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`, {
      signal: AbortSignal.timeout(5500),
    }).then(async (r) => (r.ok ? r.text() : '')),
    fetch(`https://urlscan.io/api/v1/search/?q=domain:${encodeURIComponent(domain)}&size=25`, {
      signal: AbortSignal.timeout(6500),
      headers: { 'User-Agent': 'SebastianCyberTools/1.0' },
    }).then(async (r) =>
      r.ok
        ? ((await r.json()) as {
            results?: Array<{
              task?: { url?: string; reportURL?: string; screenshotURL?: string };
              page?: { domain?: string; ip?: string; country?: string; server?: string; title?: string; url?: string };
              screenshot?: string;
              result?: string;
            }>;
          })
        : null
    ),
  ]);

  if (certRes.status === 'fulfilled' && Array.isArray(certRes.value)) {
    for (const item of certRes.value) {
      if (Array.isArray(item.dns_names)) {
        for (const name of item.dns_names) {
          const clean = name.toLowerCase().replace(/^\*\./, '');
          if (clean.endsWith(domain) && !clean.includes(' ')) {
            subSet.add(clean);
          }
        }
      }
    }
  }

  if (htRes.status === 'fulfilled' && typeof htRes.value === 'string') {
    const txt = htRes.value;
    if (!txt.startsWith('error') && !txt.includes('API count exceeded')) {
      for (const line of txt.split('\n')) {
        const hostPart = line.split(',')[0]?.trim().toLowerCase();
        if (hostPart && hostPart.endsWith(domain) && !hostPart.includes(' ')) {
          subSet.add(hostPart);
        }
      }
    }
  }

  if (urlScanRes.status === 'fulfilled' && urlScanRes.value && Array.isArray(urlScanRes.value.results)) {
    const seenUrls = new Set<string>();
    for (const entry of urlScanRes.value.results) {
      const pageDomain = entry.page?.domain?.toLowerCase();
      if (pageDomain && pageDomain.endsWith(domain)) {
        subSet.add(pageDomain);
      }
      const hitUrl = entry.page?.url || entry.task?.url;
      if (hitUrl && !seenUrls.has(hitUrl) && urlScanHits.length < 15) {
        seenUrls.add(hitUrl);
        urlScanHits.push({
          url: hitUrl,
          ip: entry.page?.ip,
          country: entry.page?.country,
          server: entry.page?.server,
          title: entry.page?.title,
          screenshotUrl: entry.screenshot || entry.task?.screenshotURL,
          reportUrl: entry.task?.reportURL,
        });
      }
    }
  }

  return {
    subdomains: Array.from(subSet).sort().slice(0, 120),
    urlScanHits,
  };
}

async function fetchRipeBgpInfo(ip: string) {
  try {
    const resp = await fetch(
      `https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`,
      { signal: AbortSignal.timeout(4500) }
    );
    if (!resp.ok) return null;
    const json = (await resp.json()) as { data?: { prefix?: string; asns?: string[] } };
    if (!json.data) return null;
    return {
      prefix: json.data.prefix,
      asns: Array.isArray(json.data.asns) ? json.data.asns : [],
    };
  } catch {
    return null;
  }
}

async function fetchWaybackAvailability(host: string) {
  try {
    const resp = await fetch(`https://archive.org/wayback/available?url=${encodeURIComponent(host)}`, {
      signal: AbortSignal.timeout(4500),
    });
    if (!resp.ok) return null;
    const json = (await resp.json()) as {
      archived_snapshots?: { closest?: { available?: boolean; url?: string; timestamp?: string } };
    };
    const closest = json.archived_snapshots?.closest;
    if (!closest) return { available: false };
    return {
      available: Boolean(closest.available),
      snapshotUrl: closest.url,
      timestamp: closest.timestamp,
    };
  } catch {
    return null;
  }
}

function classifySocialPlatform(rawUrl: string): string {
  const u = rawUrl.toLowerCase();
  if (u.includes('facebook.com') || u.includes('fb.com')) return 'Facebook';
  if (u.includes('instagram.com')) return 'Instagram';
  if (u.includes('tiktok.com')) return 'TikTok';
  if (u.includes('linkedin.com')) return 'LinkedIn';
  if (u.includes('twitter.com') || u.includes('x.com')) return 'X / Twitter';
  if (u.includes('youtube.com') || u.includes('youtu.be')) return 'YouTube';
  if (u.includes('threads.net')) return 'Threads';
  if (u.includes('pinterest.')) return 'Pinterest';
  if (u.includes('twitch.tv')) return 'Twitch';
  if (u.includes('github.com')) return 'GitHub';
  if (u.includes('t.me') || u.includes('telegram.me')) return 'Telegram';
  if (u.includes('wa.me') || u.includes('whatsapp.com')) return 'WhatsApp';
  if (u.includes('reddit.com')) return 'Reddit';
  if (u.includes('medium.com')) return 'Medium';
  return 'Web Aberta';
}

async function fetchWikidataSocialIntel(
  query: string,
  domainFilter?: string
): Promise<{
  entityLabel: string | null;
  entityDescription: string | null;
  links: Array<{ title: string; url: string; platform: string }>;
}> {
  const clean = query.trim();
  if (!clean || /^\+?\d[\d\s()-]{6,}$/.test(clean)) {
    return { entityLabel: null, entityDescription: null, links: [] };
  }
  const headers = { 'User-Agent': 'SebastianCyberTools/1.0 (Educational-OSINT-Lab)' };
  try {
    const searchLimit = domainFilter ? 5 : 2;
    const searchResp = await fetch(
      `https://www.wikidata.org/w/api.php?action=wbsearchentities&search=${encodeURIComponent(clean)}&language=en&limit=${searchLimit}&format=json`,
      { headers, signal: AbortSignal.timeout(4500) }
    );
    if (!searchResp.ok) return { entityLabel: null, entityDescription: null, links: [] };
    const searchJson = (await searchResp.json()) as {
      search?: Array<{ id: string; label?: string; description?: string }>;
    };
    const topIds = (searchJson.search || []).map((s) => s.id).filter(Boolean);
    if (topIds.length === 0) return { entityLabel: null, entityDescription: null, links: [] };

    const entResp = await fetch(
      `https://www.wikidata.org/w/api.php?action=wbgetentities&ids=${encodeURIComponent(topIds.join('|'))}&props=claims|labels|descriptions&languages=pt|en&format=json`,
      { headers, signal: AbortSignal.timeout(4500) }
    );
    if (!entResp.ok) return { entityLabel: null, entityDescription: null, links: [] };
    const entJson = (await entResp.json()) as {
      entities?: Record<
        string,
        {
          labels?: Record<string, { value?: string }>;
          descriptions?: Record<string, { value?: string }>;
          claims?: Record<string, Array<{ mainsnak?: { datavalue?: { value?: unknown } } }>>;
        }
      >;
    };

    const matchedIds = domainFilter
      ? topIds.filter((id) => {
          const websites = entJson.entities?.[id]?.claims?.P856 || [];
          return websites.some((w) => {
            const val = w?.mainsnak?.datavalue?.value;
            return typeof val === 'string' && val.toLowerCase().includes(domainFilter.toLowerCase());
          });
        })
      : topIds;

    if (matchedIds.length === 0) {
      return { entityLabel: null, entityDescription: null, links: [] };
    }

    const claimBuilders: Array<{ pid: string; platform: string; toUrl: (v: string) => string }> = [
      { pid: 'P2013', platform: 'Facebook', toUrl: (v) => `https://www.facebook.com/${v}` },
      { pid: 'P2003', platform: 'Instagram', toUrl: (v) => `https://www.instagram.com/${v.replace(/^@/, '')}` },
      { pid: 'P7085', platform: 'TikTok', toUrl: (v) => `https://www.tiktok.com/@${v.replace(/^@/, '')}` },
      { pid: 'P2002', platform: 'X / Twitter', toUrl: (v) => `https://x.com/${v.replace(/^@/, '')}` },
      { pid: 'P11892', platform: 'Threads', toUrl: (v) => `https://www.threads.net/@${v.replace(/^@/, '')}` },
      { pid: 'P4264', platform: 'LinkedIn', toUrl: (v) => `https://www.linkedin.com/company/${v}` },
      { pid: 'P6634', platform: 'LinkedIn', toUrl: (v) => `https://www.linkedin.com/in/${v}` },
      { pid: 'P2397', platform: 'YouTube', toUrl: (v) => `https://www.youtube.com/channel/${v}` },
      { pid: 'P5797', platform: 'Twitch', toUrl: (v) => `https://www.twitch.tv/${v}` },
      { pid: 'P3836', platform: 'Pinterest', toUrl: (v) => `https://www.pinterest.com/${v}/` },
      { pid: 'P3789', platform: 'Telegram', toUrl: (v) => `https://t.me/${v.replace(/^@/, '')}` },
      { pid: 'P2037', platform: 'GitHub', toUrl: (v) => `https://github.com/${v}` },
      { pid: 'P12361', platform: 'Bluesky', toUrl: (v) => `https://bsky.app/profile/${v.replace(/^@/, '')}` },
      { pid: 'P856', platform: 'Web Aberta', toUrl: (v) => v },
    ];

    const primaryEnt = entJson.entities?.[matchedIds[0]];
    const fallbackSearch = searchJson.search?.find((s) => s.id === matchedIds[0]);
    const entityLabel =
      primaryEnt?.labels?.pt?.value || primaryEnt?.labels?.en?.value || fallbackSearch?.label || null;
    const entityDescription =
      primaryEnt?.descriptions?.pt?.value ||
      primaryEnt?.descriptions?.en?.value ||
      fallbackSearch?.description ||
      null;

    const seenUrls = new Set<string>();
    const links: Array<{ title: string; url: string; platform: string }> = [];

    for (const id of matchedIds) {
      const ent = entJson.entities?.[id];
      const lbl = ent?.labels?.pt?.value || ent?.labels?.en?.value || clean;
      const claims = ent?.claims || {};
      for (const builder of claimBuilders) {
        const arr = claims[builder.pid] || [];
        for (const item of arr.slice(0, 2)) {
          const val = item?.mainsnak?.datavalue?.value;
          if (typeof val !== 'string' || !val.trim()) continue;
          const url = builder.toUrl(val.trim());
          if (!url.startsWith('http') || seenUrls.has(url)) continue;
          seenUrls.add(url);
          links.push({
            title: `${lbl} — ${builder.platform} (${val.trim()})`,
            url,
            platform: builder.platform,
          });
        }
      }
    }

    return { entityLabel, entityDescription, links };
  } catch {
    return { entityLabel: null, entityDescription: null, links: [] };
  }
}

async function runGlobalGoogleSearchIntel(prompt: string): Promise<{
  summary: string | null;
  webHits: Array<{ title: string; url: string; platform: string }>;
} | null> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) return null;
  const ai = new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' }, timeout: 12000 },
  });
  const modelsToTry = ['gemini-4-hydrogen', 'gemini-3.1-flash-lite'] as const;
  for (let i = 0; i < modelsToTry.length; i++) {
    const model = modelsToTry[i];
    try {
      const response = await ai.models.generateContent({
        model,
        contents: prompt,
        config: {
          ...(model === 'gemini-4-hydrogen' ? { thinkingConfig: { thinkingLevel: ThinkingLevel.LOW } } : {}),
          tools: [{ googleSearch: {} }],
        },
      });
      const chunks = response.candidates?.[0]?.groundingMetadata?.groundingChunks || [];
      const seen = new Set<string>();
      const webHits: Array<{ title: string; url: string; platform: string }> = [];
      for (const chunk of chunks as Array<{ web?: { uri?: string; title?: string } }>) {
        const uri = chunk?.web?.uri;
        if (!uri || seen.has(uri) || uri.toLowerCase().includes('.onion')) continue;
        seen.add(uri);
        webHits.push({
          title: chunk?.web?.title || uri,
          url: uri,
          platform: classifySocialPlatform(uri),
        });
      }
      return {
        summary: response.text ? response.text.trim().slice(0, 1400) : null,
        webHits: webHits.slice(0, 24),
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const isRetryable =
        msg.includes('503') ||
        msg.includes('504') ||
        msg.includes('UNAVAILABLE') ||
        msg.includes('DEADLINE_EXCEEDED') ||
        msg.includes('429') ||
        msg.toLowerCase().includes('timeout') ||
        msg.toLowerCase().includes('abort');
      if (i < modelsToTry.length - 1 && isRetryable) {
        await new Promise((r) => setTimeout(r, 400));
        continue;
      }
      console.error('[runGlobalGoogleSearchIntel] error:', msg.slice(0, 220));
      return null;
    }
  }
  return null;
}

function extractSiteIntelFromHtml(html: string, baseUrl: string) {
  const emailMatches = html.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || [];
  const emails = [...new Set(emailMatches.map((e) => e.toLowerCase()))]
    .filter(
      (e) =>
        !e.endsWith('.png') &&
        !e.endsWith('.jpg') &&
        !e.endsWith('.jpeg') &&
        !e.endsWith('.svg') &&
        !e.endsWith('.webp') &&
        !e.endsWith('.woff2') &&
        !e.includes('@example.')
    )
    .slice(0, 40);

  const telHrefMatches = [...html.matchAll(/href=["']tel:([^"']+)["']/gi)].map((m) => m[1].trim());
  const intlPhoneMatches = html.match(/\+\d{1,3}[\s.-]?\(?\d{1,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}/g) || [];
  const phones = [...new Set([...telHrefMatches, ...intlPhoneMatches].map((p) => p.trim()))].slice(0, 25);

  const socialPatterns: Array<{ platform: string; regex: RegExp }> = [
    { platform: 'Instagram', regex: /https?:\/\/(?:www\.)?instagram\.com\/[a-zA-Z0-9._-]+/gi },
    { platform: 'LinkedIn', regex: /https?:\/\/(?:[a-z]{2,3}\.)?linkedin\.com\/(?:in|company|school)\/[a-zA-Z0-9._-]+/gi },
    { platform: 'Facebook', regex: /https?:\/\/(?:www\.|m\.)?facebook\.com\/[a-zA-Z0-9._-]+/gi },
    { platform: 'X / Twitter', regex: /https?:\/\/(?:www\.)?(?:twitter\.com|x\.com)\/[a-zA-Z0-9_]+/gi },
    { platform: 'GitHub', regex: /https?:\/\/(?:www\.)?github\.com\/[a-zA-Z0-9._-]+/gi },
    { platform: 'YouTube', regex: /https?:\/\/(?:www\.)?youtube\.com\/(?:@|channel\/|c\/|user\/)[a-zA-Z0-9._-]+/gi },
    { platform: 'TikTok', regex: /https?:\/\/(?:www\.)?tiktok\.com\/@[a-zA-Z0-9._-]+/gi },
    { platform: 'Threads', regex: /https?:\/\/(?:www\.)?threads\.net\/@[a-zA-Z0-9._-]+/gi },
    { platform: 'Pinterest', regex: /https?:\/\/(?:www\.)?pinterest\.[a-z.]+\/[a-zA-Z0-9._-]+/gi },
    { platform: 'Twitch', regex: /https?:\/\/(?:www\.)?twitch\.tv\/[a-zA-Z0-9._-]+/gi },
    { platform: 'Discord', regex: /https?:\/\/(?:discord\.gg|discord\.com\/invite)\/[a-zA-Z0-9_-]+/gi },
    { platform: 'Telegram', regex: /https?:\/\/(?:t\.me|telegram\.me)\/[a-zA-Z0-9_]+/gi },
    { platform: 'WhatsApp', regex: /https?:\/\/(?:wa\.me|api\.whatsapp\.com)\/[^\s"'<>]+/gi },
  ];

  const socialMap = new Map<string, { platform: string; url: string }>();
  for (const sp of socialPatterns) {
    const matches = html.match(sp.regex) || [];
    for (const m of matches) {
      if (!socialMap.has(m)) {
        socialMap.set(m, { platform: sp.platform, url: m });
      }
    }
  }

  const imgSet = new Set<string>();
  const ogMatches = html.matchAll(/<meta[^>]+(?:property|name)=["'](?:og:image|twitter:image)["'][^>]+content=["']([^"']+)["']/gi);
  for (const m of ogMatches) {
    try {
      imgSet.add(new URL(m[1], baseUrl).toString());
    } catch {
      // ignore invalid
    }
  }
  const imgTagMatches = html.matchAll(/<img[^>]+src=["']([^"']+)["']/gi);
  for (const m of imgTagMatches) {
    if (imgSet.size >= 24) break;
    const src = m[1];
    if (!src.startsWith('data:')) {
      try {
        imgSet.add(new URL(src, baseUrl).toString());
      } catch {
        // ignore invalid
      }
    }
  }

  const baseObj = new URL(baseUrl);
  const rootDomain = baseObj.hostname.replace(/^www\./, '');
  const internalLinks = new Set<string>();
  const externalDomains = new Set<string>();
  const documents = new Set<string>();
  const scriptUrls = new Set<string>();

  const hrefMatches = html.matchAll(/href=["']([^"'#]+)["']/gi);
  for (const m of hrefMatches) {
    const raw = m[1].trim();
    if (!raw || raw.startsWith('mailto:') || raw.startsWith('tel:') || raw.startsWith('javascript:')) continue;
    try {
      const resolved = new URL(raw, baseUrl);
      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') continue;
      if (/\.(pdf|docx?|xlsx?|csv|txt|xml|json|zip)(\?|$)/i.test(resolved.pathname)) {
        documents.add(resolved.toString());
      }
      const hostClean = resolved.hostname.toLowerCase();
      if (hostClean === baseObj.hostname.toLowerCase() || hostClean.endsWith(`.${rootDomain}`)) {
        if (!/\.(css|js|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|pdf|zip)$/i.test(resolved.pathname)) {
          internalLinks.add(`${resolved.origin}${resolved.pathname}`);
        }
      } else {
        externalDomains.add(hostClean);
      }
    } catch {
      // ignore malformed URL
    }
  }

  const scriptMatches = html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi);
  for (const m of scriptMatches) {
    try {
      const resolved = new URL(m[1], baseUrl);
      if (resolved.hostname.toLowerCase().endsWith(rootDomain)) {
        scriptUrls.add(resolved.toString());
      } else {
        externalDomains.add(resolved.hostname.toLowerCase());
      }
    } catch {
      // ignore
    }
  }

  const jsEndpoints = new Set<string>();
  const apiPathMatches = html.matchAll(/["'](\/(?:api|v[1-9]|graphql|auth|wp-json)\/[a-zA-Z0-9_./-]*)["']/g);
  for (const m of apiPathMatches) {
    jsEndpoints.add(m[1]);
  }

  const titleMatch = html.match(/<title[^>]*>([^<]{1,120})<\/title>/i);

  return {
    title: titleMatch ? titleMatch[1].trim() : null,
    emails,
    phones,
    socialLinks: Array.from(socialMap.values()).slice(0, 35),
    images: Array.from(imgSet).slice(0, 24),
    internalLinks: Array.from(internalLinks),
    externalDomains: Array.from(externalDomains),
    documents: Array.from(documents),
    scriptUrls: Array.from(scriptUrls),
    jsEndpoints: Array.from(jsEndpoints),
  };
}

// ============================================================================
// Sherlock-style Surface Web Person OSINT Helpers (23 Verified Platforms)
// ============================================================================

async function runSherlockChecks(username: string) {
  const u = encodeURIComponent(username);
  const ua = 'SebastianCyberTools/1.0';
  const browserUa =
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';

  type CheckResult = {
    platform: string;
    category: 'social' | 'dev' | 'identity' | 'community';
    found: boolean;
    url: string;
    displayName: string | null;
    bio: string | null;
    avatarUrl: string | null;
    extra: string | null;
  };

  const safeJsonCheck = async (
    platform: string,
    category: CheckResult['category'],
    apiUrl: string,
    profileUrl: string,
    parser: (data: unknown, status: number) => Omit<CheckResult, 'platform' | 'category' | 'url'>
  ): Promise<CheckResult> => {
    try {
      const resp = await fetch(apiUrl, {
        signal: AbortSignal.timeout(5500),
        headers: { 'User-Agent': ua, Accept: 'application/json' },
      });
      if (resp.status === 404 || resp.status === 400) {
        return { platform, category, found: false, url: profileUrl, displayName: null, bio: null, avatarUrl: null, extra: null };
      }
      const data = await resp.json().catch(() => null);
      const parsed = parser(data, resp.status);
      return { platform, category, url: profileUrl, ...parsed };
    } catch {
      return { platform, category, found: false, url: profileUrl, displayName: null, bio: null, avatarUrl: null, extra: null };
    }
  };

  const safeHtmlCheck = async (
    platform: string,
    category: CheckResult['category'],
    url: string,
    validator: (html: string, status: number) => Omit<CheckResult, 'platform' | 'category' | 'url'>,
    customUa?: string
  ): Promise<CheckResult> => {
    try {
      const resp = await fetch(url, {
        signal: AbortSignal.timeout(5500),
        headers: { 'User-Agent': customUa || 'Mozilla/5.0 (compatible; SebastianCyberTools/1.0)' },
      });
      const html = await resp.text().catch(() => '');
      const parsed = validator(html, resp.status);
      return { platform, category, url, ...parsed };
    } catch {
      return { platform, category, found: false, url, displayName: null, bio: null, avatarUrl: null, extra: null };
    }
  };

  const checks: Promise<CheckResult>[] = [
    safeHtmlCheck(
      'YouTube',
      'social',
      `https://www.youtube.com/@${u}`,
      (html, st) => {
        if (st !== 200) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
        const title = html.match(/<title>([^<]+)<\/title>/i)?.[1]?.replace(' - YouTube', '').trim() || null;
        if (!title || title === '404 Not Found') return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
        const avatar = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1] || null;
        const bio = html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']+)["']/i)?.[1] || null;
        return {
          found: true,
          displayName: title,
          bio: bio ? bio.slice(0, 140) : null,
          avatarUrl: avatar,
          extra: `Canal YouTube @${username}`,
        };
      },
      browserUa
    ),
    safeJsonCheck(
      'TikTok',
      'social',
      `https://www.tiktok.com/oembed?url=https://www.tiktok.com/@${u}`,
      `https://www.tiktok.com/@${u}`,
      (d, st) => {
        const o = d as Record<string, unknown> | null;
        if (st !== 200 || !o || !o.author_name) {
          return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
        }
        return {
          found: true,
          displayName: String(o.author_name),
          bio: typeof o.title === 'string' ? o.title : null,
          avatarUrl: null,
          extra: 'Perfil TikTok verificado via oEmbed',
        };
      }
    ),
    safeHtmlCheck(
      'Pinterest',
      'social',
      `https://www.pinterest.com/${u}/`,
      (html, st) => {
        if (st !== 200) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
        const title = html.match(/<title>([^<]+)<\/title>/i)?.[1] || '';
        if (!title.toLowerCase().includes('profile | pinterest')) {
          return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
        }
        const avatar = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1] || null;
        return {
          found: true,
          displayName: title.replace(/\s*-\s*Profile\s*\|\s*Pinterest/i, '').trim(),
          bio: null,
          avatarUrl: avatar,
          extra: 'Perfil público Pinterest',
        };
      },
      browserUa
    ),
    safeHtmlCheck(
      'Twitch',
      'social',
      `https://www.twitch.tv/${u}`,
      (html, st) => {
        if (st !== 200) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
        const title = html.match(/<title>([^<]+)<\/title>/i)?.[1]?.trim() || '';
        if (!title || title === 'Twitch' || !title.endsWith(' - Twitch')) {
          return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
        }
        const avatar = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1] || null;
        const bio = html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']+)["']/i)?.[1] || null;
        return {
          found: true,
          displayName: title.replace(/ - Twitch$/, '').trim(),
          bio: bio ? bio.slice(0, 140) : null,
          avatarUrl: avatar && !avatar.includes('ttv-static') ? avatar : null,
          extra: 'Canal público Twitch',
        };
      },
      browserUa
    ),
    safeHtmlCheck(
      'SoundCloud',
      'social',
      `https://soundcloud.com/${u}`,
      (html, st) => {
        if (st !== 200) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
        const title = html.match(/<title>([^<]+)<\/title>/i)?.[1] || '';
        if (!title || title.startsWith('SoundCloud - Hear')) {
          return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
        }
        const avatar = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1] || null;
        return {
          found: true,
          displayName: title.replace(/^Stream\s+/i, '').split('|')[0].trim(),
          bio: null,
          avatarUrl: avatar,
          extra: 'Perfil público SoundCloud',
        };
      },
      browserUa
    ),
    safeHtmlCheck(
      'Medium',
      'community',
      `https://medium.com/feed/@${u}`,
      (xml, st) => {
        if (st !== 200 || !xml.includes('<rss')) {
          return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
        }
        const title = xml.match(/<title><!\[CDATA\[([^\]]+)\]\]><\/title>|<title>([^<]+)<\/title>/i);
        const img = xml.match(/<image>\s*<url>([^<]+)<\/url>/i)?.[1] || null;
        const name = (title?.[1] || title?.[2] || username).replace('Stories by ', '').replace(' on Medium', '').trim();
        return {
          found: true,
          displayName: name,
          bio: null,
          avatarUrl: img,
          extra: 'Blog / Publicações Medium',
        };
      },
      browserUa
    ),
    safeHtmlCheck(
      'Steam',
      'community',
      `https://steamcommunity.com/id/${u}`,
      (html, st) => {
        if (st !== 200) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
        const title = html.match(/<title>([^<]+)<\/title>/i)?.[1]?.trim() || '';
        if (!title || title.includes(':: Error')) {
          return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
        }
        const avatar = html.match(/<link rel="image_src" href="([^"]+)"/i)?.[1] || null;
        return {
          found: true,
          displayName: title.replace(/^Steam Community ::\s*/i, '').trim(),
          bio: null,
          avatarUrl: avatar,
          extra: 'Perfil público Steam Community',
        };
      },
      browserUa
    ),
    safeJsonCheck('GitHub', 'dev', `https://api.github.com/users/${u}`, `https://github.com/${u}`, (d, st) => {
      const o = d as Record<string, unknown> | null;
      if (st !== 200 || !o || !o.login) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      return {
        found: true,
        displayName: (o.name as string) || (o.login as string),
        bio: (o.bio as string) || null,
        avatarUrl: (o.avatar_url as string) || null,
        extra: `${o.public_repos ?? 0} repos · ${o.followers ?? 0} seguidores${o.location ? ` · ${o.location}` : ''}`,
      };
    }),
    safeJsonCheck('GitLab', 'dev', `https://gitlab.com/api/v4/users?username=${u}`, `https://gitlab.com/${u}`, (d, st) => {
      const arr = Array.isArray(d) ? (d as Array<Record<string, unknown>>) : [];
      if (st !== 200 || arr.length === 0) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      const first = arr[0];
      return {
        found: true,
        displayName: (first.name as string) || (first.username as string),
        bio: null,
        avatarUrl: (first.avatar_url as string) || null,
        extra: `Estado: ${first.state || 'active'}`,
      };
    }),
    safeJsonCheck('Bluesky', 'social', `https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=${u}.bsky.social`, `https://bsky.app/profile/${u}.bsky.social`, (d, st) => {
      const o = d as Record<string, unknown> | null;
      if (st !== 200 || !o || !o.did) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      return {
        found: true,
        displayName: (o.displayName as string) || (o.handle as string),
        bio: (o.description as string) || null,
        avatarUrl: (o.avatar as string) || null,
        extra: `${o.followersCount ?? 0} seguidores · ${o.postsCount ?? 0} publicações`,
      };
    }),
    safeJsonCheck('Mastodon', 'social', `https://mastodon.social/api/v1/accounts/lookup?acct=${u}`, `https://mastodon.social/@${u}`, (d, st) => {
      const o = d as Record<string, unknown> | null;
      if (st !== 200 || !o || !o.id) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      return {
        found: true,
        displayName: (o.display_name as string) || (o.username as string),
        bio: typeof o.note === 'string' ? o.note.replace(/<[^>]+>/g, ' ').trim().slice(0, 140) : null,
        avatarUrl: (o.avatar as string) || null,
        extra: `${o.followers_count ?? 0} seguidores`,
      };
    }),
    safeJsonCheck('Dev.to', 'dev', `https://dev.to/api/users/by_username?url=${u}`, `https://dev.to/${u}`, (d, st) => {
      const o = d as Record<string, unknown> | null;
      if (st !== 200 || !o || !o.id) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      return {
        found: true,
        displayName: (o.name as string) || (o.username as string),
        bio: (o.summary as string) || null,
        avatarUrl: (o.profile_image as string) || null,
        extra: [o.github_username ? `GitHub: ${o.github_username}` : null, o.twitter_username ? `X: ${o.twitter_username}` : null].filter(Boolean).join(' · ') || null,
      };
    }),
    safeJsonCheck('Keybase', 'identity', `https://keybase.io/_/api/1.0/user/lookup.json?usernames=${u}`, `https://keybase.io/${u}`, (d, st) => {
      const o = d as { them?: Array<Record<string, unknown>> } | null;
      const user = o?.them?.[0];
      if (st !== 200 || !user || !user.basics) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      const prof = (user.profile as Record<string, string>) || {};
      const pics = (user.pictures as { primary?: { url?: string } }) || {};
      return {
        found: true,
        displayName: prof.full_name || username,
        bio: prof.bio || null,
        avatarUrl: pics.primary?.url || null,
        extra: prof.location || 'Identidade criptográfica Keybase',
      };
    }),
    safeJsonCheck('Codeberg', 'dev', `https://codeberg.org/api/v1/users/${u}`, `https://codeberg.org/${u}`, (d, st) => {
      const o = d as Record<string, unknown> | null;
      if (st !== 200 || !o || !o.login) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      return {
        found: true,
        displayName: (o.full_name as string) || (o.login as string),
        bio: (o.description as string) || null,
        avatarUrl: (o.avatar_url as string) || null,
        extra: null,
      };
    }),
    safeJsonCheck('HuggingFace', 'dev', `https://huggingface.co/api/users/${u}/overview`, `https://huggingface.co/${u}`, (d, st) => {
      const o = d as Record<string, unknown> | null;
      if (st !== 200 || !o || !o._id) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      return {
        found: true,
        displayName: (o.fullname as string) || (o.user as string) || username,
        bio: null,
        avatarUrl: (o.avatarUrl as string) || null,
        extra: `${o.numModels ?? 0} modelos · ${o.numDatasets ?? 0} datasets`,
      };
    }),
    safeJsonCheck('Docker Hub', 'dev', `https://hub.docker.com/v2/users/${u}/`, `https://hub.docker.com/u/${u}`, (d, st) => {
      const o = d as Record<string, unknown> | null;
      if (st !== 200 || !o || !o.id) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      return {
        found: true,
        displayName: (o.full_name as string) || (o.username as string) || username,
        bio: null,
        avatarUrl: (o.gravatar_url as string) || null,
        extra: o.date_joined ? `Membro desde ${String(o.date_joined).slice(0, 10)}` : null,
      };
    }),
    safeJsonCheck('Chess.com', 'community', `https://api.chess.com/pub/player/${u}`, `https://www.chess.com/member/${u}`, (d, st) => {
      const o = d as Record<string, unknown> | null;
      if (st !== 200 || !o || !o.player_id) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      return {
        found: true,
        displayName: (o.name as string) || (o.username as string) || username,
        bio: null,
        avatarUrl: (o.avatar as string) || null,
        extra: o.status ? `Conta: ${o.status}` : null,
      };
    }),
    safeJsonCheck('Lichess', 'community', `https://lichess.org/api/user/${u}`, `https://lichess.org/@/${u}`, (d, st) => {
      const o = d as Record<string, unknown> | null;
      if (st !== 200 || !o || !o.id) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      return {
        found: true,
        displayName: (o.username as string) || username,
        bio: null,
        avatarUrl: null,
        extra: o.count ? `${(o.count as { all?: number }).all ?? 0} partidas` : null,
      };
    }),
    safeJsonCheck('HackerNews', 'community', `https://hacker-news.firebaseio.com/v0/user/${u}.json`, `https://news.ycombinator.com/user?id=${u}`, (d, st) => {
      const o = d as Record<string, unknown> | null;
      if (st !== 200 || !o || !o.id) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      return {
        found: true,
        displayName: (o.id as string) || username,
        bio: typeof o.about === 'string' ? o.about.replace(/<[^>]+>/g, ' ').trim().slice(0, 140) : null,
        avatarUrl: null,
        extra: `Karma: ${o.karma ?? 0}`,
      };
    }),
    safeJsonCheck('npm', 'dev', `https://registry.npmjs.org/-/v1/search?text=maintainer:${u}&size=1`, `https://www.npmjs.com/~${u}`, (d, st) => {
      const o = d as { total?: number } | null;
      if (st !== 200 || !o || !o.total || o.total === 0) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      return {
        found: true,
        displayName: username,
        bio: null,
        avatarUrl: null,
        extra: `${o.total} pacotes publicados como maintainer`,
      };
    }),
    safeHtmlCheck('PyPI', 'dev', `https://pypi.org/user/${u}/`, (_html, st) => ({
      found: st === 200,
      displayName: st === 200 ? username : null,
      bio: null,
      avatarUrl: null,
      extra: st === 200 ? 'Perfil público de desenvolvedor Python' : null,
    })),
    safeHtmlCheck('Linktree', 'social', `https://linktr.ee/${u}`, (html, st) => {
      if (st !== 200) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      const ogImg = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1] || null;
      const title = html.match(/<title>([^<]+)<\/title>/i)?.[1]?.replace(' | Linktree', '').trim() || username;
      return {
        found: true,
        displayName: title,
        bio: null,
        avatarUrl: ogImg,
        extra: 'Agregador público de links sociais',
      };
    }),
    safeHtmlCheck('Telegram', 'social', `https://t.me/${u}`, (html, st) => {
      if (st !== 200) return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      const hasPhoto = html.includes('tgme_page_photo_image');
      const hasExtra = html.includes('tgme_page_extra');
      const hasDesc = html.includes('tgme_page_description');
      if (!hasPhoto && !hasExtra && !hasDesc) {
        return { found: false, displayName: null, bio: null, avatarUrl: null, extra: null };
      }
      const title = html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']+)["']/i)?.[1] || username;
      const img = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1] || null;
      const desc = html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']+)["']/i)?.[1] || null;
      return {
        found: true,
        displayName: title,
        bio: desc,
        avatarUrl: img && !img.includes('telegram.org/img/t_logo') ? img : null,
        extra: 'Perfil/Canal público Telegram',
      };
    }),
  ];

  return Promise.all(checks);
}

function generateEmailCandidates(query: string): string[] {
  const clean = query.trim().toLowerCase();
  const candidates = new Set<string>();

  if (clean.includes('@')) {
    const [local, domain] = clean.split('@');
    if (local && domain) {
      candidates.add(`${local}@${domain}`);
      const stripped = local.replace(/[._-]/g, '');
      if (stripped !== local) candidates.add(`${stripped}@${domain}`);
      // Gmail / cross-provider similarities
      const providers = ['gmail.com', 'outlook.com', 'hotmail.com', 'proton.me', 'yahoo.com'];
      for (const p of providers) {
        candidates.add(`${local}@${p}`);
        if (stripped !== local) candidates.add(`${stripped}@${p}`);
      }
      if (local.includes('.')) {
        candidates.add(`${local.replace(/\./g, '_')}@gmail.com`);
      }
    }
    return Array.from(candidates).slice(0, 10);
  }

  // Build candidates from full name (e.g. "Sebastian Silva")
  const tokens = clean
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9\s]/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);

  if (tokens.length === 1) {
    const t = tokens[0];
    ['gmail.com', 'outlook.com', 'proton.me', 'yahoo.com', 'hotmail.com'].forEach((p) => {
      candidates.add(`${t}@${p}`);
    });
  } else if (tokens.length >= 2) {
    const first = tokens[0];
    const last = tokens[tokens.length - 1];
    const locals = [
      `${first}.${last}`,
      `${first}${last}`,
      `${first[0]}.${last}`,
      `${first}_${last}`,
      `${last}.${first}`,
      `${first}${last[0]}`,
    ];
    locals.forEach((l) => candidates.add(`${l}@gmail.com`));
    candidates.add(`${first}.${last}@outlook.com`);
    candidates.add(`${first}.${last}@proton.me`);
    candidates.add(`${first}.${last}@yahoo.com`);
  }

  return Array.from(candidates).slice(0, 10);
}

async function verifyEmailCandidatePublicly(email: string) {
  const md5 = crypto.createHash('md5').update(email.trim().toLowerCase()).digest('hex');
  const domain = email.split('@')[1] || '';

  const [mxValid, gravatar, openPgpFound] = await Promise.all([
    dns
      .resolveMx(domain)
      .then((r) => r.length > 0)
      .catch(() => false),
    fetch(`https://en.gravatar.com/${md5}.json`, {
      signal: AbortSignal.timeout(4500),
      headers: { 'User-Agent': 'SebastianCyberTools/1.0' },
    })
      .then(async (r) => {
        if (!r.ok) return null;
        const j = (await r.json()) as { entry?: Array<Record<string, unknown>> };
        return j.entry?.[0] || null;
      })
      .catch(() => null),
    fetch(`https://keys.openpgp.org/vks/v1/by-email/${encodeURIComponent(email)}`, {
      signal: AbortSignal.timeout(4500),
    })
      .then((r) => r.ok)
      .catch(() => false),
  ]);

  return {
    email,
    mxValid,
    gravatarFound: Boolean(gravatar),
    gravatarName: gravatar ? ((gravatar.displayName as string) || (gravatar.preferredUsername as string) || null) : null,
    gravatarAvatar: gravatar ? ((gravatar.thumbnailUrl as string) || null) : null,
    gravatarProfileUrl: gravatar ? ((gravatar.profileUrl as string) || `https://gravatar.com/${md5}`) : null,
    openPgpFound,
    githubMatchUrl: null as string | null,
  };
}

function analyzePhoneInput(rawPhone: string) {
  const digitsOnly = rawPhone.replace(/[^\d+]/g, '');
  if (digitsOnly.replace(/\+/g, '').length < 7) return null;
  const e164 = digitsOnly.startsWith('+') ? digitsOnly : `+${digitsOnly}`;
  const numPart = e164.slice(1);

  const prefixes: Array<{ code: string; country: string }> = [
    { code: '351', country: 'Portugal (+351)' },
    { code: '244', country: 'Angola (+244)' },
    { code: '258', country: 'Moçambique (+258)' },
    { code: '238', country: 'Cabo Verde (+238)' },
    { code: '245', country: 'Guiné-Bissau (+245)' },
    { code: '239', country: 'São Tomé e Príncipe (+239)' },
    { code: '55', country: 'Brasil (+55)' },
    { code: '34', country: 'Espanha (+34)' },
    { code: '33', country: 'França (+33)' },
    { code: '44', country: 'Reino Unido (+44)' },
    { code: '49', country: 'Alemanha (+49)' },
    { code: '39', country: 'Itália (+39)' },
    { code: '41', country: 'Suíça (+41)' },
    { code: '1', country: 'EUA / Canadá (+1)' },
  ];

  const matchedPrefix = prefixes.find((p) => numPart.startsWith(p.code));
  const localDigits = matchedPrefix ? numPart.slice(matchedPrefix.code.length) : numPart;

  const variants = [
    e164,
    localDigits,
    matchedPrefix ? `+${matchedPrefix.code} ${localDigits}` : e164,
    localDigits.length === 9 ? `${localDigits.slice(0, 3)} ${localDigits.slice(3, 6)} ${localDigits.slice(6)}` : localDigits,
  ];

  return {
    raw: rawPhone.trim(),
    e164,
    countryGuess: matchedPrefix ? matchedPrefix.country : 'Código de país internacional / não mapeado',
    whatsappLink: `https://wa.me/${numPart}`,
    telegramHint: `https://t.me/${e164}`,
    variants: [...new Set(variants)],
  };
}

// ============================================================================
// Express App & API Routes
// ============================================================================

const app = express();
app.use(express.json({ limit: '5mb' }));

app.get('/api/health', (_req: Request, res: Response) => {
  res.json({ status: 'ok', startedAt: SERVER_STARTED_AT, node: process.version });
});

app.get('/api/state', async (_req: Request, res: Response) => {
  const state = await loadState();
  res.json({ ...state, serverStartedAt: SERVER_STARTED_AT });
});

app.post('/api/history', async (req: Request, res: Response) => {
  try {
    const record = req.body as Record<string, unknown>;
    if (!record || typeof record.toolId !== 'string' || typeof record.target !== 'string') {
      res.status(400).json({ error: 'Registo de análise inválido.' });
      return;
    }
    const state = await loadState();
    state.history = [record, ...state.history].slice(0, 200);
    await saveState(state);
    res.json({ ok: true, count: state.history.length });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Erro ao guardar histórico.' });
  }
});

app.delete('/api/history', async (_req: Request, res: Response) => {
  try {
    const state = await loadState();
    state.history = [];
    await saveState(state);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Erro ao limpar histórico.' });
  }
});

app.put('/api/settings', async (req: Request, res: Response) => {
  try {
    const incoming = req.body as Partial<StoredState['settings']>;
    const state = await loadState();
    state.settings = {
      operatorName:
        typeof incoming.operatorName === 'string' && incoming.operatorName.trim()
          ? incoming.operatorName.trim().slice(0, 40)
          : state.settings.operatorName,
      requestTimeoutMs:
        typeof incoming.requestTimeoutMs === 'number'
          ? Math.min(20000, Math.max(2000, incoming.requestTimeoutMs))
          : state.settings.requestTimeoutMs,
      customUserAgent:
        typeof incoming.customUserAgent === 'string' && incoming.customUserAgent.trim()
          ? incoming.customUserAgent.trim().slice(0, 120)
          : state.settings.customUserAgent,
      courseName:
        typeof incoming.courseName === 'string'
          ? incoming.courseName.trim().slice(0, 120)
          : state.settings.courseName,
      studentName:
        typeof incoming.studentName === 'string'
          ? incoming.studentName.trim().slice(0, 80)
          : state.settings.studentName,
      authorizationScope:
        typeof incoming.authorizationScope === 'string'
          ? incoming.authorizationScope.trim().slice(0, 240)
          : state.settings.authorizationScope,
    };
    await saveState(state);
    res.json({ ok: true, settings: state.settings });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Erro ao guardar definições.' });
  }
});

// 1. OSINT Intelligence for Sites/Domains/IPs (Whole-Site Deep Crawler + Global Subdomains/URLScan/RIPEstat/Wayback + Google Search Grounding)
app.post('/api/osint', async (req: Request, res: Response) => {
  const start = Date.now();
  try {
    const { target } = req.body as { target?: string };
    if (!target || typeof target !== 'string') {
      res.status(400).json({ error: 'Indique um domínio ou IP público.' });
      return;
    }

    const state = await loadState();
    const timeoutMs = state.settings.requestTimeoutMs;
    const { host, isIp, addresses } = await resolveAndValidatePublicHost(target);
    const primaryIp = addresses[0].address;

    const [
      aRes,
      aaaaRes,
      mxRes,
      nsRes,
      txtRes,
      caaRes,
      soaRes,
      cnameRes,
      ptrRes,
      rdap,
      geoIp,
      bgpInfo,
      wayback,
      subAndScan,
      globalWebIntel,
      wikidataSiteIntel,
    ] = await Promise.all([
      isIp ? Promise.resolve([]) : dns.resolve4(host).catch(() => []),
      isIp ? Promise.resolve([]) : dns.resolve6(host).catch(() => []),
      isIp ? Promise.resolve([]) : dns.resolveMx(host).catch(() => []),
      isIp ? Promise.resolve([]) : dns.resolveNs(host).catch(() => []),
      isIp ? Promise.resolve([]) : dns.resolveTxt(host).catch(() => []),
      isIp ? Promise.resolve([]) : dns.resolveCaa(host).catch(() => []),
      isIp ? Promise.resolve(null) : dns.resolveSoa(host).catch(() => null),
      isIp ? Promise.resolve([]) : dns.resolveCname(host).catch(() => []),
      dns.reverse(primaryIp).catch(() => []),
      fetchRdap(host, isIp, timeoutMs),
      fetchGeoIp(primaryIp, Math.min(timeoutMs, 5000)),
      fetchRipeBgpInfo(primaryIp),
      fetchWaybackAvailability(host),
      isIp ? Promise.resolve({ subdomains: [], urlScanHits: [] }) : fetchSubdomainsAndUrlScan(host),
      runGlobalGoogleSearchIntel(
        `Pesquisa na web mundial pública pelo alvo "${host}" (excluindo dark web): resume em Português a presença pública do site, principais páginas ou documentos indexados e perfis oficiais em redes sociais (Facebook, Instagram, TikTok, LinkedIn, X, YouTube).`
      ),
      isIp
        ? Promise.resolve({ entityLabel: null, entityDescription: null, links: [] })
        : fetchWikidataSocialIntel(host.replace(/^www\./, '').split('.')[0], host.replace(/^www\./, '').toLowerCase()),
    ]);

    let robotsTxtPresent = false;
    let robotsPreview = '';
    let securityTxtPresent = false;
    let securityTxtContent = '';
    let sitemapPresent = false;
    let sitemapUrlsCount = 0;

    const emailSet = new Set<string>();
    const phoneSet = new Set<string>();
    const socialMap = new Map<string, { platform: string; url: string }>();
    const imageSet = new Set<string>();
    const documentSet = new Set<string>();
    const externalDomainSet = new Set<string>();
    const internalRouteSet = new Set<string>();
    const jsEndpointSet = new Set<string>();
    const crawledPages: Array<{
      url: string;
      status: number;
      title: string | null;
      emailsCount: number;
      linksCount: number;
    }> = [];

    if (!isIp) {
      const [robotsSettled, secSettled, sitemapSettled, homeSettled] = await Promise.allSettled([
        safeFetchPublic(`https://${host}/robots.txt`, Math.min(timeoutMs, 4000), state.settings.customUserAgent),
        safeFetchPublic(`https://${host}/.well-known/security.txt`, Math.min(timeoutMs, 4000), state.settings.customUserAgent),
        safeFetchPublic(`https://${host}/sitemap.xml`, Math.min(timeoutMs, 4500), state.settings.customUserAgent),
        safeFetchPublic(`https://${host}/`, Math.min(timeoutMs, 6000), state.settings.customUserAgent),
      ]);

      const candidateUrls = new Set<string>();
      if (robotsSettled.status === 'fulfilled' && robotsSettled.value.response.ok) {
        const text = await robotsSettled.value.response.text();
        if (!text.trim().startsWith('<!DOCTYPE') && !text.trim().startsWith('<html')) {
          robotsTxtPresent = true;
          robotsPreview = text.slice(0, 1500);
          for (const line of text.split('\n')) {
            const allowOrDisallow = line.match(/^(?:Disallow|Allow):\s*(\/[^\s*]+)/i);
            if (allowOrDisallow?.[1]) {
              internalRouteSet.add(allowOrDisallow[1]);
              if (candidateUrls.size < 14) {
                candidateUrls.add(`https://${host}${allowOrDisallow[1]}`);
              }
            }
          }
        }
      }

      if (secSettled.status === 'fulfilled' && secSettled.value.response.ok) {
        const text = await secSettled.value.response.text();
        if (!text.trim().startsWith('<!DOCTYPE') && !text.trim().startsWith('<html')) {
          securityTxtPresent = true;
          securityTxtContent = text.slice(0, 1200);
        }
      }

      if (sitemapSettled.status === 'fulfilled' && sitemapSettled.value.response.ok) {
        const xml = await sitemapSettled.value.response.text();
        if (xml.includes('<loc>')) {
          sitemapPresent = true;
          const locs = [...xml.matchAll(/<loc>([^<]+)<\/loc>/gi)].map((m) => m[1].trim());
          sitemapUrlsCount = locs.length;
          for (const loc of locs.slice(0, 12)) {
            candidateUrls.add(loc);
            try {
              internalRouteSet.add(new URL(loc).pathname);
            } catch {
              // ignore
            }
          }
        }
      }

      const scriptCandidates = new Set<string>();
      if (homeSettled.status === 'fulfilled') {
        const homeResp = homeSettled.value.response;
        const homeUrl = homeSettled.value.finalUrl;
        const html = await homeResp.text().catch(() => '');
        const extracted = extractSiteIntelFromHtml(html, homeUrl);
        extracted.emails.forEach((e) => emailSet.add(e));
        extracted.phones.forEach((p) => phoneSet.add(p));
        extracted.socialLinks.forEach((s) => socialMap.set(s.url, s));
        extracted.images.forEach((img) => imageSet.add(img));
        extracted.documents.forEach((doc) => documentSet.add(doc));
        extracted.externalDomains.forEach((dom) => externalDomainSet.add(dom));
        extracted.jsEndpoints.forEach((ep) => jsEndpointSet.add(ep));
        extracted.scriptUrls.forEach((su) => scriptCandidates.add(su));

        for (const il of extracted.internalLinks) {
          candidateUrls.add(il);
          try {
            internalRouteSet.add(new URL(il).pathname);
          } catch {
            // ignore
          }
        }
        crawledPages.push({
          url: homeUrl,
          status: homeResp.status,
          title: extracted.title,
          emailsCount: extracted.emails.length,
          linksCount: extracted.internalLinks.length,
        });
      }

      // Add high-value common pages if not already present
      const originBase = homeSettled.status === 'fulfilled' ? new URL(homeSettled.value.finalUrl).origin : `https://${host}`;
      for (const pathSuffix of ['/contact', '/contacto', '/contactos', '/about', '/sobre', '/team', '/equipa', '/privacy', '/legal']) {
        candidateUrls.add(`${originBase}${pathSuffix}`);
      }

      // Crawl up to 10 internal pages + up to 3 JS bundles in parallel (bounded, domain-scoped & SSRF-safe)
      const rootDomain = host.replace(/^www\./, '').toLowerCase();
      const crawledSet = new Set(crawledPages.map((p) => p.url));
      const pagesToCrawl = Array.from(candidateUrls)
        .filter((u) => {
          if (crawledSet.has(u)) return false;
          try {
            const parsed = new URL(u);
            const h = parsed.hostname.toLowerCase();
            return (
              (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
              (h === host.toLowerCase() || h === rootDomain || h.endsWith(`.${rootDomain}`))
            );
          } catch {
            return false;
          }
        })
        .slice(0, 10);
      const scriptsToInspect = Array.from(scriptCandidates).slice(0, 3);

      const [pageSettled, scriptSettled] = await Promise.all([
        Promise.allSettled(
          pagesToCrawl.map((u) => safeFetchPublic(u, Math.min(timeoutMs, 4500), state.settings.customUserAgent))
        ),
        Promise.allSettled(
          scriptsToInspect.map((u) => safeFetchPublic(u, Math.min(timeoutMs, 4000), state.settings.customUserAgent))
        ),
      ]);

      for (const item of pageSettled) {
        if (item.status !== 'fulfilled') continue;
        const { response, finalUrl } = item.value;
        if (response.status >= 400 && response.status !== 403 && response.status !== 401) continue;
        const ctype = response.headers.get('content-type') || '';
        if (!ctype.includes('text/html') && !ctype.includes('application/xhtml')) continue;
        const html = await response.text().catch(() => '');
        const extracted = extractSiteIntelFromHtml(html, finalUrl);
        extracted.emails.forEach((e) => emailSet.add(e));
        extracted.phones.forEach((p) => phoneSet.add(p));
        extracted.socialLinks.forEach((s) => socialMap.set(s.url, s));
        extracted.images.forEach((img) => imageSet.add(img));
        extracted.documents.forEach((doc) => documentSet.add(doc));
        extracted.externalDomains.forEach((dom) => externalDomainSet.add(dom));
        extracted.jsEndpoints.forEach((ep) => jsEndpointSet.add(ep));
        extracted.internalLinks.forEach((il) => {
          try {
            internalRouteSet.add(new URL(il).pathname);
          } catch {
            // ignore
          }
        });
        crawledPages.push({
          url: finalUrl,
          status: response.status,
          title: extracted.title,
          emailsCount: extracted.emails.length,
          linksCount: extracted.internalLinks.length,
        });
      }

      for (const item of scriptSettled) {
        if (item.status !== 'fulfilled' || !item.value.response.ok) continue;
        const jsText = (await item.value.response.text().catch(() => '')).slice(0, 350000);
        const extracted = extractSiteIntelFromHtml(jsText, item.value.finalUrl);
        extracted.emails.forEach((e) => emailSet.add(e));
        extracted.socialLinks.forEach((s) => socialMap.set(s.url, s));
        extracted.jsEndpoints.forEach((ep) => jsEndpointSet.add(ep));
      }
    }

    // Merge any discovered social links from global Google Search grounding & Wikidata
    const mergedWebHitsMap = new Map<string, { title: string; url: string; platform: string }>();
    for (const hit of globalWebIntel?.webHits || []) {
      mergedWebHitsMap.set(hit.url, hit);
      if (hit.platform !== 'Web Aberta' && !socialMap.has(hit.url)) {
        socialMap.set(hit.url, { platform: hit.platform, url: hit.url });
      }
    }
    const domainCore = host.replace(/^www\./, '').toLowerCase();
    const wikidataSiteMatchesDomain = wikidataSiteIntel.links.some((l) => l.url.toLowerCase().includes(domainCore));
    if (wikidataSiteMatchesDomain) {
      for (const hit of wikidataSiteIntel.links) {
        if (!mergedWebHitsMap.has(hit.url)) mergedWebHitsMap.set(hit.url, hit);
        if (hit.platform !== 'Web Aberta' && !socialMap.has(hit.url)) {
          socialMap.set(hit.url, { platform: hit.platform, url: hit.url });
        }
      }
    }
    const combinedGlobalWebIntel =
      globalWebIntel || mergedWebHitsMap.size > 0
        ? {
            summary:
              globalWebIntel?.summary ||
              (wikidataSiteIntel.entityLabel
                ? `${wikidataSiteIntel.entityLabel}${wikidataSiteIntel.entityDescription ? ` — ${wikidataSiteIntel.entityDescription}` : ''} (registo oficial verificado na base global Wikidata).`
                : null),
            webHits: Array.from(mergedWebHitsMap.values()).slice(0, 24),
          }
        : null;

    res.json({
      target: host,
      isIp,
      resolvedIps: addresses,
      reverseDns: ptrRes,
      dnsRecords: {
        A: aRes,
        AAAA: aaaaRes,
        MX: mxRes,
        NS: nsRes,
        TXT: txtRes.map((chunks) => chunks.join('')),
        CAA: caaRes,
        SOA: soaRes,
        CNAME: cnameRes,
      },
      rdap,
      geoIp,
      bgpInfo,
      wayback,
      subdomains: subAndScan.subdomains,
      urlScanHits: subAndScan.urlScanHits,
      crawledPages,
      siteIntel: {
        emails: Array.from(emailSet).slice(0, 50),
        phones: Array.from(phoneSet).slice(0, 30),
        socialLinks: Array.from(socialMap.values()).slice(0, 50),
        images: Array.from(imageSet).slice(0, 24),
        documents: Array.from(documentSet).slice(0, 30),
        externalDomains: Array.from(externalDomainSet).sort().slice(0, 40),
        internalRoutes: Array.from(internalRouteSet).sort().slice(0, 60),
        jsEndpoints: Array.from(jsEndpointSet).sort().slice(0, 30),
      },
      wellKnown: {
        robotsTxtPresent,
        robotsPreview,
        securityTxtPresent,
        securityTxtContent,
        sitemapPresent,
        sitemapUrlsCount,
      },
      globalWebIntel: combinedGlobalWebIntel,
      durationMs: Date.now() - start,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Erro na consulta OSINT.' });
  }
});

// 1B. Advanced Surface-Web Person, Social (23 Direct + Global Facebook/Instagram/TikTok/X/LinkedIn Search), Email, Photo & Phone OSINT
app.post('/api/osint-person', async (req: Request, res: Response) => {
  const start = Date.now();
  try {
    const { query, phone } = req.body as { query?: string; phone?: string };
    const cleanQuery = (query || '').trim();
    const cleanPhone = (phone || '').trim();

    if (!cleanQuery && !cleanPhone) {
      res.status(400).json({ error: 'Indique um nome, username, e-mail ou número de telefone.' });
      return;
    }

    // Derive username candidate when query is username or email local-part
    let usernameUsed: string | null = null;
    if (cleanQuery) {
      if (cleanQuery.includes('@')) {
        usernameUsed = cleanQuery.split('@')[0].replace(/[^a-zA-Z0-9._-]/g, '');
      } else if (!cleanQuery.includes(' ')) {
        usernameUsed = cleanQuery.replace(/^@/, '').replace(/[^a-zA-Z0-9._-]/g, '');
      } else {
        usernameUsed = cleanQuery
          .normalize('NFD')
          .replace(/[\u0300-\u036f]/g, '')
          .toLowerCase()
          .replace(/[^a-z0-9]/g, '');
      }
    }

    const emailCandidates = cleanQuery && !cleanQuery.startsWith('+') ? generateEmailCandidates(cleanQuery) : [];
    const phoneAnalysis = cleanPhone
      ? analyzePhoneInput(cleanPhone)
      : /^\+?\d[\d\s()-]{6,}$/.test(cleanQuery)
        ? analyzePhoneInput(cleanQuery)
        : null;

    const searchTerm = cleanQuery || phoneAnalysis?.e164 || '';

    const [
      socialProfiles,
      emailChecks,
      githubSearchMatches,
      ddgData,
      wikiPt,
      wikiEn,
      commonsPhotos,
      globalSocialRaw,
      wikidataPersonIntel,
    ] = await Promise.all([
      usernameUsed ? runSherlockChecks(usernameUsed) : Promise.resolve([]),
      emailCandidates.length > 0
        ? Promise.all(emailCandidates.map((e) => verifyEmailCandidatePublicly(e)))
        : Promise.resolve([]),
      cleanQuery && !phoneAnalysis
        ? fetch(`https://api.github.com/search/users?q=${encodeURIComponent(cleanQuery)}&per_page=8`, {
            signal: AbortSignal.timeout(5000),
            headers: { 'User-Agent': 'SebastianCyberTools/1.0' },
          })
            .then(async (r) => {
              if (!r.ok) return [];
              const j = (await r.json()) as { items?: Array<{ login: string; html_url: string; avatar_url: string }> };
              return (j.items || []).map((it) => ({
                login: it.login,
                url: it.html_url,
                avatarUrl: it.avatar_url,
              }));
            })
            .catch(() => [])
        : Promise.resolve([]),
      searchTerm
        ? fetch(`https://api.duckduckgo.com/?q=${encodeURIComponent(searchTerm)}&format=json&no_html=1`, {
            signal: AbortSignal.timeout(5000),
          })
            .then(async (r) => (r.ok ? ((await r.json()) as Record<string, unknown>) : null))
            .catch(() => null)
        : Promise.resolve(null),
      cleanQuery && !cleanQuery.includes('@') && !phoneAnalysis
        ? fetch(
            `https://pt.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(cleanQuery)}&format=json&srlimit=3`,
            { signal: AbortSignal.timeout(4500), headers: { 'User-Agent': 'SebastianCyberTools/1.0 (Educational-OSINT-Lab)' } }
          )
            .then(async (r) => (r.ok ? ((await r.json()) as Record<string, unknown>) : null))
            .catch(() => null)
        : Promise.resolve(null),
      cleanQuery && !cleanQuery.includes('@') && !phoneAnalysis
        ? fetch(
            `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(cleanQuery)}&format=json&srlimit=3`,
            { signal: AbortSignal.timeout(4500), headers: { 'User-Agent': 'SebastianCyberTools/1.0 (Educational-OSINT-Lab)' } }
          )
            .then(async (r) => (r.ok ? ((await r.json()) as Record<string, unknown>) : null))
            .catch(() => null)
        : Promise.resolve(null),
      cleanQuery && !cleanQuery.includes('@') && !phoneAnalysis
        ? fetch(
            `https://commons.wikimedia.org/w/api.php?action=query&generator=search&gsrsearch=${encodeURIComponent(cleanQuery)}&gsrnamespace=6&prop=imageinfo&iiprop=url&iiurlwidth=360&format=json&gsrlimit=8`,
            { signal: AbortSignal.timeout(5000), headers: { 'User-Agent': 'SebastianCyberTools/1.0 (Educational-OSINT-Lab)' } }
          )
            .then(async (r) => (r.ok ? ((await r.json()) as Record<string, unknown>) : null))
            .catch(() => null)
        : Promise.resolve(null),
      searchTerm
        ? runGlobalGoogleSearchIntel(
            `Pesquisa OSINT na web aberta mundial (sem dark web) para "${searchTerm}"${phoneAnalysis ? ` ou telefone "${phoneAnalysis.e164}"` : ''}. Procura perfis públicos reais no Facebook, Instagram, TikTok, LinkedIn, X/Twitter, Threads, YouTube e menções públicas na internet. Resume apenas o que encontrares indexado publicamente em Português.`
          )
        : Promise.resolve(null),
      cleanQuery && !cleanQuery.includes('@') && !phoneAnalysis
        ? fetchWikidataSocialIntel(cleanQuery)
        : Promise.resolve({ entityLabel: null, entityDescription: null, links: [] }),
    ]);

    // Aggregate real public photos found across Sherlock, Gravatar, GitHub, DDG, Wikimedia Commons
    const photoMap = new Map<string, { source: string; title: string; imageUrl: string; pageUrl: string }>();

    for (const sp of socialProfiles) {
      if (sp.found && sp.avatarUrl && !photoMap.has(sp.avatarUrl)) {
        photoMap.set(sp.avatarUrl, {
          source: sp.platform,
          title: sp.displayName || usernameUsed || sp.platform,
          imageUrl: sp.avatarUrl,
          pageUrl: sp.url,
        });
      }
    }
    for (const ec of emailChecks) {
      if (ec.gravatarFound && ec.gravatarAvatar && !photoMap.has(ec.gravatarAvatar)) {
        photoMap.set(ec.gravatarAvatar, {
          source: 'Gravatar',
          title: ec.gravatarName || ec.email,
          imageUrl: ec.gravatarAvatar,
          pageUrl: ec.gravatarProfileUrl || 'https://gravatar.com',
        });
      }
    }
    for (const gh of githubSearchMatches) {
      if (gh.avatarUrl && !photoMap.has(gh.avatarUrl)) {
        photoMap.set(gh.avatarUrl, {
          source: 'GitHub Search',
          title: gh.login,
          imageUrl: gh.avatarUrl,
          pageUrl: gh.url,
        });
      }
    }

    const commonsPages = (commonsPhotos as { query?: { pages?: Record<string, { title?: string; imageinfo?: Array<{ thumburl?: string; url?: string; descriptionurl?: string }> }> } } | null)?.query?.pages;
    if (commonsPages) {
      for (const page of Object.values(commonsPages)) {
        const info = page.imageinfo?.[0];
        const imgUrl = info?.thumburl || info?.url;
        if (imgUrl && !photoMap.has(imgUrl)) {
          photoMap.set(imgUrl, {
            source: 'Wikimedia Commons',
            title: (page.title || 'Imagem pública').replace(/^File:/, ''),
            imageUrl: imgUrl,
            pageUrl: info?.descriptionurl || imgUrl,
          });
        }
      }
    }

    const wikiResults: Array<{ title: string; snippet: string; url: string }> = [];
    const extractWiki = (w: Record<string, unknown> | null, lang: string) => {
      const list = (w as { query?: { search?: Array<{ title: string; snippet: string }> } } | null)?.query?.search || [];
      for (const item of list) {
        wikiResults.push({
          title: `${item.title} (${lang.toUpperCase()})`,
          snippet: item.snippet.replace(/<[^>]+>/g, ''),
          url: `https://${lang}.wikipedia.org/wiki/${encodeURIComponent(item.title.replace(/ /g, '_'))}`,
        });
      }
    };
    extractWiki(wikiPt, 'pt');
    extractWiki(wikiEn, 'en');

    const ddgAbstract = typeof ddgData?.Abstract === 'string' && ddgData.Abstract ? ddgData.Abstract : null;
    const ddgTitle = typeof ddgData?.Heading === 'string' && ddgData.Heading ? ddgData.Heading : null;
    const ddgUrl = typeof ddgData?.AbstractURL === 'string' && ddgData.AbstractURL ? ddgData.AbstractURL : null;
    const ddgImg =
      typeof ddgData?.Image === 'string' && ddgData.Image
        ? ddgData.Image.startsWith('http')
          ? ddgData.Image
          : `https://duckduckgo.com${ddgData.Image}`
        : null;

    if (ddgImg && !photoMap.has(ddgImg)) {
      photoMap.set(ddgImg, {
        source: 'DuckDuckGo / Wikipedia',
        title: ddgTitle || searchTerm,
        imageUrl: ddgImg,
        pageUrl: ddgUrl || 'https://duckduckgo.com',
      });
    }

    const mergedSocialMap = new Map<string, { title: string; url: string; platform: string }>();
    for (const hit of globalSocialRaw?.webHits || []) {
      mergedSocialMap.set(hit.url, hit);
    }
    for (const hit of wikidataPersonIntel.links) {
      if (!mergedSocialMap.has(hit.url)) {
        mergedSocialMap.set(hit.url, hit);
      }
    }

    const globalSocialIntel =
      globalSocialRaw || mergedSocialMap.size > 0 || wikidataPersonIntel.entityLabel
        ? {
            summary:
              globalSocialRaw?.summary ||
              (wikidataPersonIntel.entityLabel
                ? `Identidade pública confirmada via base global Wikidata: ${wikidataPersonIntel.entityLabel}${wikidataPersonIntel.entityDescription ? ` (${wikidataPersonIntel.entityDescription})` : ''}. Contas oficiais verificadas abaixo.`
                : null),
            discoveredLinks: Array.from(mergedSocialMap.values()).slice(0, 24),
          }
        : null;

    // Build Surface-Web Search Dorks (explicitly excluding dark web / .onion)
    const surfaceDorks: Array<{ label: string; engine: string; query: string; url: string }> = [];
    if (cleanQuery) {
      const qQuoted = `"${cleanQuery}"`;
      surfaceDorks.push(
        {
          label: 'Facebook, Instagram, TikTok, Threads & X (Busca Direta)',
          engine: 'Google Surface Web',
          query: `${qQuoted} (site:facebook.com OR site:instagram.com OR site:tiktok.com OR site:threads.net OR site:x.com OR site:linkedin.com)`,
          url: `https://www.google.com/search?q=${encodeURIComponent(`${qQuoted} (site:facebook.com OR site:instagram.com OR site:tiktok.com OR site:threads.net OR site:x.com OR site:linkedin.com)`)}`,
        },
        {
          label: 'Pesquisa Ampla na Web Aberta (Documentos, Menções)',
          engine: 'DuckDuckGo Surface',
          query: `${qQuoted} -site:onion.link`,
          url: `https://duckduckgo.com/?q=${encodeURIComponent(qQuoted)}`,
        },
        {
          label: 'Pesquisa de Fotos Públicas (Imagens)',
          engine: 'Google Imagens',
          query: cleanQuery,
          url: `https://www.google.com/search?tbm=isch&q=${encodeURIComponent(cleanQuery)}`,
        },
        {
          label: 'E-mails Gmail / Públicos Associados',
          engine: 'Bing Surface Web',
          query: `${qQuoted} "@gmail.com" OR "@outlook.com" OR "email"`,
          url: `https://www.bing.com/search?q=${encodeURIComponent(`${qQuoted} ("@gmail.com" OR "@outlook.com")`)}`,
        }
      );
    }

    if (phoneAnalysis) {
      const phoneExpr = phoneAnalysis.variants.map((v) => `"${v}"`).join(' OR ');
      surfaceDorks.push(
        {
          label: 'Números Publicados na Internet (Web Aberta)',
          engine: 'Google Surface Web',
          query: phoneExpr,
          url: `https://www.google.com/search?q=${encodeURIComponent(phoneExpr)}`,
        },
        {
          label: 'Números em Redes Sociais e Anúncios Públicos',
          engine: 'DuckDuckGo Surface',
          query: `${phoneExpr} (site:facebook.com OR site:instagram.com OR site:tiktok.com OR site:linkedin.com OR site:wa.me)`,
          url: `https://duckduckgo.com/?q=${encodeURIComponent(phoneExpr)}`,
        }
      );
    }

    res.json({
      query: searchTerm,
      usernameUsed,
      durationMs: Date.now() - start,
      socialProfiles,
      githubSearchMatches,
      emailChecks,
      publicPhotos: Array.from(photoMap.values()),
      knowledgeSummary: {
        title: ddgTitle,
        abstract: ddgAbstract,
        abstractUrl: ddgUrl,
        imageUrl: ddgImg,
        wikiResults: wikiResults.slice(0, 6),
      },
      phoneAnalysis,
      globalSocialIntel,
      surfaceDorks,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Erro na pesquisa OSINT.' });
  }
});

// 2. Passive Web Security Headers + WhatWeb Technology Fingerprinting + Standard Paths
app.post('/api/web-scan', async (req: Request, res: Response) => {
  const start = Date.now();
  try {
    const { url } = req.body as { url?: string };
    if (!url || typeof url !== 'string') {
      res.status(400).json({ error: 'Indique um URL válido (ex: https://exemplo.com).' });
      return;
    }

    const state = await loadState();
    const { response, finalUrl, resolvedIp, redirects } = await safeFetchPublic(
      url,
      state.settings.requestTimeoutMs,
      state.settings.customUserAgent
    );

    const headers = response.headers;
    const isHttps = finalUrl.startsWith('https://');
    const rawHtml = await response.text().catch(() => '');
    const titleMatch = rawHtml.match(/<title[^>]*>([^<]{1,120})<\/title>/i);
    const metaTitle = titleMatch ? titleMatch[1].trim() : null;

    // WhatWeb-style technology detection from real headers + HTML
    const technologies: Array<{ name: string; category: string; evidence: string }> = [];
    const serverHdr = headers.get('server');
    const poweredBy = headers.get('x-powered-by');
    if (serverHdr) technologies.push({ name: serverHdr, category: 'Servidor / Proxy', evidence: `Header Server: ${serverHdr}` });
    if (poweredBy) technologies.push({ name: poweredBy, category: 'Backend / Runtime', evidence: `Header X-Powered-By: ${poweredBy}` });
    if (headers.get('cf-ray')) technologies.push({ name: 'Cloudflare', category: 'CDN / WAF', evidence: 'Header cf-ray presente' });
    if (headers.get('x-vercel-id')) technologies.push({ name: 'Vercel', category: 'Hosting / Edge', evidence: 'Header x-vercel-id presente' });
    if (headers.get('x-amz-cf-id')) technologies.push({ name: 'Amazon CloudFront', category: 'CDN', evidence: 'Header x-amz-cf-id presente' });
    if (/wp-content|wp-includes/i.test(rawHtml)) technologies.push({ name: 'WordPress', category: 'CMS', evidence: 'Caminhos /wp-content/ no HTML' });
    if (/__NEXT_DATA__|_next\/static/i.test(rawHtml)) technologies.push({ name: 'Next.js', category: 'Framework', evidence: 'Bundle /_next/static' });
    if (/data-reactroot|__react|react-dom/i.test(rawHtml)) technologies.push({ name: 'React', category: 'UI Library', evidence: 'Marcadores React no DOM' });
    if (/ng-version|angular/i.test(rawHtml)) technologies.push({ name: 'Angular', category: 'Framework', evidence: 'Atributo ng-version' });
    if (/data-v-|__VUE__/i.test(rawHtml)) technologies.push({ name: 'Vue.js', category: 'Framework', evidence: 'Atributos Vue no DOM' });
    if (/tailwindcss|tw-/i.test(rawHtml)) technologies.push({ name: 'Tailwind CSS', category: 'CSS Framework', evidence: 'Referência Tailwind' });
    if (/bootstrap(\.min)?\.css/i.test(rawHtml)) technologies.push({ name: 'Bootstrap', category: 'CSS Framework', evidence: 'Folha de estilo Bootstrap' });
    if (/jquery(\.min)?\.js/i.test(rawHtml)) technologies.push({ name: 'jQuery', category: 'JS Library', evidence: 'Script jQuery' });
    if (/googletagmanager\.com|gtag\(/i.test(rawHtml)) technologies.push({ name: 'Google Tag Manager / Analytics', category: 'Analytics', evidence: 'Script gtag/GTM' });

    // Passive standard public metadata paths check
    const origin = new URL(finalUrl).origin;
    const standardPaths = ['/robots.txt', '/sitemap.xml', '/.well-known/security.txt', '/humans.txt', '/manifest.json', '/ads.txt'];
    const discoveredPaths = await Promise.all(
      standardPaths.map(async (p) => {
        try {
          const r = await safeFetchPublic(`${origin}${p}`, 3500, state.settings.customUserAgent);
          return { path: p, status: r.response.status, present: r.response.status >= 200 && r.response.status < 300 };
        } catch {
          return { path: p, status: 0, present: false };
        }
      })
    );

    const getSetCookie = (headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
    const rawCookies: string[] =
      typeof getSetCookie === 'function'
        ? getSetCookie.call(headers)
        : headers.get('set-cookie')
          ? [headers.get('set-cookie') as string]
          : [];

    const cookies = rawCookies.map((cookieStr) => {
      const parts = cookieStr.split(';').map((p) => p.trim());
      const nameVal = parts[0] || '';
      const name = nameVal.split('=')[0] || '(cookie)';
      const lowerParts = parts.slice(1).map((p) => p.toLowerCase());
      const sameSitePart = lowerParts.find((p) => p.startsWith('samesite='));
      return {
        name,
        httpOnly: lowerParts.includes('httponly'),
        secure: lowerParts.includes('secure'),
        sameSite: sameSitePart ? sameSitePart.split('=')[1] : null,
      };
    });

    const headerSpecs = [
      {
        header: 'Strict-Transport-Security',
        weight: 18,
        description: 'Força ligações HTTPS e protege contra ataques SSL stripping.',
        recommendation: 'Adicione: Strict-Transport-Security: max-age=31536000; includeSubDomains',
      },
      {
        header: 'Content-Security-Policy',
        weight: 20,
        description: 'Restringe origens de scripts, estilos e recursos para mitigar XSS.',
        recommendation: "Defina uma política CSP restritiva (ex: default-src 'self').",
      },
      {
        header: 'X-Frame-Options',
        weight: 12,
        description: 'Previne ataques de Clickjacking ao controlar incorporação em iframes.',
        recommendation: 'Defina X-Frame-Options: DENY ou SAMEORIGIN (ou frame-ancestors na CSP).',
      },
      {
        header: 'X-Content-Type-Options',
        weight: 12,
        description: 'Impede MIME-sniffing pelo navegador em ficheiros estáticos.',
        recommendation: 'Defina X-Content-Type-Options: nosniff.',
      },
      {
        header: 'Referrer-Policy',
        weight: 10,
        description: 'Controla informações de referência enviadas ao navegar para outros domínios.',
        recommendation: 'Defina Referrer-Policy: strict-origin-when-cross-origin.',
      },
      {
        header: 'Permissions-Policy',
        weight: 10,
        description: 'Restringe APIs sensíveis do navegador (câmara, microfone, geolocalização).',
        recommendation: 'Defina Permissions-Policy desativando permissões não utilizadas.',
      },
      {
        header: 'Cross-Origin-Opener-Policy',
        weight: 9,
        description: 'Isola o contexto de janela contra ataques cross-origin (Spectre/XS-Leaks).',
        recommendation: 'Defina Cross-Origin-Opener-Policy: same-origin.',
      },
      {
        header: 'Cross-Origin-Resource-Policy',
        weight: 9,
        description: 'Controla que origens podem carregar recursos estáticos da aplicação.',
        recommendation: 'Defina Cross-Origin-Resource-Policy: same-origin ou same-site.',
      },
    ];

    let score = 0;
    const headerAudits = headerSpecs.map((spec) => {
      const val = headers.get(spec.header);
      const present = Boolean(val);
      if (present) score += spec.weight;
      const isHsts = spec.header === 'Strict-Transport-Security';
      const status: 'pass' | 'warn' | 'fail' = present
        ? isHsts && !isHttps
          ? 'warn'
          : 'pass'
        : spec.weight >= 12
          ? 'fail'
          : 'warn';

      return {
        header: spec.header,
        present,
        value: val,
        status,
        description: spec.description,
        recommendation: spec.recommendation,
      };
    });

    if (!isHttps) score = Math.max(0, score - 25);
    const grade =
      score >= 90 ? 'A+' : score >= 78 ? 'A' : score >= 62 ? 'B' : score >= 45 ? 'C' : score >= 25 ? 'D' : 'F';

    res.json({
      url,
      finalUrl,
      statusCode: response.status,
      statusText: response.statusText,
      redirects,
      durationMs: Date.now() - start,
      resolvedIp,
      isHttps,
      serverHeader: serverHdr,
      poweredByHeader: poweredBy,
      corsHeader: headers.get('access-control-allow-origin'),
      cookies,
      headerAudits,
      technologies,
      discoveredPaths,
      score,
      grade,
      metaTitle,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Erro ao auditar URL.' });
  }
});

// 2B. Defensive Deep Directory & Sensitive Path Auditor (SSRF-safe, Soft-404 calibrated, Recursive)
type DirCategory = 'listing' | 'backup' | 'config' | 'api' | 'metadata' | 'robots' | 'custom';
type DirDiscoverySource = 'catalog' | 'robots' | 'sitemap' | 'html' | 'recursive' | 'custom';

interface CuratedDirSpec {
  path: string;
  category: DirCategory;
  recommendation: string;
  discoveredVia: DirDiscoverySource;
  depth: number;
  parentPath?: string;
}

const DIR_AUDIT_PROFILES: Record<'standard' | 'backups' | 'dev', Array<Omit<CuratedDirSpec, 'discoveredVia' | 'depth'>>> = {
  standard: [
    { path: '/robots.txt', category: 'metadata', recommendation: 'Confirme que paths sensíveis em Disallow possuem controlo de acesso real no servidor.' },
    { path: '/sitemap.xml', category: 'metadata', recommendation: 'Verifique se o sitemap expõe rotas administrativas ou internas.' },
    { path: '/.well-known/security.txt', category: 'metadata', recommendation: 'Recomendado pela RFC 9116 para contacto de divulgação responsável.' },
    { path: '/.well-known/openid-configuration', category: 'metadata', recommendation: 'Verifique se metadados OIDC expõem endpoints internos desnecessários.' },
    { path: '/uploads/', category: 'listing', recommendation: 'Desative directory indexing (Options -Indexes / autoindex off) na pasta de uploads.' },
    { path: '/upload/', category: 'listing', recommendation: 'Desative listagem de diretórios de upload e bloqueie execução de scripts.' },
    { path: '/images/', category: 'listing', recommendation: 'Desative a listagem automática de diretórios estáticos.' },
    { path: '/media/', category: 'listing', recommendation: 'Desative directory indexing em diretórios de media.' },
    { path: '/assets/', category: 'listing', recommendation: 'Desative autoindex para evitar enumeração de ficheiros e versões.' },
    { path: '/static/', category: 'listing', recommendation: 'Desative directory indexing em /static/.' },
    { path: '/files/', category: 'listing', recommendation: 'Restrinja o acesso direto e desative a listagem de diretórios.' },
    { path: '/downloads/', category: 'listing', recommendation: 'Desative listagem aberta de downloads se houver ficheiros privados.' },
    { path: '/documents/', category: 'listing', recommendation: 'Verifique controlo de acesso e desative autoindex em /documents/.' },
    { path: '/backup/', category: 'listing', recommendation: 'Remova pastas de backup da raiz pública web imediatamente.' },
    { path: '/backups/', category: 'listing', recommendation: 'Armazene backups fora do webroot com acesso privado.' },
    { path: '/archive/', category: 'listing', recommendation: 'Remova diretórios de arquivo antigos do servidor web público.' },
    { path: '/logs/', category: 'listing', recommendation: 'Mova ficheiros de logs para fora do diretório público ou bloqueie via servidor.' },
    { path: '/tmp/', category: 'listing', recommendation: 'Nunca exponha pastas temporárias na raiz HTTP.' },
    { path: '/admin/', category: 'config', recommendation: 'Proteja painéis administrativos com VPN/allowlist de IP e MFA.' },
    { path: '/administrator/', category: 'config', recommendation: 'Restrinja acesso administrativo por IP e autenticação forte.' },
    { path: '/phpinfo.php', category: 'config', recommendation: 'Remova ficheiros phpinfo() de ambientes de produção para não expor variáveis e versões.' },
    { path: '/server-status', category: 'config', recommendation: 'Restrinja mod_status / server-status apenas a localhost.' },
  ],
  backups: [
    { path: '/.git/HEAD', category: 'config', recommendation: 'Bloqueie acesso a diretórios .git/* no servidor web para impedir download do código-fonte.' },
    { path: '/.git/config', category: 'config', recommendation: 'Remova ou bloqueie /.git/ imediatamente e rode credenciais se estiver exposto.' },
    { path: '/.gitignore', category: 'config', recommendation: 'Evite expor estrutura interna do projeto via .gitignore público.' },
    { path: '/.svn/entries', category: 'config', recommendation: 'Bloqueie metadados SVN do diretório público.' },
    { path: '/.hg/hgrc', category: 'config', recommendation: 'Bloqueie metadados Mercurial (.hg) no servidor web.' },
    { path: '/.env', category: 'config', recommendation: 'CRÍTICO: Mova o .env para fora do webroot, bloqueie ficheiros ocultos (.*) e rode todas as chaves.' },
    { path: '/.env.local', category: 'config', recommendation: 'CRÍTICO: Remova ficheiros .env.* do webroot e invalide segredos expostos.' },
    { path: '/.env.production', category: 'config', recommendation: 'CRÍTICO: Nunca sirva ficheiros .env de produção via HTTP.' },
    { path: '/.env.backup', category: 'config', recommendation: 'CRÍTICO: Remova cópias de segurança de .env do servidor público.' },
    { path: '/.htaccess', category: 'config', recommendation: 'Garanta que ficheiros .ht* retornam 403/404 no Apache/Nginx.' },
    { path: '/.htpasswd', category: 'config', recommendation: 'CRÍTICO: Nunca armazene .htpasswd dentro de diretórios servidos pela web.' },
    { path: '/web.config', category: 'config', recommendation: 'Restrinja acesso direto a ficheiros de configuração IIS/ASP.NET.' },
    { path: '/.DS_Store', category: 'config', recommendation: 'Remova ficheiros .DS_Store e bloqueie ficheiros iniciados por ponto.' },
    { path: '/docker-compose.yml', category: 'config', recommendation: 'Não exponha definições Docker/Compose no webroot público.' },
    { path: '/Dockerfile', category: 'config', recommendation: 'Não exponha Dockerfiles no servidor web.' },
    { path: '/backup.zip', category: 'backup', recommendation: 'Remova arquivos compactados de backup da pasta pública.' },
    { path: '/backup.tar.gz', category: 'backup', recommendation: 'Remova snapshots tar.gz da raiz web.' },
    { path: '/site.zip', category: 'backup', recommendation: 'Remova arquivos compactados do site da raiz pública.' },
    { path: '/db.sql', category: 'backup', recommendation: 'CRÍTICO: Remova dumps SQL públicos imediatamente e verifique se houve acesso indevido.' },
    { path: '/dump.sql', category: 'backup', recommendation: 'CRÍTICO: Nunca armazene dumps SQL em diretórios servidos por HTTP.' },
    { path: '/database.sql', category: 'backup', recommendation: 'CRÍTICO: Remova backups SQL da pasta pública.' },
    { path: '/config.php.bak', category: 'backup', recommendation: 'Remova ficheiros .bak/.old/.swp que servem código-fonte em texto claro.' },
    { path: '/wp-config.php.bak', category: 'backup', recommendation: 'CRÍTICO: Remova backups de wp-config.php e rode credenciais da BD.' },
    { path: '/error_log', category: 'backup', recommendation: 'Bloqueie acesso a error_log para não revelar stack traces e caminhos do servidor.' },
    { path: '/debug.log', category: 'backup', recommendation: 'Remova logs de debug do diretório público.' },
  ],
  dev: [
    { path: '/swagger.json', category: 'api', recommendation: 'Restrinja especificações OpenAPI internas se não forem destinadas ao público.' },
    { path: '/openapi.json', category: 'api', recommendation: 'Avalie se a documentação da API deve exigir autenticação em produção.' },
    { path: '/swagger-ui/', category: 'api', recommendation: 'Desative Swagger UI em produção ou proteja atrás de autenticação.' },
    { path: '/api-docs/', category: 'api', recommendation: 'Restrinja documentação interativa de APIs privadas.' },
    { path: '/api/', category: 'api', recommendation: 'Garanta que a raiz /api/ não lista rotas internas nem diretórios.' },
    { path: '/graphql', category: 'api', recommendation: 'Desative introspecção GraphQL e playground em produção.' },
    { path: '/health', category: 'api', recommendation: 'Garanta que endpoints /health não expõem versões internas ou strings de ligação.' },
    { path: '/metrics', category: 'api', recommendation: 'Restrinja endpoints Prometheus /metrics à rede interna de monitorização.' },
    { path: '/actuator/health', category: 'api', recommendation: 'Proteja Spring Boot Actuator com autenticação e exponha apenas endpoints mínimos.' },
    { path: '/actuator/env', category: 'config', recommendation: 'CRÍTICO: Restrinja /actuator/env para não expor variáveis de ambiente.' },
    { path: '/wp-json/', category: 'api', recommendation: 'Avalie restrição de enumeração de utilizadores na REST API do WordPress.' },
    { path: '/wp-content/uploads/', category: 'listing', recommendation: 'Desative directory listing em /wp-content/uploads/.' },
    { path: '/package.json', category: 'metadata', recommendation: 'Não exponha package.json na raiz pública para não revelar versões exatas de dependências.' },
    { path: '/composer.json', category: 'metadata', recommendation: 'Bloqueie acesso público a composer.json/composer.lock.' },
    { path: '/debug/', category: 'config', recommendation: 'Desative modos e rotas de debug em ambientes de produção.' },
    { path: '/console/', category: 'config', recommendation: 'Desative consolas interativas de framework em produção.' },
    { path: '/phpmyadmin/', category: 'config', recommendation: 'Restrinja acesso a ferramentas de BD (phpMyAdmin/Adminer) por VPN.' },
  ],
};

function detectDirectoryListing(html: string): { isListing: boolean; listedEntries: string[]; subdirs: string[] } {
  const isListing =
    /<title>\s*Index of\s*\//i.test(html) ||
    /<h1[^>]*>\s*Index of\s*\//i.test(html) ||
    /Directory listing for\s+\//i.test(html) ||
    /\[To Parent Directory\]/i.test(html) ||
    (/Parent Directory/i.test(html) && /<a\s+href=/i.test(html));

  if (!isListing) {
    return { isListing: false, listedEntries: [], subdirs: [] };
  }

  const entries: string[] = [];
  const subdirs: string[] = [];
  const hrefs = html.matchAll(/<a[^>]+href=["']([^"'?#]+)["'][^>]*>([^<]*)<\/a>/gi);
  for (const m of hrefs) {
    const href = (m[1] || '').trim();
    const label = (m[2] || '').trim();
    if (
      !href ||
      href === '../' ||
      href === '..' ||
      href === '/' ||
      href.startsWith('?') ||
      href.startsWith('http://') ||
      href.startsWith('https://') ||
      /parent directory/i.test(label)
    ) {
      continue;
    }
    const display = label && label !== href ? label : href;
    if (!entries.includes(display) && entries.length < 18) {
      entries.push(display.slice(0, 80));
    }
    if (href.endsWith('/') && !href.startsWith('/') && !href.includes('..') && subdirs.length < 6) {
      subdirs.push(href);
    }
  }

  return { isListing: true, listedEntries: entries, subdirs };
}

function sanitizeCustomDirPaths(rawPaths: unknown): CuratedDirSpec[] {
  if (!Array.isArray(rawPaths)) return [];
  const seen = new Set<string>();
  const out: CuratedDirSpec[] = [];
  for (const item of rawPaths) {
    if (typeof item !== 'string') continue;
    let p = item.trim();
    if (!p) continue;
    if (!p.startsWith('/')) p = `/${p}`;
    if (p.includes('..') || p.includes('://') || /[\s\\<>]/.test(p) || p.length > 90) continue;
    if (!seen.has(p)) {
      seen.add(p);
      out.push({
        path: p,
        category: 'custom',
        recommendation: 'Verifique se este caminho deve estar acessível publicamente ou se requer autenticação.',
        discoveredVia: 'custom',
        depth: 0,
      });
    }
    if (out.length >= 10) break;
  }
  return out;
}

function extractParentDirectoriesFromUrls(urls: string[], originHost: string): string[] {
  const dirs = new Set<string>();
  const rootDomain = originHost.replace(/^www\./, '').toLowerCase();

  for (const raw of urls) {
    try {
      const u = new URL(raw, `https://${originHost}`);
      const h = u.hostname.toLowerCase();
      if (h !== originHost.toLowerCase() && h !== rootDomain && !h.endsWith(`.${rootDomain}`)) continue;
      const pathname = u.pathname;
      if (!pathname || pathname === '/') continue;
      const segments = pathname.split('/').filter(Boolean);
      if (segments.length === 0) continue;

      // If path looks like a file (has extension in last segment), inspect its parent directory
      const last = segments[segments.length - 1];
      const hasFileExt = /\.[a-z0-9]{1,6}$/i.test(last);
      const dirSegments = hasFileExt ? segments.slice(0, -1) : segments;
      if (dirSegments.length === 0) continue;

      // Add level-1 and level-2 directory paths
      for (let d = 1; d <= Math.min(2, dirSegments.length); d++) {
        const dirPath = `/${dirSegments.slice(0, d).join('/')}/`;
        if (dirPath.length <= 75) dirs.add(dirPath);
      }
    } catch {
      // ignore invalid URL
    }
    if (dirs.size >= 18) break;
  }
  return Array.from(dirs);
}

app.post('/api/dir-scan', async (req: Request, res: Response) => {
  const start = Date.now();
  try {
    const { url, profile, customPaths, maxDepth: rawMaxDepth, authorized } = req.body as {
      url?: string;
      profile?: string;
      customPaths?: string[];
      maxDepth?: number;
      authorized?: boolean;
    };

    if (!authorized) {
      res.status(400).json({ error: 'É obrigatório confirmar que possui autorização para auditar diretórios neste alvo.' });
      return;
    }
    if (!url || typeof url !== 'string') {
      res.status(400).json({ error: 'Indique um URL válido (ex: https://exemplo.com).' });
      return;
    }

    const chosenProfile: 'deep' | 'all' | 'standard' | 'backups' | 'dev' =
      profile === 'deep' || profile === 'standard' || profile === 'backups' || profile === 'dev' ? profile : 'all';

    const requestedDepth =
      typeof rawMaxDepth === 'number' && Number.isInteger(rawMaxDepth)
        ? Math.max(1, Math.min(3, rawMaxDepth))
        : chosenProfile === 'deep'
          ? 3
          : 1;

    const MAX_TOTAL_REQUESTS = chosenProfile === 'deep' ? 88 : 34;

    const state = await loadState();
    const timeoutMs = Math.min(state.settings.requestTimeoutMs || 8000, 6500);
    const ua = state.settings.customUserAgent || 'SebastianCyberTools/1.0 (Defensive-Audit)';

    // Validate target and resolve final origin safely
    const rootProbe = await safeFetchPublic(url, timeoutMs, ua);
    const originUrl = new URL(rootProbe.finalUrl);
    const origin = originUrl.origin;
    const resolvedIp = rootProbe.resolvedIp;
    const rootHtml = (await rootProbe.response.text().catch(() => '')).slice(0, 180000);

    // 1. Dual-depth Soft-404 / Catch-all SPA calibration (root level + nested level)
    const probeToken = crypto.randomUUID().slice(0, 8);
    const probePaths = [
      `/__sebastian_404_probe_${probeToken}__`,
      `/__sebastian_404_probe_${probeToken}__/nested/check`,
    ];
    const baselines: Array<{ status: number; length: number; title: string }> = [];
    for (const p of probePaths) {
      try {
        const probeRes = await safeFetchPublic(`${origin}${p}`, Math.min(timeoutMs, 4000), ua);
        const probeBody = (await probeRes.response.text().catch(() => '')).slice(0, 40000);
        baselines.push({
          status: probeRes.response.status,
          length: probeBody.length,
          title: probeBody.match(/<title[^>]*>([^<]{1,120})<\/title>/i)?.[1]?.trim() || '',
        });
      } catch {
        baselines.push({ status: 0, length: -1, title: '' });
      }
    }
    const baselineStatus = baselines[0]?.status ?? 404;
    const soft404Detected = baselines.some((b) => b.status >= 200 && b.status < 300);

    // 2. Build initial queue from profile catalog
    const queuedSet = new Set<string>();
    const queue: CuratedDirSpec[] = [];
    const enqueue = (spec: CuratedDirSpec, limit = MAX_TOTAL_REQUESTS) => {
      if (queuedSet.has(spec.path) || queuedSet.size >= limit) return;
      queuedSet.add(spec.path);
      queue.push(spec);
    };

    if (chosenProfile === 'deep') {
      const deepCatalog = [
        ...DIR_AUDIT_PROFILES.standard,
        ...DIR_AUDIT_PROFILES.backups,
        ...DIR_AUDIT_PROFILES.dev,
      ];
      deepCatalog.forEach((s) => enqueue({ ...s, discoveredVia: 'catalog', depth: 0 }, 62));
    } else if (chosenProfile === 'all') {
      const combined = [
        ...DIR_AUDIT_PROFILES.standard.slice(0, 10),
        ...DIR_AUDIT_PROFILES.backups.slice(0, 9),
        ...DIR_AUDIT_PROFILES.dev.slice(0, 6),
      ];
      combined.forEach((s) => enqueue({ ...s, discoveredVia: 'catalog', depth: 0 }, 26));
    } else {
      DIR_AUDIT_PROFILES[chosenProfile].forEach((s) => enqueue({ ...s, discoveredVia: 'catalog', depth: 0 }, 26));
    }

    // 3. Multi-source structural discovery: robots.txt + sitemap.xml + homepage HTML directories
    const robotsDisallowedFound: string[] = [];
    const sitemapDirsFound: string[] = [];
    const htmlDirsFound: string[] = [];
    const discoveredSitemapUrls: string[] = [`${origin}/sitemap.xml`];

    try {
      const robRes = await safeFetchPublic(`${origin}/robots.txt`, 3500, ua);
      if (robRes.response.ok) {
        const robText = (await robRes.response.text().catch(() => '')).slice(0, 25000);
        for (const line of robText.split(/\r?\n/)) {
          const smMatch = line.match(/^\s*Sitemap:\s*(https?:\/\/[^\s#]+)/i);
          if (smMatch && smMatch[1]) {
            try {
              const smU = new URL(smMatch[1].trim());
              if (smU.origin === origin && !discoveredSitemapUrls.includes(smU.toString())) {
                discoveredSitemapUrls.push(smU.toString());
              }
            } catch {
              // ignore invalid sitemap URL
            }
          }
          const m = line.match(/^\s*Disallow:\s*(\/[^\s#*]*)/i);
          if (m && m[1] && m[1] !== '/' && !m[1].includes('*')) {
            const cleanPath = m[1].trim();
            if (cleanPath.length <= 80 && !robotsDisallowedFound.includes(cleanPath)) {
              robotsDisallowedFound.push(cleanPath);
              enqueue(
                {
                  path: cleanPath,
                  category: 'robots',
                  recommendation: 'Este caminho consta em robots.txt (Disallow) — confirme que está protegido por autenticação e não apenas oculto de crawlers.',
                  discoveredVia: 'robots',
                  depth: 0,
                },
                MAX_TOTAL_REQUESTS - 8
              );
            }
          }
          if (robotsDisallowedFound.length >= (chosenProfile === 'deep' ? 12 : 5)) break;
        }
      }
    } catch {
      // ignore robots fetch error
    }

    if (chosenProfile === 'deep') {
      // Extract parent directories from homepage HTML links & script/asset references
      const rawHtmlUrls: string[] = [];
      for (const m of rootHtml.matchAll(/(?:href|src)=["']([^"'#]+)["']/gi)) {
        const val = m[1].trim();
        if (val && !val.startsWith('data:') && !val.startsWith('mailto:') && !val.startsWith('javascript:')) {
          rawHtmlUrls.push(val);
        }
        if (rawHtmlUrls.length >= 120) break;
      }
      for (const d of extractParentDirectoriesFromUrls(rawHtmlUrls, originUrl.hostname)) {
        htmlDirsFound.push(d);
        enqueue(
          {
            path: d,
            category: 'listing',
            recommendation: `Diretório real referenciado no HTML (${d}): confirme que a listagem automática (autoindex) está desativada.`,
            discoveredVia: 'html',
            depth: 0,
          },
          MAX_TOTAL_REQUESTS - 10
        );
      }

      // Extract parent directories from sitemap.xml
      try {
        const smRes = await safeFetchPublic(discoveredSitemapUrls[0], 3500, ua);
        if (smRes.response.ok) {
          const smXml = (await smRes.response.text().catch(() => '')).slice(0, 100000);
          const locs = [...smXml.matchAll(/<loc>([^<]+)<\/loc>/gi)].map((m) => m[1].trim()).slice(0, 80);
          for (const d of extractParentDirectoriesFromUrls(locs, originUrl.hostname)) {
            if (!sitemapDirsFound.includes(d)) sitemapDirsFound.push(d);
            enqueue(
              {
                path: d,
                category: 'listing',
                recommendation: `Diretório descoberto via sitemap.xml (${d}): confirme que o directory listing está desativado.`,
                discoveredVia: 'sitemap',
                depth: 0,
              },
              MAX_TOTAL_REQUESTS - 8
            );
          }
        }
      } catch {
        // ignore sitemap fetch error
      }
    }

    for (const custom of sanitizeCustomDirPaths(customPaths)) {
      enqueue(custom, MAX_TOTAL_REQUESTS);
    }

    const entries: Array<{
      path: string;
      url: string;
      category: DirCategory;
      discoveredVia: DirDiscoverySource;
      depth: number;
      parentPath?: string;
      status: number;
      statusGroup: 'exposed' | 'restricted' | 'redirect' | 'missing' | 'soft404' | 'error';
      contentType: string | null;
      contentLength: number | null;
      directoryListing: boolean;
      listedEntries: string[];
      severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
      findingTitle: string | null;
      evidence: string | null;
      recommendation: string | null;
    }> = [];

    let recursiveHitsCount = 0;

    // 4. Level-by-level BFS probe with recursive open-directory traversal
    const BATCH_SIZE = 6;
    let cursor = 0;
    while (cursor < queue.length && entries.length < MAX_TOTAL_REQUESTS) {
      const batch = queue.slice(cursor, Math.min(cursor + BATCH_SIZE, MAX_TOTAL_REQUESTS));
      cursor += batch.length;

      const batchResults = await Promise.all(
        batch.map(async (spec) => {
          const fullUrl = `${origin}${spec.path}`;
          try {
            const resp = await fetch(fullUrl, {
              method: 'GET',
              redirect: 'manual',
              signal: AbortSignal.timeout(Math.min(timeoutMs, 4200)),
              headers: {
                'User-Agent': ua,
                Accept: 'text/html,application/json,text/plain,*/*;q=0.8',
              },
            });

            const status = resp.status;
            const ctype = resp.headers.get('content-type');
            const lenHdr = resp.headers.get('content-length');
            let bodyText = '';
            if (status >= 200 && status < 300) {
              bodyText = (await resp.text().catch(() => '')).slice(0, 60000);
            }
            const contentLength = lenHdr ? Number(lenHdr) : bodyText ? bodyText.length : null;

            // Check against dual-depth Soft-404 baselines
            if (soft404Detected && status >= 200 && status < 300) {
              const title = bodyText.match(/<title[^>]*>([^<]{1,120})<\/title>/i)?.[1]?.trim() || '';
              const matchesBaseline = baselines.some((b) => {
                if (b.status < 200 || b.status >= 300 || b.length < 0) return false;
                const lenDiff = Math.abs(bodyText.length - b.length);
                const similarLength = lenDiff <= Math.max(120, b.length * 0.08);
                const sameTitle = Boolean(b.title && title && b.title === title);
                return similarLength || sameTitle;
              });
              if (matchesBaseline) {
                return {
                  spec,
                  subdirs: [] as string[],
                  result: {
                    path: spec.path,
                    url: fullUrl,
                    category: spec.category,
                    discoveredVia: spec.discoveredVia,
                    depth: spec.depth,
                    parentPath: spec.parentPath,
                    status,
                    statusGroup: 'soft404' as const,
                    contentType: ctype,
                    contentLength,
                    directoryListing: false,
                    listedEntries: [],
                    severity: 'info' as const,
                    findingTitle: null,
                    evidence: 'Resposta idêntica à rota inexistente (Soft-404 / Catch-all SPA)',
                    recommendation: null,
                  },
                };
              }
            }

            if (status === 401 || status === 403) {
              return {
                spec,
                subdirs: [] as string[],
                result: {
                  path: spec.path,
                  url: fullUrl,
                  category: spec.category,
                  discoveredVia: spec.discoveredVia,
                  depth: spec.depth,
                  parentPath: spec.parentPath,
                  status,
                  statusGroup: 'restricted' as const,
                  contentType: ctype,
                  contentLength,
                  directoryListing: false,
                  listedEntries: [],
                  severity: 'info' as const,
                  findingTitle: null,
                  evidence: status === 403 ? 'Acesso negado (403 Forbidden — protegido)' : 'Requer autenticação (401 Unauthorized)',
                  recommendation: null,
                },
              };
            }

            if (status >= 300 && status < 400) {
              const loc = resp.headers.get('location') || '';
              return {
                spec,
                subdirs: [] as string[],
                result: {
                  path: spec.path,
                  url: fullUrl,
                  category: spec.category,
                  discoveredVia: spec.discoveredVia,
                  depth: spec.depth,
                  parentPath: spec.parentPath,
                  status,
                  statusGroup: 'redirect' as const,
                  contentType: ctype,
                  contentLength,
                  directoryListing: false,
                  listedEntries: [],
                  severity: 'info' as const,
                  findingTitle: null,
                  evidence: loc ? `Redireciona para ${loc}` : `HTTP ${status} Redirect`,
                  recommendation: null,
                },
              };
            }

            if (status < 200 || status >= 400) {
              return {
                spec,
                subdirs: [] as string[],
                result: {
                  path: spec.path,
                  url: fullUrl,
                  category: spec.category,
                  discoveredVia: spec.discoveredVia,
                  depth: spec.depth,
                  parentPath: spec.parentPath,
                  status,
                  statusGroup: 'missing' as const,
                  contentType: ctype,
                  contentLength,
                  directoryListing: false,
                  listedEntries: [],
                  severity: 'info' as const,
                  findingTitle: null,
                  evidence: `HTTP ${status}`,
                  recommendation: null,
                },
              };
            }

            // Status 2xx — classify exposure & directory listing
            const listingCheck = detectDirectoryListing(bodyText);
            let severity: 'info' | 'low' | 'medium' | 'high' | 'critical' = 'info';
            let findingTitle: string | null = null;
            let evidence = `HTTP ${status}${ctype ? ` (${ctype.split(';')[0]})` : ''}`;

            if (listingCheck.isListing) {
              severity = spec.path.includes('backup') || spec.path.includes('log') ? 'high' : 'medium';
              findingTitle = `Listagem aberta de diretório em ${spec.path}`;
              evidence = `Directory Indexing ativo (${listingCheck.listedEntries.length} itens visíveis${listingCheck.subdirs.length ? `, ${listingCheck.subdirs.length} subpastas` : ''})`;
            } else if ((spec.path === '/.env' || spec.path.startsWith('/.env.')) && /^[A-Z0-9_]+=/m.test(bodyText)) {
              severity = 'critical';
              findingTitle = `Ficheiro de ambiente ${spec.path} exposto publicamente`;
              evidence = 'Variáveis de ambiente detetadas (valores ocultados por segurança)';
            } else if (spec.path.startsWith('/.git/') && (/ref:\s*refs\//i.test(bodyText) || /\[core\]/i.test(bodyText))) {
              severity = 'critical';
              findingTitle = `Repositório Git exposto em ${spec.path}`;
              evidence = 'Metadados reais de repositório Git acessíveis via HTTP';
            } else if ((spec.path === '/db.sql' || spec.path === '/dump.sql' || spec.path === '/database.sql' || spec.path === '/backup.sql') && /CREATE TABLE|INSERT INTO/i.test(bodyText)) {
              severity = 'critical';
              findingTitle = `Dump de base de dados SQL exposto (${spec.path})`;
              evidence = 'Instruções SQL detetadas em ficheiro acessível publicamente';
            } else if ((spec.path === '/phpinfo.php' || spec.path === '/info.php') && /PHP Version/i.test(bodyText)) {
              severity = 'high';
              findingTitle = `Diagnóstico phpinfo() exposto (${spec.path})`;
              evidence = 'Exposição de configuração PHP, caminhos e variáveis do servidor';
            } else if (spec.path === '/server-status' && /Apache Server Status/i.test(bodyText)) {
              severity = 'high';
              findingTitle = 'Apache server-status acessível publicamente';
              evidence = 'Telemetria interna de pedidos e workers exposta';
            } else if (spec.path === '/actuator/env' && /propertySources/i.test(bodyText)) {
              severity = 'critical';
              findingTitle = 'Spring Boot Actuator /env exposto publicamente';
              evidence = 'Propriedades de ambiente da aplicação acessíveis sem autenticação';
            } else if (spec.category === 'backup' || spec.category === 'config') {
              severity = 'medium';
              findingTitle = `Recurso potencialmente sensível acessível (${spec.path})`;
            } else if (spec.category === 'api' || spec.category === 'robots') {
              severity = 'low';
              findingTitle = `Endpoint/diretório acessível: ${spec.path}`;
            } else if (spec.category === 'custom') {
              severity = 'low';
              findingTitle = `Caminho personalizado acessível (${spec.path})`;
            }

            return {
              spec,
              subdirs: listingCheck.subdirs,
              result: {
                path: spec.path,
                url: fullUrl,
                category: spec.category,
                discoveredVia: spec.discoveredVia,
                depth: spec.depth,
                parentPath: spec.parentPath,
                status,
                statusGroup: 'exposed' as const,
                contentType: ctype,
                contentLength,
                directoryListing: listingCheck.isListing,
                listedEntries: listingCheck.listedEntries,
                severity,
                findingTitle,
                evidence,
                recommendation: findingTitle ? spec.recommendation : null,
              },
            };
          } catch {
            return {
              spec,
              subdirs: [] as string[],
              result: {
                path: spec.path,
                url: fullUrl,
                category: spec.category,
                discoveredVia: spec.discoveredVia,
                depth: spec.depth,
                parentPath: spec.parentPath,
                status: 0,
                statusGroup: 'error' as const,
                contentType: null,
                contentLength: null,
                directoryListing: false,
                listedEntries: [],
                severity: 'info' as const,
                findingTitle: null,
                evidence: 'Timeout ou falha de ligação',
                recommendation: null,
              },
            };
          }
        })
      );

      for (const item of batchResults) {
        entries.push(item.result);
        if (item.spec.discoveredVia === 'recursive') {
          recursiveHitsCount++;
        }
        // Enqueue discovered subdirectories recursively if depth < requestedDepth
        if (item.result.directoryListing && item.subdirs.length > 0 && item.spec.depth < requestedDepth) {
          const baseFolder = item.spec.path.endsWith('/') ? item.spec.path : `${item.spec.path}/`;
          for (const sub of item.subdirs) {
            const cleanSub = sub.replace(/^\/+/, '');
            const childPath = `${baseFolder}${cleanSub}`;
            if (childPath.length <= 120) {
              enqueue(
                {
                  path: childPath,
                  category: 'listing',
                  recommendation: `Subdiretório recursivo exposto dentro de ${baseFolder}: desative directory indexing em toda a árvore.`,
                  discoveredVia: 'recursive',
                  depth: item.spec.depth + 1,
                  parentPath: item.spec.path,
                },
                MAX_TOTAL_REQUESTS
              );
            }
          }
        }
      }
    }

    const exposedCount = entries.filter((e) => e.statusGroup === 'exposed').length;
    const directoryListingsCount = entries.filter((e) => e.directoryListing).length;
    const restrictedCount = entries.filter((e) => e.statusGroup === 'restricted').length;

    res.json({
      targetUrl: rootProbe.finalUrl,
      origin,
      resolvedIp,
      profile: chosenProfile,
      maxDepth: requestedDepth,
      durationMs: Date.now() - start,
      soft404Detected,
      baselineStatus,
      robotsDisallowedFound,
      sitemapDirsFound,
      htmlDirsFound,
      recursiveHitsCount,
      totalChecked: entries.length,
      exposedCount,
      directoryListingsCount,
      restrictedCount,
      entries,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Erro ao procurar diretórios expostos.' });
  }
});

// 2C. 18-Vector Non-Destructive OWASP & Web Vulnerability Auditor
type VulnCheckId =
  | 'sqli'
  | 'xss-reflected'
  | 'csrf'
  | 'insecure-upload'
  | 'brute-force'
  | 'weak-password-policy'
  | 'directory-listing'
  | 'missing-ssl'
  | 'server-version'
  | 'robots-exposure'
  | 'sensitive-files'
  | 'api-debug-exposure'
  | 'cors-http-methods'
  | 'open-redirect'
  | 'ssrf-xxe-surface'
  | 'security-headers-csp'
  | 'cve-2026-109618'
  | 'cve-2026-109619';

const ALL_VULN_CHECK_IDS: VulnCheckId[] = [
  'sqli',
  'xss-reflected',
  'csrf',
  'insecure-upload',
  'brute-force',
  'weak-password-policy',
  'directory-listing',
  'missing-ssl',
  'server-version',
  'robots-exposure',
  'sensitive-files',
  'api-debug-exposure',
  'cors-http-methods',
  'open-redirect',
  'ssrf-xxe-surface',
  'security-headers-csp',
  'cve-2026-109618',
  'cve-2026-109619',
];

interface ParsedHtmlForm {
  method: string;
  action: string;
  enctype: string;
  hasPasswordInput: boolean;
  hasFileInput: boolean;
  fileAcceptAttr: string | null;
  passwordMinLength: number | null;
  passwordPattern: string | null;
  hasCsrfToken: boolean;
  inputNames: string[];
  hasCaptcha: boolean;
}

function parseHtmlFormsForAudit(html: string): ParsedHtmlForm[] {
  const forms: ParsedHtmlForm[] = [];
  const formRegex = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let match: RegExpExecArray | null;
  while ((match = formRegex.exec(html)) !== null && forms.length < 25) {
    const attrs = match[1] || '';
    const inner = match[2] || '';
    const method = (attrs.match(/method\s*=\s*["']?([a-z]+)/i)?.[1] || 'GET').toUpperCase();
    const action = attrs.match(/action\s*=\s*["']([^"']*)["']/i)?.[1] || '';
    const enctype = attrs.match(/enctype\s*=\s*["']([^"']*)["']/i)?.[1] || '';

    const inputs = [...inner.matchAll(/<(?:input|textarea|select)\b([^>]*)>/gi)];
    let hasPasswordInput = false;
    let hasFileInput = false;
    let fileAcceptAttr: string | null = null;
    let passwordMinLength: number | null = null;
    let passwordPattern: string | null = null;
    let hasCsrfToken = false;
    const inputNames: string[] = [];

    for (const inp of inputs) {
      const iAttrs = inp[1] || '';
      const type = (iAttrs.match(/type\s*=\s*["']?([a-z0-9_-]+)/i)?.[1] || 'text').toLowerCase();
      const name = iAttrs.match(/name\s*=\s*["']([^"']+)["']/i)?.[1] || '';
      if (name && !inputNames.includes(name)) inputNames.push(name);

      if (type === 'password') {
        hasPasswordInput = true;
        const ml = iAttrs.match(/minlength\s*=\s*["']?(\d+)/i)?.[1];
        if (ml) passwordMinLength = Number(ml);
        const pat = iAttrs.match(/pattern\s*=\s*["']([^"']+)["']/i)?.[1];
        if (pat) passwordPattern = pat;
      }
      if (type === 'file') {
        hasFileInput = true;
        const acc = iAttrs.match(/accept\s*=\s*["']([^"']+)["']/i)?.[1];
        if (acc) fileAcceptAttr = acc;
      }
      if (
        (type === 'hidden' || /csrf|xsrf|_token|authenticity_token|__requestverificationtoken|nonce/i.test(name)) &&
        /csrf|xsrf|token|nonce|verification/i.test(name)
      ) {
        hasCsrfToken = true;
      }
    }

    const hasCaptcha = /g-recaptcha|h-captcha|cf-turnstile|captcha|recaptcha|turnstile/i.test(inner);

    forms.push({
      method,
      action,
      enctype,
      hasPasswordInput,
      hasFileInput,
      fileAcceptAttr,
      passwordMinLength,
      passwordPattern,
      hasCsrfToken,
      inputNames,
      hasCaptcha,
    });
  }
  return forms;
}

const SQL_ERROR_PATTERNS: Array<{ db: string; regex: RegExp }> = [
  { db: 'MySQL', regex: /you have an error in your sql syntax|warning:\s*mysql|mysqli_|sqlstate\[42000\]/i },
  { db: 'PostgreSQL', regex: /pg_query\(|pg_exec\(|psqlexception|unterminated quoted string at or near/i },
  { db: 'SQL Server', regex: /microsoft ole db provider for sql server|odbc sql server driver|unclosed quotation mark after the character string/i },
  { db: 'Oracle', regex: /\bora-\d{5}\b|oracle error/i },
  { db: 'SQLite', regex: /sqlite3::|sqlite_error|sqlitedb/i },
  { db: 'ORM / Debug Stacktrace', regex: /pdoexception|hibernate\.exception|sequelize|sqlalchemy\.exc|whoops!.*exception|django\.db\.utils|syntax error.*at line \d+/i },
];

function extractCookiesFromHeaders(headers: Headers): Array<{
  name: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite: string | null;
}> {
  const getSetCookie = (headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  const rawCookies: string[] =
    typeof getSetCookie === 'function'
      ? getSetCookie.call(headers)
      : headers.get('set-cookie')
        ? [headers.get('set-cookie') as string]
        : [];

  return rawCookies.map((cookieStr) => {
    const parts = cookieStr.split(';').map((p) => p.trim());
    const name = (parts[0] || '').split('=')[0] || '(cookie)';
    const lower = parts.slice(1).map((p) => p.toLowerCase());
    const sameSite = lower.find((p) => p.startsWith('samesite='))?.split('=')[1] || null;
    return {
      name,
      httpOnly: lower.includes('httponly'),
      secure: lower.includes('secure'),
      sameSite,
    };
  });
}

function extractSameOriginLinks(html: string, baseUrl: string, origin: string): string[] {
  const found = new Set<string>();
  const linkRegex = /(?:href|action)=["']([^"'#]+)["']/gi;
  let m: RegExpExecArray | null;
  while ((m = linkRegex.exec(html)) !== null && found.size < 60) {
    const raw = (m[1] || '').trim();
    if (!raw || /^(?:mailto:|tel:|javascript:|data:)/i.test(raw)) continue;
    try {
      const resolved = new URL(raw, baseUrl);
      if (resolved.origin !== origin) continue;
      if (/\.(?:png|jpe?g|gif|webp|svg|ico|css|woff2?|ttf|eot|mp4|mp3|pdf|zip)$/i.test(resolved.pathname)) {
        continue;
      }
      resolved.hash = '';
      found.add(resolved.toString());
    } catch {
      // ignore invalid URL
    }
  }
  return Array.from(found);
}

async function runVulnAudit(params: {
  url: string;
  requestedIds: VulnCheckId[];
  scanProfile: 'quick' | 'professional';
  onEvent?: (event: Record<string, unknown>) => void;
  abortSignal?: AbortSignal;
}) {
  const { url, requestedIds, scanProfile, onEvent, abortSignal } = params;
  const start = Date.now();
  const state = await loadState();
  const timeoutMs = Math.min(state.settings.requestTimeoutMs || 8000, 6000);
  const ua = state.settings.customUserAgent || 'SebastianCyberTools/1.0 (Defensive-Audit)';

  const emit = (ev: Record<string, unknown>) => {
    if (onEvent && !abortSignal?.aborted) {
      onEvent(ev);
    }
  };
  const emitLog = (level: 'info' | 'ok' | 'warn' | 'alert', message: string) => {
    emit({
      type: 'log',
      level,
      timestamp: new Date().toLocaleTimeString('pt-PT', { hour12: false }),
      message,
    });
  };
  const checkAborted = () => {
    if (abortSignal?.aborted) {
      throw new Error('Varredura cancelada pelo operador.');
    }
  };

  let endpointsProbed = 0;
  const trackedFetch = async (
    target: string,
    tMs = 3500,
    extraHeaders?: Record<string, string>,
    opts?: { method?: 'GET' | 'HEAD' | 'OPTIONS'; followRedirects?: boolean }
  ) => {
    checkAborted();
    endpointsProbed++;
    return safeFetchPublic(target, tMs, ua, extraHeaders, opts);
  };

  emit({ type: 'phase', phase: 'connect', message: `A resolver DNS público e ligar a ${url}...`, progress: 5 });
  emitLog('info', `A validar destino público e iniciar ligação HTTP(S): ${url}`);

  // Phase 1: Primary Target Fetch
  const mainProbe = await trackedFetch(url, timeoutMs);
  const finalUrl = mainProbe.finalUrl;
  const parsedFinal = new URL(finalUrl);
  const origin = parsedFinal.origin;
  const resolvedIp = mainProbe.resolvedIp;
  const mainHeaders = mainProbe.response.headers;
  const mainHtml = (await mainProbe.response.text().catch(() => '')).slice(0, 220000);

  emit({
    type: 'init',
    targetUrl: url,
    finalUrl,
    resolvedIp,
    statusCode: mainProbe.response.status,
    scanProfile,
  });
  emitLog('ok', `Ligação estabelecida: ${finalUrl} (${resolvedIp}) -> HTTP ${mainProbe.response.status}`);

  // Phase 1B: Dual-depth Soft-404 baseline calibration
  emit({ type: 'phase', phase: 'soft404', message: 'A calibrar assinatura Soft-404 em dois níveis...', progress: 12 });
  const probeToken = crypto.randomUUID().slice(0, 8);
  const softBaselines: Array<{ status: number; length: number; title: string }> = [];
  for (const bp of [`/__sebastian_vuln_404_${probeToken}__`, `/__sebastian_vuln_404_${probeToken}__/nested/check`]) {
    try {
      const bRes = await trackedFetch(`${origin}${bp}`, Math.min(timeoutMs, 3000));
      const bBody = (await bRes.response.text().catch(() => '')).slice(0, 40000);
      softBaselines.push({
        status: bRes.response.status,
        length: bBody.length,
        title: bBody.match(/<title[^>]*>([^<]{1,120})<\/title>/i)?.[1]?.trim() || '',
      });
    } catch {
      softBaselines.push({ status: 404, length: -1, title: '' });
    }
  }
  emitLog(
    'info',
    `Calibração Soft-404 concluída (baselines: HTTP ${softBaselines.map((b) => b.status).join(' / ')})`
  );
  const isSoft404 = (status: number, body: string) => {
    if (status < 200 || status >= 300) return false;
    const title = body.match(/<title[^>]*>([^<]{1,120})<\/title>/i)?.[1]?.trim() || '';
    return softBaselines.some((b) => {
      if (b.status < 200 || b.status >= 300 || b.length < 0) return false;
      const lenDiff = Math.abs(body.length - b.length);
      return lenDiff <= Math.max(120, b.length * 0.08) || Boolean(b.title && title === b.title);
    });
  };

    // Phase 2: Multi-source Surface Crawling (HTML links + sitemap.xml + robots.txt + standard auth/upload routes)
    emit({ type: 'phase', phase: 'crawl', message: 'A rastrear superfície (links HTML, robots.txt e sitemap.xml)...', progress: 18 });
    const maxCrawlPages = scanProfile === 'professional' ? 14 : 4;
    const crawledPages: Array<{
      url: string;
      status: number;
      html: string;
      headers: Headers;
    }> = [
      {
        url: finalUrl,
        status: mainProbe.response.status,
        html: mainHtml,
        headers: mainHeaders,
      },
    ];
    const crawledUrlSet = new Set<string>([finalUrl]);
    const candidateQueue: string[] = [];
    const enqueueUrl = (u: string) => {
      if (!crawledUrlSet.has(u) && !candidateQueue.includes(u) && candidateQueue.length < 50) {
        candidateQueue.push(u);
      }
    };

    // Prioritize links from main HTML (especially query-string URLs and interactive routes)
    const htmlLinks = extractSameOriginLinks(mainHtml, finalUrl, origin);
    const prioritizedLinks = [
      ...htmlLinks.filter((u) => u.includes('?') || /login|signin|auth|register|signup|admin|upload|search|contact|account/i.test(u)),
      ...htmlLinks.filter((u) => !u.includes('?')),
    ];
    prioritizedLinks.forEach(enqueueUrl);

    // Fetch robots.txt and sitemap.xml early for discovery + robots-exposure check
    let robotsText: string | null = null;
    const robotsDisallows: string[] = [];
    try {
      const rRes = await trackedFetch(`${origin}/robots.txt`, 3000);
      if (rRes.response.ok) {
        const txt = (await rRes.response.text().catch(() => '')).slice(0, 35000);
        if (!isSoft404(rRes.response.status, txt) && /(?:user-agent|disallow|allow|sitemap|content-signal):/i.test(txt)) {
          robotsText = txt;
          for (const line of txt.split(/\r?\n/)) {
            const sm = line.match(/^\s*Sitemap:\s*(https?:\/\/[^\s#]+)/i);
            if (sm && sm[1]) {
              try {
                const smU = new URL(sm[1].trim());
                if (smU.origin === origin) {
                  // will check primary sitemap below
                }
              } catch {
                // ignore
              }
            }
            const m = line.match(/^\s*Disallow:\s*(\/[^\s#*]*)/i);
            if (m && m[1] && m[1] !== '/') {
              const p = m[1].trim();
              if (!robotsDisallows.includes(p)) robotsDisallows.push(p);
            }
          }
        }
      }
    } catch {
      // ignore
    }

    const sitemapUrls: string[] = [];
    if (scanProfile === 'professional') {
      try {
        const smRes = await trackedFetch(`${origin}/sitemap.xml`, 3000);
        if (smRes.response.ok) {
          const smXml = (await smRes.response.text().catch(() => '')).slice(0, 100000);
          for (const m of smXml.matchAll(/<loc>([^<]+)<\/loc>/gi)) {
            try {
              const u = new URL(m[1].trim());
              if (u.origin === origin) {
                sitemapUrls.push(u.toString());
                enqueueUrl(u.toString());
              }
            } catch {
              // ignore
            }
            if (sitemapUrls.length >= 30) break;
          }
        }
      } catch {
        // ignore
      }

      // Standard auth/registration/upload routes
      for (const stdRoute of ['/login', '/signin', '/register', '/signup', '/admin', '/upload', '/wp-login.php']) {
        enqueueUrl(`${origin}${stdRoute}`);
      }
    }

    // Execute batched same-origin crawl
    const CRAWL_BATCH = 5;
    let cIdx = 0;
    while (crawledPages.length < maxCrawlPages && cIdx < candidateQueue.length) {
      const slice = candidateQueue.slice(cIdx, cIdx + CRAWL_BATCH);
      cIdx += slice.length;
      const batchRes = await Promise.all(
        slice.map(async (targetUrl) => {
          if (crawledUrlSet.has(targetUrl)) return null;
          try {
            const r = await trackedFetch(targetUrl, 3200);
            if (crawledUrlSet.has(r.finalUrl)) return null;
            const ctype = r.response.headers.get('content-type') || '';
            if (!ctype.includes('text/html') && !ctype.includes('application/xhtml') && !ctype.includes('json')) {
              return null;
            }
            const body = (await r.response.text().catch(() => '')).slice(0, 140000);
            if (isSoft404(r.response.status, body)) return null;
            return { url: r.finalUrl, status: r.response.status, html: body, headers: r.response.headers };
          } catch {
            return null;
          }
        })
      );

      for (const page of batchRes) {
        if (!page || crawledPages.length >= maxCrawlPages) continue;
        if (!crawledUrlSet.has(page.url)) {
          crawledUrlSet.add(page.url);
          crawledPages.push(page);
          emitLog('info', `Página mapeada (${crawledPages.length}/${maxCrawlPages}): ${page.url} [HTTP ${page.status}]`);
          if (scanProfile === 'professional') {
            extractSameOriginLinks(page.html, page.url, origin)
              .filter((u) => u.includes('?'))
              .slice(0, 6)
              .forEach(enqueueUrl);
          }
        }
      }
    }

    // Aggregate Surface Inventory across ALL crawled pages
    const allForms: Array<ParsedHtmlForm & { pageUrl: string }> = [];
    const cookieMap = new Map<string, { name: string; httpOnly: boolean; secure: boolean; sameSite: string | null }>();
    const querySinkMap = new Map<string, { pageUrl: string; param: string; origVal: string; method: 'GET' }>();
    const disclosedHeaderMap = new Map<string, { header: string; value: string }>();

    for (const page of crawledPages) {
      for (const f of parseHtmlFormsForAudit(page.html)) {
        allForms.push({ ...f, pageUrl: page.url });
        if (f.method === 'GET') {
          for (const inpName of f.inputNames.slice(0, 3)) {
            const actionUrl = new URL(f.action || page.url, page.url);
            if (actionUrl.origin === origin) {
              const key = `${actionUrl.pathname}:${inpName}`;
              if (!querySinkMap.has(key)) {
                querySinkMap.set(key, { pageUrl: actionUrl.toString(), param: inpName, origVal: '1', method: 'GET' });
              }
            }
          }
        }
      }

      const pUrl = new URL(page.url);
      for (const [param, val] of pUrl.searchParams.entries()) {
        const key = `${pUrl.pathname}:${param}`;
        if (!querySinkMap.has(key)) {
          querySinkMap.set(key, { pageUrl: page.url, param, origVal: val, method: 'GET' });
        }
      }

      for (const c of extractCookiesFromHeaders(page.headers)) {
        if (!cookieMap.has(c.name)) cookieMap.set(c.name, c);
      }

      for (const hName of ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator', 'via', 'x-runtime']) {
        const v = page.headers.get(hName);
        if (v && !disclosedHeaderMap.has(`${hName}:${v}`)) {
          disclosedHeaderMap.set(`${hName}:${v}`, { header: hName, value: v });
        }
      }
    }

    const parsedCookies = Array.from(cookieMap.values());
    const querySinks = Array.from(querySinkMap.values());
    const queryParams = [...new Set(querySinks.map((q) => q.param))];
    const cspHeader = mainHeaders.get('content-security-policy') || '';
    const hstsHeader = mainHeaders.get('strict-transport-security') || '';
    const xContentType = mainHeaders.get('x-content-type-options') || '';

    let totalDirsProbed = 0;
    let totalParamsTested = 0;

    emit({
      type: 'surface',
      coverage: {
        pagesCrawled: crawledPages.length,
        endpointsProbed,
        formsAudited: allForms.length,
        paramsTested: totalParamsTested,
        cookiesAnalyzed: parsedCookies.length,
        dirsProbed: totalDirsProbed,
        crawledUrls: crawledPages.map((p) => p.url),
      },
      surfaceInventory: {
        forms: allForms.slice(0, 25).map((f) => ({
          pageUrl: f.pageUrl,
          method: f.method,
          action: f.action || '(mesma página)',
          hasCsrf: f.hasCsrfToken,
          hasPassword: f.hasPasswordInput,
          hasFile: f.hasFileInput,
          inputs: f.inputNames.slice(0, 10),
        })),
        cookies: parsedCookies,
        disclosedHeaders: Array.from(disclosedHeaderMap.values()),
      },
    });
    emitLog(
      'ok',
      `Superfície mapeada: ${crawledPages.length} páginas, ${allForms.length} formulários, ${querySinks.length} parâmetros GET, ${parsedCookies.length} cookies.`
    );
    emit({ type: 'phase', phase: 'audit', message: `A executar testes em tempo real (${requestedIds.length} vetores OWASP)...`, progress: 34 });

    type CheckItem = {
      id: VulnCheckId;
      title: string;
      category: string;
      owaspRef: string;
      cvssHint?: string;
      status: 'vulnerable' | 'warning' | 'protected' | 'info';
      severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
      summary: string;
      evidences: string[];
      affectedLocations?: string[];
      attackerImpact?: string;
      recommendation: string;
    };

    const VULN_ATTACKER_IMPACTS: Record<VulnCheckId, string> = {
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

    const checkResults: CheckItem[] = [];
    let checkSeq = 0;

    const startCheck = (id: VulnCheckId, title: string) => {
      checkAborted();
      checkSeq++;
      emit({
        type: 'check-start',
        id,
        title,
        index: checkSeq,
        total: requestedIds.length,
      });
      emitLog('info', `[${checkSeq}/${requestedIds.length}] A testar: ${title}...`);
    };

    const pushCheck = (item: CheckItem) => {
      const enriched: CheckItem = {
        ...item,
        attackerImpact: item.attackerImpact ?? VULN_ATTACKER_IMPACTS[item.id],
      };
      checkResults.push(enriched);
      const progress = Math.min(96, 34 + Math.round((checkResults.length / requestedIds.length) * 62));
      const logLevel = enriched.status === 'vulnerable' ? 'alert' : enriched.status === 'warning' ? 'warn' : 'ok';
      emitLog(logLevel, `[${enriched.status.toUpperCase()}] ${enriched.title}: ${enriched.summary}`);
      emit({
        type: 'check-result',
        check: enriched,
        completedCount: checkResults.length,
        totalCount: requestedIds.length,
        progress,
      });
    };

    const want = (id: VulnCheckId) => requestedIds.includes(id);

    // 1. SQL Injection (Multi-page error leak & safe type-boundary check)
    if (want('sqli')) {
      startCheck('sqli', 'SQL Injection');
      const evidences: string[] = [];
      const affected: string[] = [];
      const dbLeaks = new Set<string>();

      for (const page of crawledPages) {
        const matches = SQL_ERROR_PATTERNS.filter((p) => p.regex.test(page.html)).map((p) => p.db);
        if (matches.length > 0) {
          matches.forEach((m) => dbLeaks.add(m));
          affected.push(`${page.url} (${matches.join(', ')})`);
        }
      }
      if (dbLeaks.size > 0) {
        evidences.push(`Assinaturas de erro SQL/ORM detetadas em ${affected.length} página(s): ${Array.from(dbLeaks).join(', ')}.`);
      }

      const formInputs = allForms.flatMap((f) => f.inputNames.map((n) => `${f.method}:${n}`));
      if (querySinks.length > 0) {
        evidences.push(`${querySinks.length} ponto(s) de entrada GET mapeados: ${queryParams.slice(0, 10).join(', ')}.`);
      }
      if (allForms.length > 0) {
        evidences.push(`${allForms.length} formulário(s) HTML auditado(s) com ${formInputs.length} campo(s) de entrada.`);
      }

      let boundaryTriggeredError = false;
      const sqliProbeLimit = scanProfile === 'professional' ? 8 : 3;
      const sinksToProbe = querySinks.slice(0, sqliProbeLimit);
      await Promise.all(
        sinksToProbe.map(async (sink) => {
          totalParamsTested++;
          try {
            const testUrl = new URL(sink.pageUrl);
            testUrl.searchParams.set(sink.param, /^\d+$/.test(sink.origVal) ? 'sebastian_type_check' : '999999999');
            const probe = await trackedFetch(testUrl.toString(), 3200);
            const probeBody = (await probe.response.text().catch(() => '')).slice(0, 80000);
            const leakedDb = SQL_ERROR_PATTERNS.filter((p) => p.regex.test(probeBody)).map((p) => p.db);
            if (probe.response.status >= 500 || leakedDb.length > 0) {
              boundaryTriggeredError = true;
              const desc = `${testUrl.pathname}?${sink.param}=... -> HTTP ${probe.response.status}${leakedDb.length ? ` (${leakedDb.join(', ')})` : ''}`;
              affected.push(desc);
              evidences.push(`Variação de tipo no parâmetro "${sink.param}" (${testUrl.pathname}) provocou HTTP ${probe.response.status}${leakedDb.length ? ` com erro ${leakedDb.join(', ')}` : ''}.`);
            }
          } catch {
            // ignore
          }
        })
      );

      const isVuln = dbLeaks.size > 0 || boundaryTriggeredError;
      const hasInputSurface = querySinks.length > 0 || formInputs.length > 0;
      pushCheck({
        id: 'sqli',
        title: 'SQL Injection',
        category: 'Injeção',
        owaspRef: 'OWASP A03 · CWE-89',
        cvssHint: isVuln ? 'CVSS 8.6–9.8 (Crítico)' : hasInputSurface ? 'Revisão de código recomendada' : undefined,
        status: isVuln ? 'vulnerable' : hasInputSurface ? 'warning' : 'protected',
        severity: isVuln ? 'critical' : hasInputSurface ? 'medium' : 'info',
        summary: isVuln
          ? `Exposição de erros SQL/ORM ou falha interna não tratada em ${affected.length} rota(s) após varredura de ${crawledPages.length} páginas.`
          : hasInputSurface
            ? `${sinksToProbe.length} parâmetro(s) e ${allForms.length} formulário(s) verificados em ${crawledPages.length} página(s) sem erros SQL expostos.`
            : `Nenhum erro SQL ou parâmetro de consulta exposto nas ${crawledPages.length} página(s) analisadas.`,
        evidences: evidences.length ? evidences : [`${crawledPages.length} página(s) varrida(s) sem assinaturas de erro SQL ou parâmetros vulneráveis.`],
        affectedLocations: affected.length ? affected.slice(0, 8) : undefined,
        recommendation:
          'Utilize exclusivamente Prepared Statements / consultas parametrizadas (ORM seguro), aplique validação estrita de tipos no servidor e suprima stack traces de base de dados em produção.',
      });
    }

    // 2. Cross-Site Scripting Refletido (XSS Refletido)
    if (want('xss-reflected')) {
      startCheck('xss-reflected', 'Cross-Site Scripting Refletido (XSS Refletido)');
      const evidences: string[] = [];
      const affected: string[] = [];
      const canary = 'sebxss9472probe';
      let reflected = false;

      const xssLimit = scanProfile === 'professional' ? 8 : 3;
      await Promise.all(
        querySinks.slice(0, xssLimit).map(async (sink) => {
          totalParamsTested++;
          try {
            const testUrl = new URL(sink.pageUrl);
            testUrl.searchParams.set(sink.param, canary);
            const r = await trackedFetch(testUrl.toString(), 3200);
            const body = (await r.response.text().catch(() => '')).slice(0, 140000);
            if (body.includes(canary)) {
              reflected = true;
              let context = 'Corpo HTML';
              if (new RegExp(`<script[^>]*>[\\s\\S]*?${canary}[\\s\\S]*?<\\/script>`, 'i').test(body)) {
                context = 'Contexto <script>';
              } else if (new RegExp(`=["'][^"']*${canary}[^"']*["']`, 'i').test(body)) {
                context = 'Atributo HTML';
              }
              affected.push(`${testUrl.pathname}?${sink.param}=... (${context})`);
              evidences.push(`Parâmetro "${sink.param}" em ${testUrl.pathname} refletido sem codificação no ${context}.`);
            }
          } catch {
            // ignore
          }
        })
      );

      const weakCsp = !cspHeader || /unsafe-inline|unsafe-eval|\*/i.test(cspHeader);
      if (!cspHeader) {
        evidences.push('Cabeçalho Content-Security-Policy (CSP) ausente na resposta HTTP.');
      } else if (/unsafe-inline|unsafe-eval/i.test(cspHeader)) {
        evidences.push(`CSP permissiva detetada (${cspHeader.slice(0, 110)}).`);
      }

      const nonHttpOnlyCookies = parsedCookies.filter((c) => !c.httpOnly).map((c) => c.name);
      if (nonHttpOnlyCookies.length > 0) {
        evidences.push(`Cookies sem flag HttpOnly (acessíveis via document.cookie): ${nonHttpOnlyCookies.join(', ')}.`);
      }

      const isVuln = reflected && weakCsp;
      const isWarn = reflected || weakCsp || nonHttpOnlyCookies.length > 0;
      pushCheck({
        id: 'xss-reflected',
        title: 'Cross-Site Scripting Refletido (XSS Refletido)',
        category: 'Injeção / Cliente',
        owaspRef: 'OWASP A03 · CWE-79',
        cvssHint: isVuln ? 'CVSS 6.1–7.5 (Alto)' : isWarn ? 'Endurecimento CSP/HttpOnly' : undefined,
        status: isVuln ? 'vulnerable' : isWarn ? 'warning' : 'protected',
        severity: isVuln ? 'high' : isWarn ? 'medium' : 'info',
        summary: isVuln
          ? `Reflexão direta de parâmetros em ${affected.length} endpoint(s) combinada com ausência/fraqueza de CSP.`
          : isWarn
            ? `Testados ${Math.min(querySinks.length, xssLimit)} parâmetros; mitigações defensivas (CSP rigorosa e/ou HttpOnly) incompletas.`
            : `Nenhuma reflexão detetada nos ${Math.min(querySinks.length, xssLimit)} parâmetros avaliados e CSP/HttpOnly ativos.`,
        evidences: evidences.length ? evidences : ['CSP rigorosa configurada e sem reflexão não codificada nos parâmetros analisados.'],
        affectedLocations: affected.length ? affected.slice(0, 8) : undefined,
        recommendation:
          'Aplique codificação contextual rigorosa em todas as saídas HTML/JS/atributos, defina Content-Security-Policy restritiva com nonces/hashes (sem unsafe-inline) e ative HttpOnly nos cookies de sessão.',
      });
    }

    // 3. Cross-Site Request Forgery (CSRF) + Permissive CORS Check
    if (want('csrf')) {
      startCheck('csrf', 'Cross-Site Request Forgery (CSRF)');
      const evidences: string[] = [];
      const affected: string[] = [];
      const postForms = allForms.filter((f) => f.method === 'POST');
      const unprotectedForms = postForms.filter((f) => !f.hasCsrfToken);
      const weakSameSiteCookies = parsedCookies.filter((c) => !c.sameSite || c.sameSite === 'none');

      if (postForms.length > 0) {
        evidences.push(`${postForms.length} formulário(s) POST encontrados em ${crawledPages.length} página(s); ${unprotectedForms.length} sem token oculto anti-CSRF.`);
        unprotectedForms.slice(0, 6).forEach((uf) => {
          affected.push(`${new URL(uf.pageUrl).pathname} -> POST ${uf.action || '(mesma rota)'}`);
        });
      }
      if (weakSameSiteCookies.length > 0) {
        evidences.push(
          `Cookies sem SameSite=Lax/Strict: ${weakSameSiteCookies.map((c) => `${c.name} (${c.sameSite || 'ausente'})`).join(', ')}.`
        );
      }

      // Check dangerous CORS with credentials
      let riskyCors = false;
      try {
        const corsProbe = await trackedFetch(finalUrl, 3000, {
          Origin: 'https://audit-origin-probe.example',
        });
        const acao = corsProbe.response.headers.get('access-control-allow-origin') || '';
        const acac = (corsProbe.response.headers.get('access-control-allow-credentials') || '').toLowerCase();
        if ((acao === 'https://audit-origin-probe.example' || acao === '*') && acac === 'true') {
          riskyCors = true;
          evidences.push(`CORS permissiva com credenciais: Access-Control-Allow-Origin="${acao}" e Allow-Credentials=true.`);
          affected.push(`CORS ${finalUrl}`);
        }
      } catch {
        // ignore
      }

      const isVuln = (unprotectedForms.length > 0 && weakSameSiteCookies.length > 0) || riskyCors;
      const isWarn = unprotectedForms.length > 0 || weakSameSiteCookies.length > 0;
      pushCheck({
        id: 'csrf',
        title: 'Cross-Site Request Forgery (CSRF)',
        category: 'Controlo de Acesso / Sessão',
        owaspRef: 'OWASP A01 · CWE-352',
        cvssHint: isVuln ? 'CVSS 6.5–8.0 (Alto)' : undefined,
        status: isVuln ? 'vulnerable' : isWarn ? 'warning' : 'protected',
        severity: isVuln ? 'high' : isWarn ? 'medium' : 'info',
        summary: isVuln
          ? `Proteções CSRF ausentes (${unprotectedForms.length} formulários POST desprotegidos / cookies sem SameSite ou CORS com credenciais).`
          : isWarn
            ? `Proteções parciais: ${unprotectedForms.length} form(s) POST sem token ou ${weakSameSiteCookies.length} cookie(s) sem SameSite.`
            : postForms.length === 0
              ? `Nenhum formulário POST ou cookie vulnerável a CSRF encontrado nas ${crawledPages.length} página(s).`
              : 'Todos os formulários POST possuem tokens anti-CSRF e os cookies aplicam SameSite.',
        evidences: evidences.length ? evidences : ['Sem formulários POST desprotegidos nem políticas CORS/SameSite inseguras.'],
        affectedLocations: affected.length ? affected.slice(0, 8) : undefined,
        recommendation:
          'Exija tokens anti-CSRF criptográficos validados no servidor em cada operação de escrita, configure SameSite=Lax/Strict nos cookies e valide cabeçalhos Origin/Referer sem refletir origens arbitrárias em CORS.',
      });
    }

    // 4. Execução Remota de Código por meio de Upload Inseguro de Arquivo
    if (want('insecure-upload')) {
      startCheck('insecure-upload', 'Execução Remota de Código por meio de Upload Inseguro de Arquivo');
      const evidences: string[] = [];
      const affected: string[] = [];
      const uploadForms = allForms.filter((f) => f.hasFileInput || /multipart\/form-data/i.test(f.enctype));
      const noAcceptFilter = uploadForms.filter((f) => !f.fileAcceptAttr);

      if (uploadForms.length > 0) {
        evidences.push(`${uploadForms.length} formulário(s) de upload identificados${noAcceptFilter.length ? ` (${noAcceptFilter.length} sem atributo accept restritivo)` : ''}.`);
        uploadForms.slice(0, 5).forEach((uf) => affected.push(`${new URL(uf.pageUrl).pathname} -> ${uf.action || 'upload'}`));
      }
      if (!xContentType.toLowerCase().includes('nosniff')) {
        evidences.push('Cabeçalho X-Content-Type-Options: nosniff ausente (permite MIME-sniffing de ficheiros carregados).');
      }

      const uploadPaths = ['/uploads/', '/upload/', '/files/', '/media/', '/assets/uploads/', '/wp-content/uploads/', '/api/upload'];
      let exposedUploadDir = false;
      let executableFound = false;

      const uploadProbes = await Promise.all(
        uploadPaths.map(async (p) => {
          totalDirsProbed++;
          try {
            const r = await trackedFetch(`${origin}${p}`, 3000);
            const body = r.response.status >= 200 && r.response.status < 300
              ? (await r.response.text().catch(() => '')).slice(0, 40000)
              : '';
            if (isSoft404(r.response.status, body)) return null;
            const listing = detectDirectoryListing(body);
            return { path: p, status: r.response.status, listing };
          } catch {
            return null;
          }
        })
      );

      for (const up of uploadProbes) {
        if (!up) continue;
        if (up.listing.isListing) {
          exposedUploadDir = true;
          affected.push(up.path);
          const scripts = up.listing.listedEntries.filter((e) => /\.(php|phtml|jsp|jspx|asp|aspx|py|sh|cgi|pl|svg|html)$/i.test(e));
          if (scripts.length > 0) {
            executableFound = true;
            evidences.push(`Listagem em ${up.path} expõe ficheiros executáveis/ativos: ${scripts.join(', ')}.`);
          } else {
            evidences.push(`Diretório de upload ${up.path} expõe listagem pública (${up.listing.listedEntries.length} ficheiros).`);
          }
        }
      }

      const isVuln = executableFound || (exposedUploadDir && (uploadForms.length > 0 || !xContentType.toLowerCase().includes('nosniff')));
      const isWarn = uploadForms.length > 0 || exposedUploadDir || !xContentType.toLowerCase().includes('nosniff');
      pushCheck({
        id: 'insecure-upload',
        title: 'Execução Remota de Código por meio de Upload Inseguro de Arquivo',
        category: 'Upload & Execução',
        owaspRef: 'OWASP A04 · CWE-434',
        cvssHint: executableFound ? 'CVSS 9.0+ (Crítico)' : isVuln ? 'CVSS 7.5 (Alto)' : undefined,
        status: isVuln ? 'vulnerable' : isWarn ? 'warning' : 'protected',
        severity: executableFound ? 'critical' : isVuln ? 'high' : isWarn ? 'medium' : 'info',
        summary: isVuln
          ? 'Superfície de upload exposta combinada com listagem de diretório, ficheiros executáveis ou ausência de nosniff.'
          : isWarn
            ? `Detetados ${uploadForms.length} form(s) de upload ou falta de X-Content-Type-Options: nosniff.`
            : 'Nenhum diretório de upload aberto ou formulário de upload sem proteção detetado.',
        evidences: evidences.length ? evidences : ['Diretórios de upload protegidos/ausentes e sem formulários inseguros.'],
        affectedLocations: affected.length ? affected.slice(0, 8) : undefined,
        recommendation:
          'Valide Magic Bytes e extensões em allowlist no servidor, renomeie ficheiros aleatoriamente, armazene uploads fora do webroot/em bucket isolado, desative execução de scripts e envie nosniff + Content-Disposition: attachment.',
      });
    }

    // 5. Falta de proteção contra Força Bruta
    if (want('brute-force')) {
      startCheck('brute-force', 'Falta de proteção contra Força Bruta');
      const evidences: string[] = [];
      const affected: string[] = [];
      const authPages = crawledPages.filter((p) =>
        allForms.some((f) => f.pageUrl === p.url && f.hasPasswordInput)
      );

      if (authPages.length === 0) {
        const loginCandidates = ['/login', '/signin', '/auth/login', '/admin', '/admin/login', '/wp-login.php', '/account/login'];
        for (const lp of loginCandidates) {
          try {
            const lr = await trackedFetch(`${origin}${lp}`, 2800);
            if (lr.response.status >= 200 && lr.response.status < 300) {
              const lBody = (await lr.response.text().catch(() => '')).slice(0, 60000);
              if (!isSoft404(lr.response.status, lBody) && /type\s*=\s*["']?password/i.test(lBody)) {
                authPages.push({ url: lr.finalUrl, status: lr.response.status, html: lBody, headers: lr.response.headers });
                break;
              }
            }
          } catch {
            // ignore
          }
        }
      }

      let unprotectedAuth = false;
      let partialAuth = false;

      for (const ap of authPages) {
        const rateLimitHdr =
          ap.headers.get('x-ratelimit-limit') ||
          ap.headers.get('ratelimit-limit') ||
          ap.headers.get('retry-after');
        const wafHdr =
          ap.headers.get('cf-ray') ||
          ap.headers.get('x-sucuri-id') ||
          ap.headers.get('x-amzn-waf-action') ||
          ap.headers.get('server')?.match(/cloudflare|akamai|sucuri|imperva/i)?.[0];
        const hasCaptchaOrMfa = /g-recaptcha|h-captcha|cf-turnstile|recaptcha|turnstile|captcha|totp|2fa|mfa|webauthn/i.test(ap.html);

        affected.push(ap.url);
        evidences.push(`Endpoint de autenticação analisado: ${ap.url} (HTTP ${ap.status}).`);
        if (rateLimitHdr) evidences.push(`Rate-Limit explícito detetado: ${rateLimitHdr}.`);
        if (wafHdr) evidences.push(`Camada WAF/CDN detetada (${wafHdr}).`);
        if (hasCaptchaOrMfa) evidences.push('Mecanismo anti-bot (CAPTCHA/Turnstile) ou MFA presente.');

        if (!rateLimitHdr && !hasCaptchaOrMfa && !wafHdr) unprotectedAuth = true;
        else if (!rateLimitHdr && !hasCaptchaOrMfa && wafHdr) partialAuth = true;
      }

      pushCheck({
        id: 'brute-force',
        title: 'Falta de proteção contra Força Bruta',
        category: 'Autenticação',
        owaspRef: 'OWASP A07 · CWE-307',
        cvssHint: unprotectedAuth ? 'CVSS 7.5 (Alto)' : undefined,
        status: unprotectedAuth ? 'vulnerable' : partialAuth ? 'warning' : 'protected',
        severity: unprotectedAuth ? 'high' : partialAuth ? 'medium' : 'info',
        summary: unprotectedAuth
          ? `${authPages.length} endpoint(s) de login sem indicadores de Rate-Limiting, WAF ou CAPTCHA/MFA.`
          : partialAuth
            ? 'Autenticação atrás de CDN/WAF, mas sem cabeçalhos explícitos de Rate-Limit ou CAPTCHA.'
            : authPages.length > 0
              ? 'Proteções anti-força bruta (Rate-Limit / CAPTCHA / WAF) detetadas.'
              : `Nenhum endpoint público de login por palavra-passe encontrado em ${crawledPages.length} página(s) e rotas padrão.`,
        evidences: evidences.length ? evidences : ['Sem formulários públicos de autenticação detetados nas rotas verificadas.'],
        affectedLocations: affected.length ? affected.slice(0, 6) : undefined,
        recommendation:
          'Implemente Rate Limiting estrito por IP e por identificador de conta, atraso exponencial/bloqueio temporário após falhas repetidas, CAPTCHA adaptativo e MFA obrigatório.',
      });
    }

    // 6. Política Fraca de Senha
    if (want('weak-password-policy')) {
      startCheck('weak-password-policy', 'Política Fraca de Senha');
      const evidences: string[] = [];
      const affected: string[] = [];
      const passwordForms = allForms.filter((f) => f.hasPasswordInput);
      const insecureHttpForms = passwordForms.filter((f) => !f.pageUrl.startsWith('https://'));
      const subMin8 = passwordForms.filter((f) => f.passwordMinLength !== null && f.passwordMinLength < 8);
      const noMinLen = passwordForms.filter((f) => f.passwordMinLength === null);
      const noPattern = passwordForms.filter((f) => !f.passwordPattern);

      if (passwordForms.length > 0) {
        evidences.push(`${passwordForms.length} formulário(s) com campo password auditado(s) em ${crawledPages.length} página(s).`);
        passwordForms.slice(0, 5).forEach((pf) => {
          affected.push(`${new URL(pf.pageUrl).pathname} (minlength=${pf.passwordMinLength ?? 'ausente'})`);
        });
        if (insecureHttpForms.length > 0) {
          evidences.push(`CRÍTICO: ${insecureHttpForms.length} formulário(s) de senha servido(s) em HTTP não cifrado.`);
        }
        if (subMin8.length > 0) {
          evidences.push(`${subMin8.length} campo(s) aceitam palavras-passe com menos de 8 caracteres.`);
        } else if (noMinLen.length > 0) {
          evidences.push(`${noMinLen.length} campo(s) sem atributo minlength definido no cliente.`);
        }
        if (noPattern.length > 0) {
          evidences.push('Sem regras HTML pattern/complexidade visíveis (valide enforcement no servidor).');
        }
      }

      const isVuln = insecureHttpForms.length > 0 || subMin8.length > 0;
      const isWarn = !isVuln && passwordForms.length > 0 && (noMinLen.length > 0 || noPattern.length > 0);
      pushCheck({
        id: 'weak-password-policy',
        title: 'Política Fraca de Senha',
        category: 'Autenticação',
        owaspRef: 'OWASP A07 · CWE-521',
        cvssHint: isVuln ? 'CVSS 7.4 (Alto)' : undefined,
        status: isVuln ? 'vulnerable' : isWarn ? 'warning' : 'protected',
        severity: isVuln ? 'high' : isWarn ? 'medium' : 'info',
        summary: isVuln
          ? 'Política de senha fraca (comprimento mínimo < 8 ou transporte sem HTTPS).'
          : isWarn
            ? `${passwordForms.length} formulário(s) de senha em HTTPS sem atributos de política mínima (>= 12 chars) visíveis.`
            : passwordForms.length === 0
              ? 'Nenhum formulário de registo ou senha encontrado nas páginas varridas.'
              : 'Transporte HTTPS e restrições mínimas de comprimento configuradas.',
        evidences: evidences.length ? evidences : ['Sem campos de palavra-passe expostos nas rotas varridas.'],
        affectedLocations: affected.length ? affected.slice(0, 6) : undefined,
        recommendation:
          'Exija mínimo de 12 caracteres (NIST SP 800-63B), bloqueie senhas comprometidas (HIBP k-Anonymity), valide no servidor com Argon2id/bcrypt e sirva sempre sobre HTTPS.',
      });
    }

    // 7. Exposição de Informações por meio da Listagem de Diretórios (Deep + 1-Level Recursive)
    if (want('directory-listing')) {
      startCheck('directory-listing', 'Exposição de Informações por meio da Listagem de Diretórios');
      const baseDirs = [
        '/uploads/', '/upload/', '/images/', '/img/', '/assets/', '/static/',
        '/files/', '/downloads/', '/documents/', '/backup/', '/backups/', '/archive/',
        '/logs/', '/tmp/', '/media/', '/wp-content/uploads/', '/vendor/', '/includes/',
      ];
      const extractedDirs = extractParentDirectoriesFromUrls(
        [...crawledPages.map((p) => p.url), ...sitemapUrls],
        parsedFinal.hostname
      );
      const dirSet = new Set<string>([...baseDirs, ...extractedDirs].slice(0, scanProfile === 'professional' ? 24 : 10));
      const openListings: Array<{ path: string; count: number; sample: string[]; subdirs: string[] }> = [];

      const dirProbes = await Promise.all(
        Array.from(dirSet).map(async (p) => {
          totalDirsProbed++;
          try {
            const dr = await trackedFetch(`${origin}${p}`, 3000);
            if (dr.response.status >= 200 && dr.response.status < 300) {
              const body = (await dr.response.text().catch(() => '')).slice(0, 50000);
              if (isSoft404(dr.response.status, body)) return null;
              const listing = detectDirectoryListing(body);
              if (listing.isListing) {
                return {
                  path: p,
                  count: listing.listedEntries.length,
                  sample: listing.listedEntries.slice(0, 5),
                  subdirs: listing.subdirs.slice(0, 3),
                };
              }
            }
          } catch {
            // ignore
          }
          return null;
        })
      );

      for (const hit of dirProbes) {
        if (hit) openListings.push(hit);
      }

      // 1-level recursive check inside open subdirectories
      if (scanProfile === 'professional' && openListings.length > 0) {
        const subTargets: string[] = [];
        for (const ol of openListings) {
          for (const sub of ol.subdirs) {
            const cleanSub = sub.replace(/^\/+/, '');
            const fullSub = `${ol.path.endsWith('/') ? ol.path : `${ol.path}/`}${cleanSub}`;
            if (!dirSet.has(fullSub) && subTargets.length < 6) subTargets.push(fullSub);
          }
        }
        await Promise.all(
          subTargets.map(async (sp) => {
            totalDirsProbed++;
            try {
              const sRes = await trackedFetch(`${origin}${sp}`, 2800);
              if (sRes.response.status >= 200 && sRes.response.status < 300) {
                const body = (await sRes.response.text().catch(() => '')).slice(0, 40000);
                if (!isSoft404(sRes.response.status, body)) {
                  const l = detectDirectoryListing(body);
                  if (l.isListing) {
                    openListings.push({ path: sp, count: l.listedEntries.length, sample: l.listedEntries.slice(0, 4), subdirs: [] });
                  }
                }
              }
            } catch {
              // ignore
            }
          })
        );
      }

      const isVuln = openListings.length > 0;
      const hasSensitiveListing = openListings.some((l) => /backup|log|vendor|include/i.test(l.path));
      pushCheck({
        id: 'directory-listing',
        title: 'Exposição de Informações por meio da Listagem de Diretórios',
        category: 'Configuração de Segurança',
        owaspRef: 'OWASP A05 · CWE-548',
        cvssHint: hasSensitiveListing ? 'CVSS 7.5 (Alto)' : isVuln ? 'CVSS 5.3 (Médio)' : undefined,
        status: isVuln ? 'vulnerable' : 'protected',
        severity: hasSensitiveListing ? 'high' : isVuln ? 'medium' : 'info',
        summary: isVuln
          ? `${openListings.length} diretório(s) com Directory Indexing ativo (Index of /) após auditar ${totalDirsProbed} pastas.`
          : `Directory Indexing desativado em todos os ${totalDirsProbed} diretórios auditados.`,
        evidences: isVuln
          ? openListings.map((l) => `${l.path} expõe ${l.count} itens (${l.sample.join(', ')})`)
          : [`Auditados ${totalDirsProbed} diretórios padrão e extraídos de HTML/Sitemap sem listagens abertas.`],
        affectedLocations: isVuln ? openListings.map((l) => l.path) : undefined,
        recommendation:
          'Desative autoindex no servidor web (Apache: Options -Indexes; Nginx: autoindex off;) e remova ficheiros internos da raiz pública.',
      });
    }

    // 8. Ausência de SSL/TLS (+ Mixed Content & Cipher inspection)
    if (want('missing-ssl')) {
      startCheck('missing-ssl', 'Ausência de SSL/TLS');
      const evidences: string[] = [];
      const affected: string[] = [];
      const finalIsHttps = finalUrl.startsWith('https://');
      let tlsValid = false;
      let tlsProtocol: string | null = null;
      let httpRedirectsToHttps = false;

      if (!finalIsHttps) {
        evidences.push(`URL principal servido em HTTP sem encriptação: ${finalUrl}.`);
        affected.push(finalUrl);
      } else {
        evidences.push(`Ligação HTTPS estabelecida em ${finalUrl}.`);
      }

      // Check Mixed Content across crawled HTTPS pages
      const mixedRefs: string[] = [];
      if (finalIsHttps) {
        for (const p of crawledPages) {
          const matches = [...p.html.matchAll(/(?:src|action)=["'](http:\/\/[^"']+)["']/gi)];
          for (const m of matches) {
            if (!mixedRefs.includes(m[1]) && mixedRefs.length < 5) mixedRefs.push(m[1]);
          }
        }
        if (mixedRefs.length > 0) {
          evidences.push(`Mixed Content detetado (recursos http:// carregados em página HTTPS): ${mixedRefs.join(', ')}.`);
          affected.push(...mixedRefs);
        }
      }

      // Verify HTTP -> HTTPS redirect via SSRF-safe helper
      try {
        const httpProbe = await trackedFetch(`http://${parsedFinal.hostname}/`, 3200);
        const redirectedToHttps =
          httpProbe.redirects.some((r) => r.to.toLowerCase().startsWith('https://')) ||
          httpProbe.finalUrl.toLowerCase().startsWith('https://');
        if (redirectedToHttps) {
          httpRedirectsToHttps = true;
          const firstRedirectStatus = httpProbe.redirects[0]?.status ?? httpProbe.response.status;
          evidences.push(`HTTP porta 80 redireciona corretamente (${firstRedirectStatus}) para HTTPS.`);
        } else {
          evidences.push(`HTTP porta 80 retornou status ${httpProbe.response.status} sem redirecionamento para HTTPS.`);
          affected.push(`http://${parsedFinal.hostname}/`);
        }
      } catch {
        evidences.push('Porta HTTP 80 fechada ou não responde (seguro quando apenas HTTPS está ativo).');
        if (finalIsHttps) httpRedirectsToHttps = true;
      }

      // Direct TLS handshake check on 443
      try {
        const tlsInfo = await new Promise<{
          authorized: boolean;
          protocol: string | null;
          cipherName: string | null;
          daysRemaining: number;
        }>((resolve, reject) => {
          const sock = tls.connect(
            {
              host: resolvedIp,
              port: 443,
              servername: net.isIP(parsedFinal.hostname) ? undefined : parsedFinal.hostname,
              rejectUnauthorized: false,
              timeout: Math.min(timeoutMs, 4000),
            },
            () => {
              const cert = sock.getPeerCertificate();
              const exp = cert?.valid_to ? Date.parse(cert.valid_to) : NaN;
              const daysRemaining = Number.isNaN(exp) ? 0 : Math.floor((exp - Date.now()) / (1000 * 60 * 60 * 24));
              const proto = sock.getProtocol();
              const cipher = sock.getCipher();
              const auth = sock.authorized;
              sock.end();
              resolve({
                authorized: auth,
                protocol: proto,
                cipherName: cipher?.name || null,
                daysRemaining,
              });
            }
          );
          sock.on('error', reject);
          sock.on('timeout', () => {
            sock.destroy();
            reject(new Error('TLS timeout'));
          });
        });
        tlsProtocol = tlsInfo.protocol;
        tlsValid = tlsInfo.authorized && tlsInfo.daysRemaining > 0 && tlsProtocol !== 'TLSv1' && tlsProtocol !== 'TLSv1.1';
        evidences.push(
          `Handshake TLS 443: ${tlsProtocol || 'N/D'} (${tlsInfo.cipherName || 'N/D'}) · Certificado ${tlsInfo.authorized ? 'confiável' : 'não confiável'} · ${tlsInfo.daysRemaining} dias restantes.`
        );
      } catch {
        evidences.push('Falha ao estabelecer ligação SSL/TLS na porta 443.');
      }

      if (hstsHeader) {
        evidences.push(`Strict-Transport-Security ativo: ${hstsHeader}.`);
      } else {
        evidences.push('Cabeçalho Strict-Transport-Security (HSTS) ausente.');
      }

      const isVuln = !finalIsHttps || !tlsValid;
      const isWarn = !isVuln && (!hstsHeader || !httpRedirectsToHttps || mixedRefs.length > 0);
      pushCheck({
        id: 'missing-ssl',
        title: 'Ausência de SSL/TLS',
        category: 'Criptografia / Transporte',
        owaspRef: 'OWASP A02 · CWE-319',
        cvssHint: !finalIsHttps ? 'CVSS 7.4–9.1 (Crítico)' : isVuln ? 'CVSS 7.4 (Alto)' : undefined,
        status: isVuln ? 'vulnerable' : isWarn ? 'warning' : 'protected',
        severity: !finalIsHttps ? 'critical' : isVuln ? 'high' : isWarn ? 'medium' : 'info',
        summary: isVuln
          ? 'Ausência de HTTPS válido, certificado inválido/expirado ou protocolo TLS obsoleto.'
          : isWarn
            ? 'TLS ativo, mas falta HSTS, redirecionamento HTTP->HTTPS ou existem referências Mixed Content.'
            : 'SSL/TLS válido (TLS 1.2/1.3), certificado confiável e HSTS configurados.',
        evidences,
        affectedLocations: affected.length ? affected : undefined,
        recommendation:
          'Configure TLS 1.2/1.3 com certificado válido, redirecione HTTP (301) para HTTPS, elimine recursos http:// e ative Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.',
      });
    }

    // 9. Server Discloses Software Version (Across all crawled pages + HTML/JS banners)
    if (want('server-version')) {
      startCheck('server-version', 'Server Discloses Software Version');
      const evidences: string[] = [];
      const affected: string[] = [];
      let hasExplicitVersion = false;
      let hasTechBanner = disclosedHeaderMap.size > 0;

      for (const dh of disclosedHeaderMap.values()) {
        if (/\d+\.\d+/.test(dh.value) || /\/\d/.test(dh.value)) {
          hasExplicitVersion = true;
          evidences.push(`Cabeçalho "${dh.header}" expõe versão explícita: ${dh.value}`);
          affected.push(`${dh.header}: ${dh.value}`);
        } else {
          evidences.push(`Cabeçalho "${dh.header}" exposto: ${dh.value}`);
        }
      }

      for (const page of crawledPages) {
        const metaGen = page.html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i)?.[1];
        if (metaGen) {
          hasTechBanner = true;
          if (/\d+\.\d+/.test(metaGen)) hasExplicitVersion = true;
          const note = `<meta name="generator"> (${metaGen}) em ${new URL(page.url).pathname}`;
          if (!evidences.includes(note)) evidences.push(note);
          if (!affected.includes(metaGen)) affected.push(metaGen);
        }
        const jsVerMatch = page.html.match(/(?:wp-includes\/js\/[^"']+\?ver=|jquery-|bootstrap-)([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i);
        if (jsVerMatch) {
          hasTechBanner = true;
          const note = `Versão de biblioteca/CMS visível em HTML (${jsVerMatch[0].slice(0, 60)})`;
          if (!evidences.includes(note)) evidences.push(note);
        }
      }

      pushCheck({
        id: 'server-version',
        title: 'Server Discloses Software Version',
        category: 'Fuga de Informação',
        owaspRef: 'OWASP A05 · CWE-200',
        cvssHint: hasExplicitVersion ? 'CVSS 5.3 (Médio)' : undefined,
        status: hasExplicitVersion ? 'vulnerable' : hasTechBanner ? 'warning' : 'protected',
        severity: hasExplicitVersion ? 'medium' : hasTechBanner ? 'low' : 'info',
        summary: hasExplicitVersion
          ? 'O servidor divulga números exatos de versão de software/framework nos cabeçalhos HTTP ou HTML.'
          : hasTechBanner
            ? 'Cabeçalhos ou meta tags identificam fornecedor/tecnologia sem versão exata.'
            : `Nenhuma versão de servidor ou framework exposta nas ${crawledPages.length} página(s) varridas.`,
        evidences: evidences.length ? evidences : ['Cabeçalhos Server/X-Powered-By/X-Generator ausentes ou higienizados.'],
        affectedLocations: affected.length ? affected.slice(0, 8) : undefined,
        recommendation:
          'Suprima versões no servidor web (Apache: ServerTokens Prod & ServerSignature Off; Nginx: server_tokens off; Express: app.disable("x-powered-by")) e remova meta tags generator.',
      });
    }

    // 10. Informações expostas no Robots.txt (Probe up to 10 sensitive disallowed routes)
    if (want('robots-exposure')) {
      startCheck('robots-exposure', 'Informações expostas no Robots.txt');
      const evidences: string[] = [];
      const affected: string[] = [];
      const sensitiveRx = /admin|backup|config|db|sql|private|internal|secret|staging|env|git|wp-admin|api|cgi-bin|logs?|upload|console|debug|dashboard|panel/i;
      const sensitiveDisallows = robotsDisallows.filter((d) => sensitiveRx.test(d));
      const accessibleSensitivePaths: string[] = [];

      if (robotsText) {
        evidences.push(`/robots.txt presente com ${robotsDisallows.length} diretiva(s) Disallow específicas.`);
      }
      if (sensitiveDisallows.length > 0) {
        evidences.push(`Rotas sensíveis reveladas em Disallow: ${sensitiveDisallows.slice(0, 10).join(', ')}.`);
        const probeList = sensitiveDisallows.slice(0, scanProfile === 'professional' ? 10 : 4);
        const results = await Promise.all(
          probeList.map(async (p) => {
            try {
              const pr = await trackedFetch(`${origin}${p}`, 3000);
              if (pr.response.status >= 200 && pr.response.status < 300) {
                const b = (await pr.response.text().catch(() => '')).slice(0, 30000);
                if (!isSoft404(pr.response.status, b)) return { path: p, status: pr.response.status, accessible: true };
              }
              return { path: p, status: pr.response.status, accessible: false };
            } catch {
              return { path: p, status: 0, accessible: false };
            }
          })
        );
        for (const r of results) {
          if (r.accessible) {
            accessibleSensitivePaths.push(r.path);
            affected.push(`${r.path} (HTTP ${r.status} acessível)`);
            evidences.push(`CRÍTICO: Rota "${r.path}" listada no robots.txt retornou HTTP ${r.status} acessível sem autenticação.`);
          } else if (r.status > 0) {
            affected.push(`${r.path} (HTTP ${r.status})`);
          }
        }
      }

      const isVuln = accessibleSensitivePaths.length > 0 || sensitiveDisallows.length > 0;
      const isWarn = !isVuln && Boolean(robotsText) && robotsDisallows.length > 0;
      pushCheck({
        id: 'robots-exposure',
        title: 'Informações expostas no Robots.txt',
        category: 'Fuga de Informação',
        owaspRef: 'OWASP A05 · WSTG-INFO-03',
        cvssHint: accessibleSensitivePaths.length > 0 ? 'CVSS 7.5 (Alto)' : sensitiveDisallows.length > 0 ? 'CVSS 5.3 (Médio)' : undefined,
        status: isVuln ? 'vulnerable' : isWarn ? 'warning' : 'protected',
        severity: accessibleSensitivePaths.length > 0 ? 'high' : sensitiveDisallows.length > 0 ? 'medium' : isWarn ? 'low' : 'info',
        summary: accessibleSensitivePaths.length > 0
          ? `${accessibleSensitivePaths.length} rota(s) sensível(is) revelada(s) no robots.txt está(ão) acessível(is) sem autenticação.`
          : sensitiveDisallows.length > 0
            ? `${sensitiveDisallows.length} caminho(s) administrativo(s)/interno(s) divulgado(s) no robots.txt.`
            : robotsText
              ? 'robots.txt presente sem exposição de rotas internas sensíveis.'
              : 'Nenhum ficheiro robots.txt com diretivas internas sensíveis detetado.',
        evidences: evidences.length ? evidences : ['/robots.txt ausente ou sem diretivas Disallow internas.'],
        affectedLocations: affected.length ? affected.slice(0, 10) : undefined,
        recommendation:
          'Nunca utilize robots.txt como controlo de acesso; proteja áreas administrativas e APIs internas com autenticação no servidor e evite listar URLs confidenciais no robots.txt.',
      });
    }

    // 11. Exposição de Ficheiros Sensíveis, Backups & Segredos
    if (want('sensitive-files')) {
      startCheck('sensitive-files', 'Exposição de Ficheiros Sensíveis, Backups & Segredos');
      const evidences: string[] = [];
      const affected: string[] = [];
      let criticalHits = 0;
      let warningHits = 0;

      const fileProbes: Array<{
        path: string;
        severity: 'critical' | 'high' | 'medium';
        verify: (body: string, ctype: string) => string | null;
      }> = [
        {
          path: '/.env',
          severity: 'critical',
          verify: (body) =>
            /(?:^|\n)\s*(?:DB_PASSWORD|DB_HOST|APP_KEY|AWS_SECRET|JWT_SECRET|DATABASE_URL|API_KEY|SECRET_KEY)\s*=/m.test(body)
              ? 'Variáveis de ambiente (.env) com segredos acessíveis publicamente'
              : null,
        },
        {
          path: '/.env.production',
          severity: 'critical',
          verify: (body) =>
            /(?:^|\n)\s*[A-Z0-9_]{3,}\s*=/m.test(body) && !/<html/i.test(body)
              ? 'Ficheiro .env.production exposto publicamente'
              : null,
        },
        {
          path: '/.git/HEAD',
          severity: 'critical',
          verify: (body) =>
            /^\s*ref:\s*refs\//i.test(body) || /^[0-9a-f]{40}\s*$/i.test(body.trim())
              ? 'Repositório Git (.git/HEAD) acessível na raiz pública'
              : null,
        },
        {
          path: '/.git/config',
          severity: 'critical',
          verify: (body) =>
            /\[core\]|\[remote\s+"origin"\]/i.test(body)
              ? 'Configuração Git (.git/config) exposta com metadados de repositório'
              : null,
        },
        {
          path: '/.svn/entries',
          severity: 'high',
          verify: (body) =>
            /dir\s+\d+|svn:/i.test(body) && !/<html/i.test(body)
              ? 'Metadados Subversion (.svn/entries) expostos'
              : null,
        },
        {
          path: '/wp-config.php.bak',
          severity: 'critical',
          verify: (body) =>
            /DB_NAME|DB_USER|DB_PASSWORD/i.test(body)
              ? 'Cópia de segurança wp-config.php.bak com credenciais'
              : null,
        },
        {
          path: '/config.php.bak',
          severity: 'critical',
          verify: (body) =>
            /<\?php|password|db_pass/i.test(body)
              ? 'Cópia de configuração config.php.bak acessível'
              : null,
        },
        {
          path: '/backup.sql',
          severity: 'critical',
          verify: (body) =>
            /CREATE\s+TABLE|INSERT\s+INTO|MySQL\s+dump|PostgreSQL\s+database\s+dump/i.test(body)
              ? 'Dump SQL (/backup.sql) exposto publicamente'
              : null,
        },
        {
          path: '/dump.sql',
          severity: 'critical',
          verify: (body) =>
            /CREATE\s+TABLE|INSERT\s+INTO|MySQL\s+dump|PostgreSQL\s+database\s+dump/i.test(body)
              ? 'Dump SQL (/dump.sql) exposto publicamente'
              : null,
        },
        {
          path: '/phpinfo.php',
          severity: 'high',
          verify: (body) =>
            /PHP\s+Version|Configuration\s+File\s+\(php\.ini\)|DOCUMENT_ROOT/i.test(body)
              ? 'Página phpinfo.php expõe variáveis de ambiente e configuração do servidor'
              : null,
        },
        {
          path: '/composer.json',
          severity: 'medium',
          verify: (body, ctype) =>
            (ctype.includes('json') || body.trim().startsWith('{')) && /"require"\s*:/.test(body)
              ? 'composer.json expõe dependências PHP exatas'
              : null,
        },
        {
          path: '/package.json',
          severity: 'medium',
          verify: (body, ctype) =>
            (ctype.includes('json') || body.trim().startsWith('{')) && /"dependencies"\s*:/.test(body)
              ? 'package.json expõe dependências Node/Frontend exatas'
              : null,
        },
        {
          path: '/.DS_Store',
          severity: 'medium',
          verify: (body) =>
            body.includes('Bud1') && !/<html/i.test(body)
              ? 'Ficheiro .DS_Store exposto (revela estrutura de ficheiros)'
              : null,
        },
        {
          path: '/server-status',
          severity: 'high',
          verify: (body) =>
            /Apache\s+Server\s+Status|Server\s+uptime|Total\s+accesses/i.test(body)
              ? 'Apache /server-status acessível sem autenticação'
              : null,
        },
      ];

      const activeFileProbes = scanProfile === 'professional' ? fileProbes : fileProbes.slice(0, 6);
      await Promise.all(
        activeFileProbes.map(async (fp) => {
          try {
            const res = await trackedFetch(`${origin}${fp.path}`, 2800);
            if (res.response.status >= 200 && res.response.status < 300) {
              const ctype = (res.response.headers.get('content-type') || '').toLowerCase();
              const body = (await res.response.text().catch(() => '')).slice(0, 24000);
              if (isSoft404(res.response.status, body)) return;
              const matchMsg = fp.verify(body, ctype);
              if (matchMsg) {
                if (fp.severity === 'medium') warningHits++;
                else criticalHits++;
                evidences.push(`${fp.path} [HTTP ${res.response.status}]: ${matchMsg}.`);
                affected.push(`${fp.path} (HTTP ${res.response.status})`);
              }
            }
          } catch {
            // ignore
          }
        })
      );

      // Passive secret/key pattern scan across crawled HTML/inline scripts
      const secretPatterns: Array<{ label: string; regex: RegExp }> = [
        { label: 'Chave AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
        { label: 'Chave Privada PEM/SSH', regex: /-----BEGIN\s+(?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
        { label: 'Token Stripe Live', regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/g },
        { label: 'Personal Access Token GitHub', regex: /\bghp_[0-9a-zA-Z]{20,}\b/g },
        { label: 'Token Slack', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
      ];
      for (const page of crawledPages) {
        for (const sp of secretPatterns) {
          const matches = page.html.match(sp.regex);
          if (matches && matches.length > 0) {
            criticalHits++;
            const sample = matches[0];
            const masked = `${sample.slice(0, 6)}***`;
            evidences.push(`${sp.label} (${masked}) exposta no código-fonte de ${page.url}.`);
            if (!affected.includes(page.url)) affected.push(page.url);
          }
        }
      }

      const isVuln = criticalHits > 0;
      const isWarn = !isVuln && warningHits > 0;
      pushCheck({
        id: 'sensitive-files',
        title: 'Exposição de Ficheiros Sensíveis, Backups & Segredos',
        category: 'Fuga de Informação Crítica',
        owaspRef: 'OWASP A01/A05 · CWE-538',
        cvssHint: isVuln ? 'CVSS 8.6–9.8 (Crítico)' : isWarn ? 'CVSS 5.3 (Médio)' : undefined,
        status: isVuln ? 'vulnerable' : isWarn ? 'warning' : 'protected',
        severity: isVuln ? 'critical' : isWarn ? 'medium' : 'info',
        summary: isVuln
          ? `${criticalHits} exposição(ões) crítica(s) de ficheiros internos (.env/.git/backups) ou segredos no código.`
          : isWarn
            ? `${warningHits} ficheiro(s) de manifesto ou metadados acessíveis na raiz pública.`
            : `Nenhum ficheiro sensível (.env, .git, dumps SQL, backups) ou segredo exposto nas ${activeFileProbes.length} verificações.`,
        evidences: evidences.length
          ? evidences.slice(0, 12)
          : [`Verificados ${activeFileProbes.length} caminhos críticos e analisadas ${crawledPages.length} páginas sem fugas.`],
        affectedLocations: affected.length ? affected.slice(0, 10) : undefined,
        recommendation:
          'Bloqueie acesso HTTP a ficheiros ocultos (.*, .git, .env), remova backups e phpinfo da raiz pública e armazene segredos exclusivamente em variáveis de ambiente no servidor.',
      });
    }

    // 12. Exposição de APIs, Swagger, GraphQL & Endpoints de Debug
    if (want('api-debug-exposure')) {
      startCheck('api-debug-exposure', 'Exposição de APIs, Swagger, GraphQL & Debug');
      const evidences: string[] = [];
      const affected: string[] = [];
      let highHits = 0;
      let warnHits = 0;

      const apiProbes: Array<{
        path: string;
        severity: 'high' | 'medium';
        verify: (body: string, ctype: string, status: number) => string | null;
      }> = [
        {
          path: '/swagger.json',
          severity: 'medium',
          verify: (body) =>
            /"swagger"\s*:|"openapi"\s*:|"paths"\s*:/i.test(body)
              ? 'Especificação Swagger/OpenAPI acessível publicamente'
              : null,
        },
        {
          path: '/openapi.json',
          severity: 'medium',
          verify: (body) =>
            /"openapi"\s*:|"paths"\s*:/i.test(body)
              ? 'Especificação OpenAPI (/openapi.json) exposta'
              : null,
        },
        {
          path: '/swagger-ui.html',
          severity: 'medium',
          verify: (body) =>
            /swagger-ui|SwaggerUIBundle/i.test(body)
              ? 'Interface Swagger UI interativa acessível sem autenticação'
              : null,
        },
        {
          path: '/api-docs',
          severity: 'medium',
          verify: (body) =>
            /swagger|openapi|"paths"\s*:/i.test(body)
              ? 'Documentação interativa /api-docs exposta'
              : null,
        },
        {
          path: '/graphql',
          severity: 'medium',
          verify: (body, ctype, status) =>
            (status === 200 || status === 400) &&
            (ctype.includes('json') || /graphql|must provide query string|graphiql/i.test(body))
              ? 'Endpoint GraphQL detetado e acessível (verificar introspecção)'
              : null,
        },
        {
          path: '/graphiql',
          severity: 'high',
          verify: (body) =>
            /GraphiQL|graphql-playground/i.test(body)
              ? 'Consola GraphiQL/Playground exposta em produção'
              : null,
        },
        {
          path: '/actuator',
          severity: 'high',
          verify: (body, ctype) =>
            ctype.includes('json') && /"_links"|\/actuator\/health/i.test(body)
              ? 'Spring Boot Actuator index exposto sem autenticação'
              : null,
        },
        {
          path: '/actuator/env',
          severity: 'high',
          verify: (body, ctype) =>
            ctype.includes('json') && /"propertySources"|"activeProfiles"/i.test(body)
              ? 'CRÍTICO: /actuator/env expõe propriedades e variáveis de ambiente'
              : null,
        },
        {
          path: '/actuator/health',
          severity: 'medium',
          verify: (body, ctype) =>
            ctype.includes('json') && /"status"\s*:\s*"UP"/i.test(body)
              ? 'Endpoint /actuator/health acessível publicamente'
              : null,
        },
        {
          path: '/elmah.axd',
          severity: 'high',
          verify: (body) =>
            /Error Log for|ELMAH/i.test(body)
              ? 'Registo de erros ASP.NET ELMAH (/elmah.axd) exposto'
              : null,
        },
        {
          path: '/__debug__/',
          severity: 'high',
          verify: (body) =>
            /djDebug|Django Debug/i.test(body)
              ? 'Painel Django Debug Toolbar exposto em produção'
              : null,
        },
        {
          path: '/metrics',
          severity: 'high',
          verify: (body) =>
            /# HELP |# TYPE |process_cpu_seconds_total/m.test(body)
              ? 'Métricas Prometheus (/metrics) expostas publicamente'
              : null,
        },
      ];

      const activeApiProbes = scanProfile === 'professional' ? apiProbes : apiProbes.slice(0, 6);
      await Promise.all(
        activeApiProbes.map(async (ap) => {
          try {
            const res = await trackedFetch(`${origin}${ap.path}`, 2800);
            if (res.response.status === 200 || (ap.path === '/graphql' && res.response.status === 400)) {
              const ctype = (res.response.headers.get('content-type') || '').toLowerCase();
              const body = (await res.response.text().catch(() => '')).slice(0, 24000);
              if (res.response.status === 200 && isSoft404(res.response.status, body)) return;
              const msg = ap.verify(body, ctype, res.response.status);
              if (msg) {
                if (ap.severity === 'high') highHits++;
                else warnHits++;
                evidences.push(`${ap.path} [HTTP ${res.response.status}]: ${msg}.`);
                affected.push(`${ap.path} (HTTP ${res.response.status})`);
              }
            }
          } catch {
            // ignore
          }
        })
      );

      // Check debug stack traces across crawled pages
      for (const page of crawledPages) {
        if (/Traceback \(most recent call last\)|Werkzeug Debugger|Whoops! There was an error|at Object\.<anonymous> \(/i.test(page.html)) {
          highHits++;
          evidences.push(`Stack trace / modo debug exposto na resposta de ${page.url}.`);
          affected.push(page.url);
        }
      }

      const isVuln = highHits > 0;
      const isWarn = !isVuln && warnHits > 0;
      pushCheck({
        id: 'api-debug-exposure',
        title: 'Exposição de APIs, Swagger, GraphQL & Debug',
        category: 'Superfície de API & Debug',
        owaspRef: 'OWASP API9 / A05 · CWE-215',
        cvssHint: isVuln ? 'CVSS 7.5 (Alto)' : isWarn ? 'CVSS 5.3 (Médio)' : undefined,
        status: isVuln ? 'vulnerable' : isWarn ? 'warning' : 'protected',
        severity: isVuln ? 'high' : isWarn ? 'medium' : 'info',
        summary: isVuln
          ? `${highHits} endpoint(s) de debug/telemetria ou stack traces expostos em produção.`
          : isWarn
            ? `${warnHits} esquema(s) de API (Swagger/OpenAPI/GraphQL) acessível(is) sem restrição.`
            : `Nenhum endpoint de debug, métricas ou documentação interna exposto nas ${activeApiProbes.length} rotas auditadas.`,
        evidences: evidences.length
          ? evidences.slice(0, 12)
          : [`Auditados ${activeApiProbes.length} endpoints de API/debug sem exposições indevidas.`],
        affectedLocations: affected.length ? affected.slice(0, 10) : undefined,
        recommendation:
          'Desative painéis de debug, stack traces, Actuator/metrics e GraphQL introspection em produção; restrinja Swagger/OpenAPI a redes internas ou utilizadores autenticados.',
      });
    }

    // 13. CORS Inseguro, Métodos HTTP & Clickjacking
    if (want('cors-http-methods')) {
      startCheck('cors-http-methods', 'CORS Inseguro, Métodos HTTP & Clickjacking');
      const evidences: string[] = [];
      const affected: string[] = [];
      let isVuln = false;
      let isWarn = false;

      // CORS probe with external Origin & Origin: null
      for (const testOrigin of ['https://evil-audit-probe.example', 'null']) {
        try {
          const cRes = await trackedFetch(finalUrl, 3000, { Origin: testOrigin });
          const acao = cRes.response.headers.get('access-control-allow-origin') || '';
          const acac = (cRes.response.headers.get('access-control-allow-credentials') || '').toLowerCase() === 'true';
          if (acao === testOrigin && acac) {
            isVuln = true;
            evidences.push(`CRÍTICO: CORS reflete "${testOrigin}" com Access-Control-Allow-Credentials: true.`);
            affected.push(finalUrl);
          } else if (acao === testOrigin) {
            isWarn = true;
            evidences.push(`CORS reflete origem arbitrária "${testOrigin}" (sem Allow-Credentials).`);
            affected.push(finalUrl);
          } else if (acao === '*' && acac) {
            isVuln = true;
            evidences.push('Configuração CORS insegura: Access-Control-Allow-Origin: * combinado com Allow-Credentials: true.');
          }
        } catch {
          // ignore
        }
      }

      // Read-only OPTIONS probe for HTTP methods
      try {
        const optRes = await trackedFetch(finalUrl, 3000, undefined, { method: 'OPTIONS', followRedirects: false });
        const allowHeader =
          optRes.response.headers.get('allow') ||
          optRes.response.headers.get('access-control-allow-methods') ||
          '';
        if (allowHeader) {
          const methods = allowHeader
            .split(',')
            .map((m) => m.trim().toUpperCase())
            .filter(Boolean);
          const risky = methods.filter((m) => ['TRACE', 'TRACK', 'PUT', 'DELETE', 'CONNECT'].includes(m));
          if (risky.includes('TRACE') || risky.includes('TRACK')) {
            isWarn = true;
            evidences.push(`Método HTTP ${risky.join(', ')} anunciado no cabeçalho Allow (${allowHeader}).`);
          } else if (risky.length > 0) {
            evidences.push(`Métodos de escrita anunciados via OPTIONS (${allowHeader}) — confirmar autorização no servidor.`);
          } else {
            evidences.push(`Métodos HTTP OPTIONS seguros (${allowHeader}).`);
          }
        }
      } catch {
        // ignore
      }

      // Clickjacking headers check (X-Frame-Options or CSP frame-ancestors)
      const xfo = (mainHeaders.get('x-frame-options') || '').trim();
      const hasFrameAncestors = /frame-ancestors\s+/i.test(cspHeader);
      if (!xfo && !hasFrameAncestors) {
        isWarn = true;
        evidences.push('Proteção contra Clickjacking ausente (nem X-Frame-Options nem CSP frame-ancestors configurados).');
        if (!affected.includes(finalUrl)) affected.push(finalUrl);
      } else {
        evidences.push(
          `Anti-Clickjacking ativo (${xfo ? `X-Frame-Options: ${xfo}` : ''}${xfo && hasFrameAncestors ? ' + ' : ''}${hasFrameAncestors ? 'CSP frame-ancestors' : ''}).`
        );
      }

      pushCheck({
        id: 'cors-http-methods',
        title: 'CORS Inseguro, Métodos HTTP & Clickjacking',
        category: 'Controlo de Acesso & Origem',
        owaspRef: 'OWASP A01/A05 · CWE-942 / CWE-1021',
        cvssHint: isVuln ? 'CVSS 8.1 (Alto)' : isWarn ? 'CVSS 4.3–5.4 (Médio)' : undefined,
        status: isVuln ? 'vulnerable' : isWarn ? 'warning' : 'protected',
        severity: isVuln ? 'high' : isWarn ? 'medium' : 'info',
        summary: isVuln
          ? 'Política CORS reflete origens arbitrárias/null com credenciais ativas.'
          : isWarn
            ? 'Fragilidade na proteção anti-Clickjacking, CORS permissivo ou métodos HTTP expostos.'
            : 'Política CORS restritiva, métodos OPTIONS controlados e proteção anti-Clickjacking ativa.',
        evidences: evidences.length ? evidences : ['Cabeçalhos CORS, OPTIONS e X-Frame-Options dentro da norma.'],
        affectedLocations: affected.length ? affected : undefined,
        recommendation:
          'Utilize uma whitelist explícita de origens CORS (nunca reflita Origin arbitrário nem aceite Origin: null com credenciais), desative TRACE e defina CSP frame-ancestors "self" e X-Frame-Options: SAMEORIGIN.',
      });
    }

    // 14. Redirecionamento Aberto (Open Redirect)
    if (want('open-redirect')) {
      startCheck('open-redirect', 'Redirecionamento Aberto (Open Redirect)');
      const evidences: string[] = [];
      const affected: string[] = [];
      const redirectParamRegex = /^(?:next|url|redirect|redirect_uri|return|returnurl|return_to|goto|dest|destination|continue|target|redir)$/i;
      const probeDest = 'https://example.org/sebastian-redirect-audit';

      const redirectCandidates: Array<{ targetUrl: string; param: string }> = [];
      for (const qs of querySinks) {
        if (redirectParamRegex.test(qs.param)) {
          redirectCandidates.push({ targetUrl: qs.pageUrl, param: qs.param });
        }
      }
      if (scanProfile === 'professional' && redirectCandidates.length < 4) {
        for (const basePath of ['/login', '/logout', '/redirect']) {
          for (const pName of ['next', 'redirect', 'url']) {
            redirectCandidates.push({ targetUrl: `${origin}${basePath}`, param: pName });
          }
        }
      }

      const probedRedirects = redirectCandidates.slice(0, scanProfile === 'professional' ? 12 : 4);
      let openRedirectHits = 0;

      for (const cand of probedRedirects) {
        try {
          const u = new URL(cand.targetUrl);
          u.searchParams.set(cand.param, probeDest);
          totalParamsTested++;
          const r = await trackedFetch(u.toString(), 2800, undefined, { followRedirects: false });
          if (r.response.status >= 300 && r.response.status < 400) {
            const loc = r.response.headers.get('location') || '';
            try {
              const locUrl = new URL(loc, u);
              if (locUrl.hostname === 'example.org' || loc.includes('sebastian-redirect-audit')) {
                openRedirectHits++;
                evidences.push(
                  `Redirecionamento externo sem validação em "${u.pathname}?${cand.param}=..." -> HTTP ${r.response.status} Location: ${loc}`
                );
                affected.push(`${u.pathname} (parâmetro "${cand.param}")`);
              }
            } catch {
              // ignore malformed location
            }
          }
        } catch {
          // ignore
        }
      }

      const isVuln = openRedirectHits > 0;
      pushCheck({
        id: 'open-redirect',
        title: 'Redirecionamento Aberto (Open Redirect)',
        category: 'Validação de Fluxo & Phishing',
        owaspRef: 'OWASP A01 · CWE-601',
        cvssHint: isVuln ? 'CVSS 6.1 (Médio)' : undefined,
        status: isVuln ? 'vulnerable' : 'protected',
        severity: isVuln ? 'medium' : 'info',
        summary: isVuln
          ? `${openRedirectHits} parâmetro(s) permitem redirecionamento HTTP 3xx para domínios externos arbitrários.`
          : `Nenhum Open Redirect detetado nas ${probedRedirects.length} verificações de parâmetros/rotas de redirecionamento.`,
        evidences: evidences.length
          ? evidences
          : [`Testados ${probedRedirects.length} parâmetros e rotas de redirecionamento sem aceitação de URLs externos.`],
        affectedLocations: affected.length ? affected : undefined,
        recommendation:
          'Aceite apenas caminhos relativos internos nos parâmetros de redirecionamento ou valide contra uma allowlist estrita de domínios autorizados antes de emitir cabeçalhos Location.',
      });
    }

    // 15. Superfície SSRF, Path Traversal & XML/XXE
    if (want('ssrf-xxe-surface')) {
      startCheck('ssrf-xxe-surface', 'Superfície SSRF, Path Traversal & XML/XXE');
      const evidences: string[] = [];
      const affected: string[] = [];
      const ssrfParamRegex = /^(?:url|uri|webhook|callback|fetch|proxy|feed|endpoint|src|dest|image_url|avatar_url)$/i;
      const pathParamRegex = /^(?:file|path|filepath|template|page|doc|document|view|include|lang|dir)$/i;
      const xmlParamRegex = /^(?:xml|svg|payload|soap|data)$/i;

      const ssrfParams = querySinks.filter((q) => ssrfParamRegex.test(q.param));
      const pathParams = querySinks.filter((q) => pathParamRegex.test(q.param));
      const xmlInputs = [
        ...querySinks.filter((q) => xmlParamRegex.test(q.param)).map((q) => `${q.pageUrl} (?${q.param})`),
        ...allForms
          .filter((f) => f.hasFileInput && /xml|svg/i.test(f.fileAcceptAttr || ''))
          .map((f) => `${f.pageUrl} (upload ${f.fileAcceptAttr})`),
      ];

      if (ssrfParams.length > 0) {
        evidences.push(
          `${ssrfParams.length} parâmetro(s) com perfil de SSRF/fetch remoto mapeado(s): ${ssrfParams.map((s) => `${s.param}`).join(', ')}.`
        );
        ssrfParams.forEach((s) => affected.push(`${s.pageUrl} (?${s.param})`));
      }
      if (xmlInputs.length > 0) {
        evidences.push(`${xmlInputs.length} ponto(s) de entrada XML/SVG identificado(s) (verificar desativação de DTD/entidades externas XXE).`);
        xmlInputs.forEach((x) => affected.push(x));
      }

      // Safe boundary test with non-existent harmless token (never private IPs or OS paths)
      let errorLeakDetected = false;
      const boundaryTargets = [...pathParams, ...ssrfParams].slice(0, scanProfile === 'professional' ? 5 : 2);
      for (const bt of boundaryTargets) {
        try {
          const u = new URL(bt.pageUrl);
          u.searchParams.set(bt.param, 'sebastian_nonexistent_path_check_991');
          totalParamsTested++;
          const r = await trackedFetch(u.toString(), 2800);
          const body = (await r.response.text().catch(() => '')).slice(0, 30000);
          const leakMatch = body.match(
            /(?:ENOENT: no such file|FileNotFoundException|failed to open stream|fopen\(|file_get_contents\(|DOMDocument::load|SimpleXMLElement|\/var\/www\/|\/home\/[a-z0-9_-]+\/|[A-Z]:\\inetpub\\)/i
          );
          if (leakMatch) {
            errorLeakDetected = true;
            evidences.push(
              `Parâmetro "${bt.param}" em ${u.pathname} revelou erro interno de sistema de ficheiros/XML ("${leakMatch[0]}").`
            );
            affected.push(`${u.pathname} (?${bt.param})`);
          }
        } catch {
          // ignore
        }
      }

      const isVuln = errorLeakDetected;
      const isWarn = !isVuln && (ssrfParams.length > 0 || pathParams.length > 0 || xmlInputs.length > 0);
      pushCheck({
        id: 'ssrf-xxe-surface',
        title: 'Superfície SSRF, Path Traversal & XML/XXE',
        category: 'Processamento de URLs & Ficheiros',
        owaspRef: 'OWASP A10/A01 · CWE-918 / CWE-22 / CWE-611',
        cvssHint: isVuln ? 'CVSS 7.5 (Alto)' : isWarn ? 'CVSS 5.3 (Médio)' : undefined,
        status: isVuln ? 'vulnerable' : isWarn ? 'warning' : 'protected',
        severity: isVuln ? 'high' : isWarn ? 'medium' : 'info',
        summary: isVuln
          ? 'Parâmetro de ficheiro/URL/XML expõe erros internos de sistema de ficheiros ou parser XML.'
          : isWarn
            ? `Identificada superfície de parâmetros URL/ficheiro/XML (${ssrfParams.length + pathParams.length + xmlInputs.length} pontos) para revisão de allowlist.`
            : 'Nenhum parâmetro de risco SSRF/Path Traversal/XXE ou erro interno de I/O detetado na superfície rastreada.',
        evidences: evidences.length
          ? evidences
          : [`Analisados ${querySinks.length} parâmetros GET e ${allForms.length} formulários sem sinais de exposição SSRF/Path/XXE.`],
        affectedLocations: affected.length ? [...new Set(affected)].slice(0, 10) : undefined,
        recommendation:
          'Implemente allowlist de domínios e bloqueio de redes privadas para pedidos de saída (SSRF), normalize caminhos com realpath() contra diretório base (Path Traversal) e desative DTD/entidades externas nos parsers XML.',
      });
    }

    // 16. Cabeçalhos de Segurança, CSP & Subresource Integrity (SRI)
    if (want('security-headers-csp')) {
      startCheck('security-headers-csp', 'Cabeçalhos de Segurança, CSP & Subresource Integrity');
      const evidences: string[] = [];
      const affected: string[] = [];
      let missingMajorCount = 0;

      if (!cspHeader) {
        missingMajorCount++;
        evidences.push('Content-Security-Policy (CSP) ausente.');
      } else {
        const weakDirectives: string[] = [];
        if (/unsafe-inline/i.test(cspHeader)) weakDirectives.push("'unsafe-inline'");
        if (/unsafe-eval/i.test(cspHeader)) weakDirectives.push("'unsafe-eval'");
        if (/(?:default-src|script-src)\s+[^;]*\s\*/i.test(cspHeader)) weakDirectives.push('wildcard (*)');
        if (weakDirectives.length > 0) {
          evidences.push(`CSP presente, mas enfraquecida por: ${weakDirectives.join(', ')}.`);
        } else {
          evidences.push('Content-Security-Policy configurada sem diretivas permissivas evidentes.');
        }
      }

      if (!xContentType.toLowerCase().includes('nosniff')) {
        missingMajorCount++;
        evidences.push('X-Content-Type-Options: nosniff ausente (risco de MIME sniffing).');
      }
      if (!mainHeaders.get('referrer-policy')) {
        evidences.push('Referrer-Policy ausente.');
      }
      if (!mainHeaders.get('permissions-policy')) {
        evidences.push('Permissions-Policy ausente.');
      }
      if (!mainHeaders.get('cross-origin-opener-policy') && !mainHeaders.get('cross-origin-resource-policy')) {
        evidences.push('Cabeçalhos Cross-Origin Isolation (COOP/CORP) ausentes.');
      }

      // Check Cache-Control on pages with login/password forms
      const authPagesWithoutNoStore = crawledPages.filter((p) => {
        const hasAuthForm = allForms.some((f) => f.pageUrl === p.url && f.hasPasswordInput);
        if (!hasAuthForm) return false;
        const cc = (p.headers.get('cache-control') || '').toLowerCase();
        return !cc.includes('no-store');
      });
      if (authPagesWithoutNoStore.length > 0) {
        missingMajorCount++;
        evidences.push(
          `${authPagesWithoutNoStore.length} página(s) de autenticação sem "Cache-Control: no-store".`
        );
        authPagesWithoutNoStore.forEach((p) => affected.push(p.url));
      }

      // Check external scripts missing Subresource Integrity (SRI)
      const scriptsWithoutSri: string[] = [];
      for (const page of crawledPages) {
        const scriptTags = page.html.match(/<script\b[^>]*>/gi) || [];
        for (const tag of scriptTags) {
          const srcMatch = tag.match(/\bsrc=["'](https?:\/\/[^"']+)["']/i);
          if (!srcMatch) continue;
          try {
            const sOrigin = new URL(srcMatch[1]).origin;
            if (sOrigin !== origin && !/\bintegrity\s*=/i.test(tag)) {
              if (!scriptsWithoutSri.includes(srcMatch[1]) && scriptsWithoutSri.length < 5) {
                scriptsWithoutSri.push(srcMatch[1]);
              }
            }
          } catch {
            // ignore
          }
        }
      }
      if (scriptsWithoutSri.length > 0) {
        evidences.push(
          `${scriptsWithoutSri.length} script(s) externo(s) carregado(s) sem atributo integrity (SRI): ${scriptsWithoutSri.slice(0, 3).join(', ')}.`
        );
        affected.push(...scriptsWithoutSri.slice(0, 3));
      }

      const isVuln = missingMajorCount >= 2;
      const isWarn = !isVuln && (missingMajorCount === 1 || scriptsWithoutSri.length > 0 || /unsafe-inline|unsafe-eval/i.test(cspHeader));
      pushCheck({
        id: 'security-headers-csp',
        title: 'Cabeçalhos de Segurança, CSP & Subresource Integrity',
        category: 'Defesa em Profundidade HTTP',
        owaspRef: 'OWASP A05/A08 · CWE-693 / CWE-353',
        cvssHint: isVuln ? 'CVSS 5.3 (Médio)' : undefined,
        status: isVuln ? 'vulnerable' : isWarn ? 'warning' : 'protected',
        severity: isVuln ? 'medium' : isWarn ? 'low' : 'info',
        summary: isVuln
          ? `Faltam ${missingMajorCount} controlos estruturais de cabeçalhos HTTP (CSP, nosniff ou cache seguro em autenticação).`
          : isWarn
            ? 'Alguns cabeçalhos de hardening, diretivas CSP ou integridade SRI de scripts externos podem ser reforçados.'
            : 'CSP rigorosa, X-Content-Type-Options, políticas de referência e integridade de scripts configuradas.',
        evidences,
        affectedLocations: affected.length ? [...new Set(affected)].slice(0, 10) : undefined,
        recommendation:
          'Configure Content-Security-Policy com nonces/hashes (evitando unsafe-inline/unsafe-eval), X-Content-Type-Options: nosniff, Referrer-Policy, Permissions-Policy, Cache-Control: no-store em áreas autenticadas e SRI (integrity) em scripts externos.',
      });
    }

    // Shared passive non-destructive PHP2Shell analyzer (CVE-2026-109618 & CVE-2026-109619)
    let phpIntelCache: {
      phpDetected: boolean;
      versionStr: string | null;
      parsedVersion: { major: number; minor: number; patch: number | null } | null;
      isVulnerableVersion: boolean;
      isPatchedVersion: boolean;
      isAmbiguousVersion: boolean;
      isEolBranch: boolean;
      sapiHints: string[];
      wafHints: string[];
      phpSignals: string[];
      phpsessidAnomalies: string[];
      affected: string[];
    } | null = null;

    const getPhp2ShellIntel = async () => {
      if (phpIntelCache) return phpIntelCache;

      const sapiHints = new Set<string>();
      const wafHints = new Set<string>();
      const phpSignals = new Set<string>();
      const phpsessidAnomalies: string[] = [];
      const affected = new Set<string>();
      const state: { phpDetected: boolean; rawPhpVersion: string | null } = {
        phpDetected: false,
        rawPhpVersion: null,
      };

      const analyzePhpResponse = (respUrl: string, headers: Headers, html: string) => {
        const xpb = headers.get('x-powered-by') || '';
        const srv = headers.get('server') || '';
        const lsc = headers.get('x-litespeed-cache') || headers.get('x-lsadc-backend') || '';

        const xpbMatch = xpb.match(/PHP(?:\/([0-9]+\.[0-9]+(?:\.[0-9]+)?))?/i);
        if (xpbMatch) {
          state.phpDetected = true;
          phpSignals.add(`Cabeçalho X-Powered-By: ${xpb}`);
          affected.add(`X-Powered-By: ${xpb}`);
          if (xpbMatch[1] && !state.rawPhpVersion) state.rawPhpVersion = xpbMatch[1];
        }

        const srvPhpMatch = srv.match(/PHP(?:\/([0-9]+\.[0-9]+(?:\.[0-9]+)?))?/i);
        if (srvPhpMatch) {
          state.phpDetected = true;
          phpSignals.add(`Cabeçalho Server inclui PHP: ${srv}`);
          affected.add(`Server: ${srv}`);
          if (srvPhpMatch[1] && !state.rawPhpVersion) state.rawPhpVersion = srvPhpMatch[1];
        }

        if (/apache/i.test(srv) && (xpbMatch || srvPhpMatch)) sapiHints.add('Apache / mod_php ou PHP-FPM');
        if (/nginx/i.test(srv)) sapiHints.add('Nginx (provável PHP-FPM / FastCGI)');
        if (/frankenphp/i.test(srv) || /frankenphp/i.test(xpb)) {
          state.phpDetected = true;
          sapiHints.add('FrankenPHP');
          phpSignals.add(`Servidor FrankenPHP detetado (${srv || xpb})`);
        }
        if (/litespeed/i.test(srv) || lsc) {
          sapiHints.add('LiteSpeed / LSAPI');
          if (lsc) phpSignals.add('Cabeçalho LiteSpeed Cache presente');
        }

        if (headers.get('cf-ray') || /cloudflare/i.test(srv)) wafHints.add('Cloudflare WAF/Edge');
        if (headers.get('x-azure-ref') || headers.get('x-fd-healthprobe')) wafHints.add('Azure Front Door / WAF');
        if (headers.get('x-sucuri-id')) wafHints.add('Sucuri WAF');
        if (headers.get('x-amzn-waf-action')) wafHints.add('AWS WAF');

        // Passive inspection of PHPSESSID & PHP framework cookies
        const hdrAny = headers as Headers & { getSetCookie?: () => string[] };
        const rawCookies = typeof hdrAny.getSetCookie === 'function'
          ? hdrAny.getSetCookie()
          : (headers.get('set-cookie') ? [headers.get('set-cookie') as string] : []);
        for (const sc of rawCookies) {
          if (/\bPHPSESSID=/i.test(sc)) {
            state.phpDetected = true;
            phpSignals.add(`Cookie de sessão PHPSESSID emitido em ${new URL(respUrl).pathname}`);
            affected.add(respUrl);
            const val = sc.match(/\bPHPSESSID=([^;\s]+)/i)?.[1] || '';
            // Passive anomaly check (CVE-2026-109618 memory leakage notes)
            if (val.length > 128 || /[^\w,-]/.test(decodeURIComponent(val).replace(/=/g, ''))) {
              phpsessidAnomalies.push(
                `Anomalia passiva no valor de PHPSESSID em ${new URL(respUrl).pathname} (comprimento ${val.length} ou bytes atípicos).`
              );
            }
          }
          if (/\b(?:laravel_session|XSRF-TOKEN|wordpress_|wp-settings-|CRAFT_CSRF_TOKEN|symfony|cakephp|ci_session)=/i.test(sc)) {
            state.phpDetected = true;
            phpSignals.add(`Cookie de ecossistema PHP detetado (${sc.split('=')[0].trim()})`);
          }
        }

        if (/wp-content\/|wp-includes\/|wp-json/i.test(html)) {
          state.phpDetected = true;
          phpSignals.add(`Assinatura WordPress/PHP detetada em ${new URL(respUrl).pathname}`);
        }
        if (/href=["'][^"']*\.php(?:[?#]|["'])|action=["'][^"']*\.php(?:[?#]|["'])/i.test(html)) {
          state.phpDetected = true;
          phpSignals.add(`Rotas/formulários .php referenciados no HTML de ${new URL(respUrl).pathname}`);
        }
        if (/PHP\s+Version\s+([0-9]+\.[0-9]+\.[0-9]+)/i.test(html)) {
          const pi = html.match(/PHP\s+Version\s+([0-9]+\.[0-9]+\.[0-9]+)/i);
          if (pi?.[1]) {
            state.phpDetected = true;
            if (!state.rawPhpVersion) state.rawPhpVersion = pi[1];
            phpSignals.add(`Versão PHP exposta em página (${pi[1]})`);
            affected.add(respUrl);
          }
        }
      };

      for (const page of crawledPages) {
        analyzePhpResponse(page.url, page.headers, page.html);
      }

      // Safe read-only GET check on /index.php & /phpinfo.php if PHP not yet confirmed and professional profile active
      if (scanProfile === 'professional' && (!state.phpDetected || !state.rawPhpVersion)) {
        for (const probePath of ['/index.php', '/phpinfo.php']) {
          try {
            const pr = await trackedFetch(`${origin}${probePath}`, 2600);
            const pBody = (await pr.response.text().catch(() => '')).slice(0, 24000);
            if (!isSoft404(pr.response.status, pBody) && pr.response.status < 500) {
              if (probePath === '/index.php' && pr.response.status >= 200 && pr.response.status < 300 && pBody.length > 0) {
                state.phpDetected = true;
                phpSignals.add(`Endpoint ${probePath} ativo (HTTP ${pr.response.status})`);
                affected.add(`${origin}${probePath}`);
              }
              analyzePhpResponse(pr.finalUrl, pr.response.headers, pBody);
            }
          } catch {
            // ignore
          }
        }
      }

      let parsedVersion: { major: number; minor: number; patch: number | null } | null = null;
      let isVulnerableVersion = false;
      let isPatchedVersion = false;
      let isAmbiguousVersion = false;
      let isEolBranch = false;

      if (state.rawPhpVersion) {
        const parts = state.rawPhpVersion.split('.').map((n) => Number(n));
        const major = parts[0];
        const minor = parts[1];
        const patch = parts.length >= 3 && !Number.isNaN(parts[2]) ? parts[2] : null;
        parsedVersion = { major, minor, patch };

        // CVE-2026-109618 & CVE-2026-109619 affected: PHP 5.4 through 8.5 (patched in 8.2.35, 8.3.36, 8.4.27, 8.5.12)
        if (major >= 5 && major <= 7) {
          isVulnerableVersion = major > 5 || minor >= 4;
          isEolBranch = true;
        } else if (major === 8) {
          if (minor <= 1) {
            isVulnerableVersion = true;
            isEolBranch = true;
          } else if (minor === 2) {
            if (patch === null) isAmbiguousVersion = true;
            else if (patch < 35) isVulnerableVersion = true;
            else isPatchedVersion = true;
          } else if (minor === 3) {
            if (patch === null) isAmbiguousVersion = true;
            else if (patch < 36) isVulnerableVersion = true;
            else isPatchedVersion = true;
          } else if (minor === 4) {
            if (patch === null) isAmbiguousVersion = true;
            else if (patch < 27) isVulnerableVersion = true;
            else isPatchedVersion = true;
          } else if (minor === 5) {
            if (patch === null) isAmbiguousVersion = true;
            else if (patch < 12) isVulnerableVersion = true;
            else isPatchedVersion = true;
          } else {
            isPatchedVersion = true;
          }
        } else if (major >= 9) {
          isPatchedVersion = true;
        }
      }

      phpIntelCache = {
        phpDetected: state.phpDetected,
        versionStr: state.rawPhpVersion,
        parsedVersion,
        isVulnerableVersion,
        isPatchedVersion,
        isAmbiguousVersion,
        isEolBranch,
        sapiHints: Array.from(sapiHints),
        wafHints: Array.from(wafHints),
        phpSignals: Array.from(phpSignals),
        phpsessidAnomalies,
        affected: Array.from(affected),
      };
      return phpIntelCache;
    };

    // 17. PHP2Shell — CVE-2026-109618 (Falha OOM longjmp & Fuga de Memória)
    if (want('cve-2026-109618')) {
      startCheck('cve-2026-109618', 'PHP2Shell — CVE-2026-109618 (Falha OOM longjmp & Memória)');
      const intel = await getPhp2ShellIntel();
      const evidences: string[] = [...intel.phpSignals, ...intel.phpsessidAnomalies];
      if (intel.sapiHints.length) evidences.push(`Arquitetura SAPI/Servidor observada: ${intel.sapiHints.join(', ')}.`);
      if (intel.wafHints.length) evidences.push(`Camada WAF/Edge detetada (mitigação complementar): ${intel.wafHints.join(', ')}.`);
      if (intel.versionStr) {
        evidences.push(
          `Versão PHP identificada: ${intel.versionStr} (ramos corrigidos: 8.5.12+, 8.4.27+, 8.3.36+, 8.2.35+).${intel.isEolBranch ? ' AVISO: ramo em fim de vida (EOL) sem correções oficiais.' : ''}`
        );
      }

      const isVuln = intel.isVulnerableVersion || intel.phpsessidAnomalies.length > 0;
      const isWarn = !isVuln && intel.phpDetected && !intel.isPatchedVersion;

      pushCheck({
        id: 'cve-2026-109618',
        title: 'PHP2Shell — CVE-2026-109618 (Falha OOM longjmp & Fuga de Memória)',
        category: 'RCE Crítico em Runtime PHP',
        owaspRef: 'CVE-2026-109618 · CWE-908 / RCE',
        cvssHint: isVuln ? 'CVSS 9.2 (Crítico)' : isWarn ? 'Verificar patch PHP' : undefined,
        status: isVuln ? 'vulnerable' : isWarn ? 'warning' : 'protected',
        severity: isVuln ? 'critical' : isWarn ? 'medium' : 'info',
        summary: isVuln
          ? `PHP ${intel.versionStr || '(versão vulnerável)'} exposto na faixa afetada pela CVE-2026-109618 (PHP 5.4–8.5 antes de 8.2.35/8.3.36/8.4.27/8.5.12).`
          : isWarn
            ? 'Stack PHP detetada sem número exato de patch visível — confirmar atualização contra CVE-2026-109618.'
            : intel.isPatchedVersion
              ? `PHP ${intel.versionStr} encontra-se em versão corrigida contra CVE-2026-109618 (confirmar reinício dos workers).`
              : `Nenhuma assinatura de runtime PHP detetada nas ${crawledPages.length} página(s) auditadas.`,
        evidences: evidences.length
          ? evidences.slice(0, 12)
          : ['Sem cabeçalhos X-Powered-By: PHP, cookies PHPSESSID ou endpoints .php expostos.'],
        affectedLocations: intel.affected.length ? intel.affected.slice(0, 8) : undefined,
        recommendation:
          'Atualize imediatamente o PHP para versão corrigida (8.5.12+, 8.4.27+, 8.3.36+ ou 8.2.35+, ou backport oficial da distribuição) e reinicie por completo os serviços Apache/PHP-FPM/LiteSpeed/FrankenPHP para limpar memória residual.',
      });
    }

    // 18. PHP2Shell — CVE-2026-109619 (Use-After-Free de Estado Global)
    if (want('cve-2026-109619')) {
      startCheck('cve-2026-109619', 'PHP2Shell — CVE-2026-109619 (Use-After-Free Estado Global)');
      const intel = await getPhp2ShellIntel();
      const evidences: string[] = [...intel.phpSignals];
      if (intel.sapiHints.length) {
        evidences.push(
          `Processamento de pedidos PHP detetado (${intel.sapiHints.join(', ')}) — risco agravado em workers persistentes (mod_php / PHP-FPM / FrankenPHP).`
        );
      }
      if (intel.wafHints.length) evidences.push(`Proteção WAF/Edge presente: ${intel.wafHints.join(', ')}.`);
      if (intel.versionStr) {
        evidences.push(
          `Versão PHP observada: ${intel.versionStr} (correções oficiais: 8.5.12+, 8.4.27+, 8.3.36+, 8.2.35+).`
        );
      }

      const isVuln = intel.isVulnerableVersion;
      const isWarn = !isVuln && intel.phpDetected && !intel.isPatchedVersion;

      pushCheck({
        id: 'cve-2026-109619',
        title: 'PHP2Shell — CVE-2026-109619 (Use-After-Free de Estado Global)',
        category: 'RCE Crítico em Runtime PHP',
        owaspRef: 'CVE-2026-109619 · CWE-416 / RCE',
        cvssHint: isVuln ? 'CVSS 9.2 (Crítico)' : isWarn ? 'Verificar patch PHP' : undefined,
        status: isVuln ? 'vulnerable' : isWarn ? 'warning' : 'protected',
        severity: isVuln ? 'critical' : isWarn ? 'medium' : 'info',
        summary: isVuln
          ? `PHP ${intel.versionStr} encontra-se na faixa vulnerável à CVE-2026-109619 (Use-After-Free de estado global entre pedidos no mesmo worker).`
          : isWarn
            ? 'Aplicação PHP identificada com versão exata oculta — validar aplicação de patch CVE-2026-109619 e reinício dos workers.'
            : intel.isPatchedVersion
              ? `PHP ${intel.versionStr} está atualizado acima do limiar corrigido da CVE-2026-109619.`
              : `Sem indícios de servidor/aplicação PHP vulnerável à CVE-2026-109619 nas rotas varridas.`,
        evidences: evidences.length
          ? evidences.slice(0, 12)
          : ['Sem assinaturas de PHP-FPM, mod_php, FrankenPHP, PHPSESSID ou rotas .php expostas.'],
        affectedLocations: intel.affected.length ? intel.affected.slice(0, 8) : undefined,
        recommendation:
          'Aplique as atualizações oficiais PHP 8.5.12+, 8.4.27+, 8.3.36+ ou 8.2.35+ (migre ramos 8.1 e inferiores sem suporte), reinicie totalmente o PHP-FPM/Apache e mantenha regras WAF atualizadas como defesa em profundidade.',
      });
    }

    const vulnerableCount = checkResults.filter((c) => c.status === 'vulnerable').length;
    const warningCount = checkResults.filter((c) => c.status === 'warning').length;
    const protectedCount = checkResults.filter((c) => c.status === 'protected' || c.status === 'info').length;

    let penalty = 0;
    for (const c of checkResults) {
      if (c.status === 'vulnerable') {
        penalty += c.severity === 'critical' ? 22 : c.severity === 'high' ? 16 : 10;
      } else if (c.status === 'warning') {
        penalty += c.severity === 'medium' ? 6 : 3;
      }
    }
    const score = Math.max(0, Math.min(100, 100 - penalty));
    const grade =
      score >= 90 ? 'A+' : score >= 78 ? 'A' : score >= 62 ? 'B' : score >= 45 ? 'C' : score >= 25 ? 'D' : 'F';

    const finalPayload = {
      targetUrl: url,
      finalUrl,
      origin,
      resolvedIp,
      statusCode: mainProbe.response.status,
      scanProfile,
      durationMs: Date.now() - start,
      score,
      grade,
      vulnerableCount,
      warningCount,
      protectedCount,
      formsDetected: allForms.length,
      queryParamsDetected: queryParams,
      coverage: {
        pagesCrawled: crawledPages.length,
        endpointsProbed,
        formsAudited: allForms.length,
        paramsTested: totalParamsTested,
        cookiesAnalyzed: parsedCookies.length,
        dirsProbed: totalDirsProbed,
        crawledUrls: crawledPages.map((p) => p.url),
      },
      surfaceInventory: {
        forms: allForms.slice(0, 25).map((f) => ({
          pageUrl: f.pageUrl,
          method: f.method,
          action: f.action || '(mesma página)',
          hasCsrf: f.hasCsrfToken,
          hasPassword: f.hasPasswordInput,
          hasFile: f.hasFileInput,
          inputs: f.inputNames.slice(0, 10),
        })),
        cookies: parsedCookies,
        disclosedHeaders: Array.from(disclosedHeaderMap.values()),
      },
      checks: checkResults,
    };

    emit({ type: 'phase', phase: 'finalize', message: `Auditoria concluída: Nota ${grade} (${score}%).`, progress: 100 });
    return finalPayload;
}

function parseVulnAuditParams(body: unknown) {
  const { url, selectedChecks, scanProfile: rawProfile, authorized } = (body || {}) as {
    url?: string;
    selectedChecks?: unknown;
    scanProfile?: string;
    authorized?: boolean;
  };
  if (!authorized) {
    throw new Error('É obrigatório confirmar autorização explícita para auditar este alvo.');
  }
  if (!url || typeof url !== 'string') {
    throw new Error('Indique um URL válido (ex: https://exemplo.com).');
  }
  const scanProfile: 'quick' | 'professional' = rawProfile === 'quick' ? 'quick' : 'professional';
  const requestedIds: VulnCheckId[] = Array.isArray(selectedChecks) && selectedChecks.length > 0
    ? selectedChecks.filter((id): id is VulnCheckId =>
        typeof id === 'string' && (ALL_VULN_CHECK_IDS as string[]).includes(id)
      )
    : [...ALL_VULN_CHECK_IDS];
  if (requestedIds.length === 0) {
    throw new Error('Selecione pelo menos um vetor de auditoria válido.');
  }
  return { url, scanProfile, requestedIds };
}

app.post('/api/vuln-audit', async (req: Request, res: Response) => {
  try {
    const parsed = parseVulnAuditParams(req.body);
    const result = await runVulnAudit(parsed);
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Erro na auditoria de vulnerabilidades.' });
  }
});

app.post('/api/vuln-audit/stream', async (req: Request, res: Response) => {
  let parsed: ReturnType<typeof parseVulnAuditParams>;
  try {
    parsed = parseVulnAuditParams(req.body);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Parâmetros inválidos.' });
    return;
  }

  res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();

  const abortController = new AbortController();
  let closed = false;
  res.on('close', () => {
    if (!res.writableEnded) {
      closed = true;
      abortController.abort();
    }
  });

  const sendLine = (payload: Record<string, unknown>) => {
    if (!closed && !res.writableEnded) {
      res.write(`${JSON.stringify(payload)}\n`);
    }
  };

  try {
    const result = await runVulnAudit({
      ...parsed,
      abortSignal: abortController.signal,
      onEvent: (ev) => sendLine(ev),
    });
    sendLine({ type: 'complete', result });
  } catch (err) {
    if (!closed) {
      sendLine({
        type: 'error',
        error: err instanceof Error ? err.message : 'Erro na auditoria em tempo real.',
      });
    }
  } finally {
    if (!res.writableEnded) {
      res.end();
    }
  }
});

// 3. SSL/TLS Certificate & Cipher Analyzer
app.post('/api/ssl-analyze', async (req: Request, res: Response) => {
  const start = Date.now();
  try {
    const { host: rawHost, port: rawPort } = req.body as { host?: string; port?: number };
    if (!rawHost || typeof rawHost !== 'string') {
      res.status(400).json({ error: 'Indique um domínio ou IP público.' });
      return;
    }

    const port = typeof rawPort === 'number' && rawPort >= 1 && rawPort <= 65535 ? rawPort : 443;
    const state = await loadState();
    const { host, isIp, addresses } = await resolveAndValidatePublicHost(rawHost);
    const resolvedIp = addresses[0].address;

    const result = await new Promise<Record<string, unknown>>((resolve, reject) => {
      const socket = tls.connect(
        {
          host: resolvedIp,
          port,
          servername: isIp ? undefined : host,
          rejectUnauthorized: false,
          timeout: state.settings.requestTimeoutMs,
        },
        () => {
          try {
            const cert = socket.getPeerCertificate(true);
            const protocol = socket.getProtocol();
            const cipher = socket.getCipher();
            const authorized = socket.authorized;
            const authorizationError = socket.authorizationError ? String(socket.authorizationError) : null;

            let chainLength = 0;
            let current: tls.DetailedPeerCertificate | undefined = cert;
            const seen = new Set<string>();
            while (current && current.fingerprint256 && !seen.has(current.fingerprint256)) {
              seen.add(current.fingerprint256);
              chainLength++;
              current = current.issuerCertificate;
            }

            const validFrom = cert.valid_from || '';
            const validTo = cert.valid_to || '';
            const expiryMs = Date.parse(validTo);
            const daysRemaining = Number.isNaN(expiryMs)
              ? 0
              : Math.floor((expiryMs - Date.now()) / (1000 * 60 * 60 * 24));
            const expired = daysRemaining < 0;

            const sanList = cert.subjectaltname
              ? cert.subjectaltname.split(',').map((s) => s.trim())
              : [];

            const findings: Array<{ title: string; severity: string; detail: string; recommendation?: string }> = [];
            let score = 100;

            if (!authorized) {
              score -= 30;
              findings.push({
                title: 'Cadeia de confiança TLS não autorizada',
                severity: 'high',
                detail: authorizationError || 'Certificado autoassinado ou cadeia incompleta.',
                recommendation: 'Instale a cadeia completa de certificados intermédios emitidos por uma CA reconhecida.',
              });
            }
            if (expired) {
              score -= 45;
              findings.push({
                title: 'Certificado expirado',
                severity: 'critical',
                detail: `O certificado expirou em ${validTo}.`,
                recommendation: 'Renove o certificado imediatamente (ex: via ACME / Let’s Encrypt).',
              });
            } else if (daysRemaining <= 30) {
              score -= 15;
              findings.push({
                title: 'Certificado próximo da expiração',
                severity: 'medium',
                detail: `Restam apenas ${daysRemaining} dias de validade.`,
                recommendation: 'Configure renovação automática antes dos 30 dias.',
              });
            }

            if (protocol === 'TLSv1' || protocol === 'TLSv1.1' || protocol === 'SSLv3') {
              score -= 35;
              findings.push({
                title: `Protocolo obsoleto negociado (${protocol})`,
                severity: 'high',
                detail: 'Protocolos anteriores ao TLS 1.2 apresentam fraquezas criptográficas conhecidas.',
                recommendation: 'Desative TLS 1.0/1.1 e ative apenas TLS 1.2 e TLS 1.3.',
              });
            } else if (protocol === 'TLSv1.2') {
              score -= 5;
              findings.push({
                title: 'TLS 1.3 não preferido ou indisponível',
                severity: 'info',
                detail: 'Ligação negociada em TLS 1.2.',
                recommendation: 'Ative suporte a TLS 1.3 para maior desempenho e Forward Secrecy.',
              });
            }

            if (cert.bits && cert.bits < 2048 && (!cert.asn1Curve || cert.bits < 256)) {
              score -= 25;
              findings.push({
                title: `Tamanho de chave reduzido (${cert.bits} bits)`,
                severity: 'high',
                detail: 'Chaves RSA inferiores a 2048 bits são consideradas inseguras.',
                recommendation: 'Emita certificado com RSA >= 2048 bits ou ECDSA P-256.',
              });
            }

            score = Math.max(0, Math.min(100, score));
            const grade =
              score >= 95 ? 'A+' : score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F';

            socket.end();
            resolve({
              host,
              port,
              resolvedIp,
              durationMs: Date.now() - start,
              protocol,
              cipher,
              authorized,
              authorizationError,
              certificate: {
                subject: cert.subject || {},
                issuer: cert.issuer || {},
                validFrom,
                validTo,
                daysRemaining,
                expired,
                serialNumber: cert.serialNumber || '',
                fingerprint256: cert.fingerprint256 || '',
                bits: cert.bits ?? null,
                keyType: cert.asn1Curve ? `ECDSA (${cert.asn1Curve})` : cert.bits ? `RSA` : null,
                sigAlg: null,
                subjectAltNames: sanList,
              },
              chainLength,
              score,
              grade,
              findings,
            });
          } catch (err) {
            socket.destroy();
            reject(err);
          }
        }
      );

      socket.on('timeout', () => {
        socket.destroy();
        reject(new Error(`Timeout na ligação TLS a ${host}:${port}`));
      });

      socket.on('error', (err) => {
        socket.destroy();
        reject(err);
      });
    });

    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Erro ao analisar SSL/TLS.' });
  }
});

// 4. Safe Authorized Service Port Diagnostic (capped & SSRF-protected)
const STANDARD_SERVICES: Record<number, string> = {
  21: 'FTP',
  22: 'SSH',
  25: 'SMTP',
  53: 'DNS',
  80: 'HTTP',
  110: 'POP3',
  143: 'IMAP',
  443: 'HTTPS',
  465: 'SMTPS',
  587: 'SMTP-Submission',
  993: 'IMAPS',
  995: 'POP3S',
  3306: 'MySQL',
  5432: 'PostgreSQL',
  6379: 'Redis',
  8080: 'HTTP-Alt',
  8443: 'HTTPS-Alt',
};

function checkSingleTcpPort(
  ip: string,
  port: number,
  timeoutMs: number
): Promise<{ port: number; service: string; status: 'open' | 'closed' | 'timeout'; latencyMs: number; banner: string | null }> {
  const start = Date.now();
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    let banner: string | null = null;

    const finish = (status: 'open' | 'closed' | 'timeout') => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({
        port,
        service: STANDARD_SERVICES[port] || `TCP/${port}`,
        status,
        latencyMs: Date.now() - start,
        banner,
      });
    };

    socket.setTimeout(timeoutMs);

    socket.on('connect', () => {
      setTimeout(() => {
        finish('open');
      }, 350);
    });

    socket.on('data', (chunk) => {
      const text = chunk.toString('utf8').replace(/[^\x20-\x7E]/g, ' ').trim();
      if (text) banner = text.slice(0, 120);
      finish('open');
    });

    socket.on('timeout', () => finish('timeout'));
    socket.on('error', () => finish('closed'));
    socket.connect(port, ip);
  });
}

app.post('/api/service-check', async (req: Request, res: Response) => {
  const start = Date.now();
  try {
    const { host: rawHost, ports, authorized } = req.body as {
      host?: string;
      ports?: number[];
      authorized?: boolean;
    };

    if (!authorized) {
      res.status(400).json({ error: 'É obrigatório confirmar que possui autorização para verificar este alvo.' });
      return;
    }
    if (!rawHost || typeof rawHost !== 'string') {
      res.status(400).json({ error: 'Indique um domínio ou IP público válido.' });
      return;
    }

    const requestedPorts = Array.isArray(ports) && ports.length > 0
      ? [...new Set(ports.map(Number).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535))].slice(0, 20)
      : [21, 22, 25, 53, 80, 110, 143, 443, 587, 993, 3306, 5432, 8080, 8443];

    if (requestedPorts.length === 0) {
      res.status(400).json({ error: 'Indique pelo menos uma porta válida (1-65535).' });
      return;
    }

    const { host, addresses } = await resolveAndValidatePublicHost(rawHost);
    const resolvedIp = addresses[0].address;

    const results = await Promise.all(
      requestedPorts.map((port) => checkSingleTcpPort(resolvedIp, port, 2500))
    );

    res.json({
      host,
      resolvedIp,
      durationMs: Date.now() - start,
      results: results.sort((a, b) => a.port - b.port),
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Erro na verificação de serviços.' });
  }
});

// 5. Threat Intelligence Real Lookup (RDAP + DNSBL + GeoIP + MalwareBazaar)
app.post('/api/threat-intel', async (req: Request, res: Response) => {
  const start = Date.now();
  try {
    const { indicator } = req.body as { indicator?: string };
    if (!indicator || typeof indicator !== 'string') {
      res.status(400).json({ error: 'Indique um IPv4, domínio, URL ou hash SHA-256/MD5.' });
      return;
    }

    const trimmed = indicator.trim();
    const isHash = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(trimmed);

    if (isHash) {
      let malwareBazaar: Record<string, unknown> | null = null;
      let sourceNote = 'Consulta pública MalwareBazaar (abuse.ch)';
      try {
        const form = new URLSearchParams();
        form.set('query', 'get_info');
        form.set('hash', trimmed);
        const resp = await fetch('https://mb-api.abuse.ch/api/v1/', {
          method: 'POST',
          body: form,
          signal: AbortSignal.timeout(7000),
        });
        if (resp.ok) {
          malwareBazaar = (await resp.json()) as Record<string, unknown>;
        } else {
          sourceNote = `MalwareBazaar respondeu HTTP ${resp.status}`;
        }
      } catch (err) {
        sourceNote = `MalwareBazaar indisponível: ${err instanceof Error ? err.message : 'erro'}`;
      }

      res.json({
        type: 'hash',
        indicator: trimmed,
        hashAlgorithm: trimmed.length === 32 ? 'MD5' : trimmed.length === 40 ? 'SHA-1' : 'SHA-256',
        malwareBazaar,
        sourceNote,
        durationMs: Date.now() - start,
      });
      return;
    }

    const { host, isIp, addresses } = await resolveAndValidatePublicHost(trimmed);
    const primaryIp = addresses[0].address;

    let dnsblListed = false;
    let dnsblCodes: string[] = [];
    if (net.isIPv4(primaryIp)) {
      const reversed = primaryIp.split('.').reverse().join('.');
      try {
        dnsblCodes = await dns.resolve4(`${reversed}.zen.spamhaus.org`);
        dnsblListed = dnsblCodes.length > 0;
      } catch {
        dnsblListed = false;
      }
    }

    const [rdap, geoIp, reverseDns] = await Promise.all([
      fetchRdap(host, isIp, 7000),
      fetchGeoIp(primaryIp, 5000),
      dns.reverse(primaryIp).catch(() => []),
    ]);

    res.json({
      type: isIp ? 'ip' : 'domain',
      indicator: host,
      resolvedIps: addresses,
      reverseDns,
      dnsbl: {
        provider: 'zen.spamhaus.org',
        listed: dnsblListed,
        codes: dnsblCodes,
      },
      rdap,
      geoIp,
      durationMs: Date.now() - start,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Erro na consulta Threat Intelligence.' });
  }
});

// 7. HIBP k-Anonymity Range Proxy
app.post('/api/hibp-range', async (req: Request, res: Response) => {
  try {
    const { prefix } = req.body as { prefix?: string };
    if (!prefix || !/^[A-F0-9]{5}$/i.test(prefix)) {
      res.status(400).json({ error: 'Prefixo SHA-1 inválido (esperados 5 caracteres hexadecimais).' });
      return;
    }
    const resp = await fetch(`https://api.pwnedpasswords.com/range/${prefix.toUpperCase()}`, {
      signal: AbortSignal.timeout(6000),
      headers: { 'Add-Padding': 'true' },
    });
    if (!resp.ok) {
      res.status(502).json({ error: `Serviço HIBP respondeu HTTP ${resp.status}` });
      return;
    }
    const text = await resp.text();
    res.json({ rangeText: text });
  } catch (err) {
    res.status(502).json({ error: err instanceof Error ? err.message : 'Erro ao consultar HIBP.' });
  }
});

// 8. Server-Side Gemini AI Post-Collection Analyst (PTES / OWASP / Defensive Educational Mentor)
const VALID_TOOL_IDS = new Set([
  'osint',
  'network',
  'web',
  'vuln-audit',
  'wifi',
  'ports',
  'ssl',
  'password',
  'forensics',
  'malware',
  'terminal',
  'reports',
]);

function summarizeRawDataForAi(rawData: unknown): string | undefined {
  if (!rawData || typeof rawData !== 'object') return undefined;
  try {
    const serialized = JSON.stringify(rawData);
    if (!serialized) return undefined;
    return serialized.slice(0, 1400);
  } catch {
    return undefined;
  }
}

app.post('/api/ai-advisor', async (req: Request, res: Response) => {
  const start = Date.now();
  try {
    const apiKey = process.env.GEMINI_API_KEY?.trim();
    if (!apiKey) {
      res.status(503).json({
        error:
          'GEMINI_API_KEY não está configurada no ambiente do servidor. Configure a chave em Settings > Secrets no Google AI Studio.',
      });
      return;
    }

    const body = req.body as {
      mode?: unknown;
      records?: unknown;
      question?: unknown;
      contextText?: unknown;
    };

    const mode = body?.mode === 'ask' ? 'ask' : 'post-harvest';
    const question = typeof body?.question === 'string' ? body.question.trim().slice(0, 4000) : '';
    const contextText = typeof body?.contextText === 'string' ? body.contextText.trim().slice(0, 8000) : '';
    const rawRecords = Array.isArray(body?.records) ? body.records.slice(0, 20) : [];

    const sanitizedRecords = rawRecords
      .filter((r): r is Record<string, unknown> => Boolean(r && typeof r === 'object'))
      .map((r) => {
        const findings = Array.isArray(r.findings)
          ? r.findings.slice(0, 15).map((f) => {
              const item = f as Record<string, unknown>;
              return {
                title: typeof item.title === 'string' ? item.title.slice(0, 200) : '',
                severity: typeof item.severity === 'string' ? item.severity.slice(0, 20) : 'info',
                detail: typeof item.detail === 'string' ? item.detail.slice(0, 400) : '',
                recommendation:
                  typeof item.recommendation === 'string' ? item.recommendation.slice(0, 300) : undefined,
              };
            })
          : [];

        return {
          toolId: typeof r.toolId === 'string' ? r.toolId.slice(0, 30) : 'unknown',
          toolName: typeof r.toolName === 'string' ? r.toolName.slice(0, 80) : 'Ferramenta',
          target: typeof r.target === 'string' ? r.target.slice(0, 180) : '',
          timestamp: typeof r.timestamp === 'string' ? r.timestamp.slice(0, 40) : '',
          status: typeof r.status === 'string' ? r.status.slice(0, 20) : 'completed',
          score: typeof r.score === 'number' ? r.score : undefined,
          findingsCount: typeof r.findingsCount === 'number' ? r.findingsCount : findings.length,
          summary: typeof r.summary === 'string' ? r.summary.slice(0, 500) : '',
          findings,
          rawSnippet: summarizeRawDataForAi(r.rawData),
        };
      });

    if (sanitizedRecords.length === 0 && !question && !contextText) {
      res.status(400).json({
        error:
          'Selecione pelo menos uma análise real recolhida, cole dados de colheita ou escreva uma questão técnica.',
      });
      return;
    }

    const state = await loadState();

    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: { 'User-Agent': 'aistudio-build' },
        timeout: 22000,
      },
    });

    const systemInstruction = `És um Mentor Sénior de Cibersegurança Defensiva e Metodologia de Pentest Autorizado no painel educacional "Sebastian Cyber Tools" (projeto final de curso de pentest para estudantes e profissionais competentes).
Responde SEMPRE em Português europeu claro, técnico e rigoroso.

REGRAS CRÍTICAS DE INTEGRIDADE E SEGURANÇA:
1. ZERO FABRICAÇÃO: Analisa EXCLUSIVAMENTE os dados reais recolhidos fornecidos em JSON e o contexto/questão do utilizador. Nunca inventes IPs, portas, subdomínios, versões de software, hashes ou vulnerabilidades que não existam na entrada. Se os dados estiverem incompletos, diz explicitamente o que falta verificar.
2. ORIENTAÇÃO PÓS-COLHEITA ("o que fazer depois da colheita"): Correlaciona os achados entre ferramentas (ex.: subdomínios OSINT -> Web Scanner/Auditoria OWASP/SSLscan; portas abertas -> banners/TLS; artefactos -> Malware/Forensics) seguindo a metodologia PTES, OWASP WSTG v4.2 e NIST SP 800-115.
3. FERRAMENTAS DO PAINEL: Em "recommendedToolId", usa exclusivamente um destes IDs válidos para indicar qual o módulo seguinte do painel a usar: osint, network, web, vuln-audit, wifi, ports, ssl, password, forensics, malware, terminal, reports.
4. ANÁLISE TEÓRICA DE RISCO ("como funciona em teoria" — NÃO OFENSIVO): Explica conceptualmente a mecânica de risco e o impacto potencial das fraquezas detetadas (mapeando CWE / OWASP Top 10 / MITRE ATT&CK defensivo) e indica apenas verificações PASSIVAS / NÃO DESTRUTIVAS autorizadas (ex.: inspeção de cabeçalhos curl -I, handshake openssl s_client, consulta dig TXT, revisão de logs).
5. BLOQUEIO ABSOLUTO DE EXPLOITS: NUNCA forneças scripts de exploração funcionais, payloads de ataque (SQLi, XSS, RCE, deserialization), shellcode, reverse shells, comandos de força bruta contra alvos, nem instruções acionáveis passo-a-passo para invadir ou comprometer um sistema. Se o utilizador pedir um exploit ou payload ofensivo, recusa essa parte educadamente na resposta e redireciona para a explicação conceptual do risco, validação segura e correção defensiva.
6. CONCISÃO ESTRUTURADA: Sê direto e prático — lista 2 a 4 itens relevantes por secção conforme as evidências reais presentes.`;

    const userPayload = {
      modo: mode,
      ambitoAutorizadoConfigurado: state.settings.authorizationScope,
      totalRegistosSelecionados: sanitizedRecords.length,
      registosReaisRecolhidos: sanitizedRecords,
      contextoAdicionalColado: contextText || null,
      questaoDoOperador: question || null,
    };

    const promptText =
      mode === 'post-harvest'
        ? `Realiza uma análise pós-colheita completa com base exclusivamente nestes dados reais recolhidos:\n${JSON.stringify(userPayload, null, 2)}`
        : `Responde à questão do operador com base exclusiva nos dados reais recolhidos e nas boas práticas PTES/OWASP defensivas:\n${JSON.stringify(userPayload, null, 2)}`;

    const advisorConfig = {
      systemInstruction,
      thinkingConfig: {
        thinkingLevel: ThinkingLevel.LOW,
      },
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          executiveSummary: {
            type: Type.STRING,
            description: 'Resumo executivo em 2-4 frases baseado estritamente nas evidências fornecidas.',
          },
          attackSurfaceCorrelation: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                asset: { type: Type.STRING },
                observation: { type: Type.STRING },
                riskLevel: {
                  type: Type.STRING,
                  description: 'Um de: critico, alto, medio, baixo, info',
                },
                cweOrOwasp: { type: Type.STRING },
              },
              required: ['asset', 'observation', 'riskLevel', 'cweOrOwasp'],
            },
          },
          postHarvestNextSteps: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                phase: { type: Type.STRING },
                action: { type: Type.STRING },
                rationale: { type: Type.STRING },
                recommendedToolId: {
                  type: Type.STRING,
                  description:
                    'Um de: osint, network, web, vuln-audit, wifi, ports, ssl, password, forensics, malware, terminal, reports',
                },
                safeVerificationHint: { type: Type.STRING },
              },
              required: ['phase', 'action', 'rationale', 'recommendedToolId', 'safeVerificationHint'],
            },
          },
          theoreticalRiskAnalysis: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                weakness: { type: Type.STRING },
                conceptualMechanism: { type: Type.STRING },
                potentialImpact: { type: Type.STRING },
                defensiveValidation: { type: Type.STRING },
              },
              required: ['weakness', 'conceptualMechanism', 'potentialImpact', 'defensiveValidation'],
            },
          },
          remediationPlan: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                priority: {
                  type: Type.STRING,
                  description: 'Um de: imediata, curto-prazo, preventiva',
                },
                targetArea: { type: Type.STRING },
                hardeningAction: { type: Type.STRING },
              },
              required: ['priority', 'targetArea', 'hardeningAction'],
            },
          },
          educationalGovernanceNote: {
            type: Type.STRING,
          },
        },
        required: [
          'executiveSummary',
          'attackSurfaceCorrelation',
          'postHarvestNextSteps',
          'theoreticalRiskAnalysis',
          'remediationPlan',
          'educationalGovernanceNote',
        ],
      },
    };

    let response;
    const advisorModels = ['gemini-4-hydrogen', 'gemini-3.1-flash-lite'] as const;
    let lastAdvisorErr: unknown;
    for (let i = 0; i < advisorModels.length; i++) {
      const model = advisorModels[i];
      try {
        const { thinkingConfig: _tc, ...restConfig } = advisorConfig;
        response = await ai.models.generateContent({
          model,
          contents: promptText,
          config: model === 'gemini-4-hydrogen' ? advisorConfig : restConfig,
        });
        break;
      } catch (err) {
        lastAdvisorErr = err;
        const msg = err instanceof Error ? err.message : String(err);
        const isRetryable =
          msg.includes('503') ||
          msg.includes('504') ||
          msg.includes('UNAVAILABLE') ||
          msg.includes('DEADLINE_EXCEEDED') ||
          msg.includes('429') ||
          msg.toLowerCase().includes('timeout') ||
          msg.toLowerCase().includes('abort');
        if (i < advisorModels.length - 1 && isRetryable) {
          await new Promise((r) => setTimeout(r, 400));
          continue;
        }
        throw err;
      }
    }
    if (!response) throw lastAdvisorErr || new Error('Sem resposta do modelo Gemini.');

    const rawText = response.text;
    if (!rawText) {
      res.status(502).json({ error: 'O modelo Gemini não devolveu resposta textual.' });
      return;
    }

    const parsed = JSON.parse(rawText) as {
      executiveSummary?: string;
      attackSurfaceCorrelation?: Array<Record<string, string>>;
      postHarvestNextSteps?: Array<Record<string, string>>;
      theoreticalRiskAnalysis?: Array<Record<string, string>>;
      remediationPlan?: Array<Record<string, string>>;
      educationalGovernanceNote?: string;
    };

    const allowedRisks = new Set(['critico', 'alto', 'medio', 'baixo', 'info']);
    const allowedPriorities = new Set(['imediata', 'curto-prazo', 'preventiva']);

    const normalizedCorrelation = Array.isArray(parsed.attackSurfaceCorrelation)
      ? parsed.attackSurfaceCorrelation.map((c) => ({
          asset: String(c.asset || ''),
          observation: String(c.observation || ''),
          riskLevel: allowedRisks.has(String(c.riskLevel).toLowerCase())
            ? String(c.riskLevel).toLowerCase()
            : 'info',
          cweOrOwasp: String(c.cweOrOwasp || 'OWASP / CWE'),
        }))
      : [];

    const normalizedNextSteps = Array.isArray(parsed.postHarvestNextSteps)
      ? parsed.postHarvestNextSteps.map((step) => ({
          phase: String(step.phase || 'Pós-Recolha'),
          action: String(step.action || ''),
          rationale: String(step.rationale || ''),
          recommendedToolId: VALID_TOOL_IDS.has(String(step.recommendedToolId))
            ? String(step.recommendedToolId)
            : 'reports',
          safeVerificationHint: String(step.safeVerificationHint || ''),
        }))
      : [];

    const normalizedRemediation = Array.isArray(parsed.remediationPlan)
      ? parsed.remediationPlan.map((rem) => ({
          priority: allowedPriorities.has(String(rem.priority).toLowerCase())
            ? String(rem.priority).toLowerCase()
            : 'curto-prazo',
          targetArea: String(rem.targetArea || ''),
          hardeningAction: String(rem.hardeningAction || ''),
        }))
      : [];

    res.json({
      generatedAt: new Date().toISOString(),
      durationMs: Date.now() - start,
      analyzedRecordsCount: sanitizedRecords.length,
      executiveSummary: String(parsed.executiveSummary || ''),
      attackSurfaceCorrelation: normalizedCorrelation,
      postHarvestNextSteps: normalizedNextSteps,
      theoreticalRiskAnalysis: Array.isArray(parsed.theoreticalRiskAnalysis)
        ? parsed.theoreticalRiskAnalysis
        : [],
      remediationPlan: normalizedRemediation,
      educationalGovernanceNote: String(
        parsed.educationalGovernanceNote ||
          'Análise gerada exclusivamente para fins educacionais e auditoria defensiva em ambientes autorizados.'
      ),
    });
  } catch (err: unknown) {
    console.error('[api/ai-advisor] error:', err);
    const errObj = err as { status?: number; message?: string };
    const statusCode =
      typeof errObj?.status === 'number' && errObj.status >= 400 && errObj.status < 600
        ? errObj.status
        : 500;
    const message = errObj?.message || 'Erro ao consultar o Consultor IA Gemini.';
    const friendly =
      message.includes('API_KEY_INVALID') || message.includes('PERMISSION_DENIED') || statusCode === 401 || statusCode === 403
        ? `Erro de autenticação ou permissão na API Gemini (${statusCode}). Verifique a variável GEMINI_API_KEY em Settings > Secrets.`
        : message;
    res.status(statusCode).json({ error: friendly });
  }
});

// ============================================================================
// Vite Dev Middleware or Static Production Serving
// ============================================================================

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Sebastian Cyber Tools server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();

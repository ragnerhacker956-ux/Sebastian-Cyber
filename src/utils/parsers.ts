// Real parsers for Nmap XML/Text, Wi-Fi captures, Phishing EML/URLs, Logs, and Password Auditing

export interface ParsedHost {
  ip: string;
  hostname: string | null;
  mac: string | null;
  vendor: string | null;
  os: string | null;
  state: string;
  ports: Array<{
    port: number;
    protocol: string;
    state: string;
    service: string;
    product: string | null;
  }>;
}

export function parseNetworkCapture(raw: string): {
  sourceFormat: 'nmap-xml' | 'nmap-text' | 'ss-netstat' | 'arp' | 'unknown';
  hosts: ParsedHost[];
} {
  const trimmed = raw.trim();
  if (!trimmed) return { sourceFormat: 'unknown', hosts: [] };

  // 1. Nmap XML (-oX)
  if (trimmed.startsWith('<?xml') || trimmed.includes('<nmaprun')) {
    const parser = new DOMParser();
    const doc = parser.parseFromString(trimmed, 'application/xml');
    const hostEls = Array.from(doc.querySelectorAll('host'));
    const hosts: ParsedHost[] = hostEls.map((h) => {
      const statusEl = h.querySelector('status');
      const addrEls = Array.from(h.querySelectorAll('address'));
      const ipEl = addrEls.find((a) => a.getAttribute('addrtype') === 'ipv4' || a.getAttribute('addrtype') === 'ipv6');
      const macEl = addrEls.find((a) => a.getAttribute('addrtype') === 'mac');
      const hostNameEl = h.querySelector('hostnames > hostname');
      const osMatchEl = h.querySelector('os > osmatch');
      const portEls = Array.from(h.querySelectorAll('ports > port'));

      return {
        ip: ipEl?.getAttribute('addr') || 'Desconhecido',
        hostname: hostNameEl?.getAttribute('name') || null,
        mac: macEl?.getAttribute('addr') || null,
        vendor: macEl?.getAttribute('vendor') || null,
        os: osMatchEl?.getAttribute('name') || null,
        state: statusEl?.getAttribute('state') || 'up',
        ports: portEls.map((p) => {
          const st = p.querySelector('state');
          const svc = p.querySelector('service');
          const prod = [svc?.getAttribute('product'), svc?.getAttribute('version')].filter(Boolean).join(' ').trim();
          return {
            port: Number(p.getAttribute('portid') || 0),
            protocol: p.getAttribute('protocol') || 'tcp',
            state: st?.getAttribute('state') || 'unknown',
            service: svc?.getAttribute('name') || 'unknown',
            product: prod || null,
          };
        }),
      };
    });
    return { sourceFormat: 'nmap-xml', hosts };
  }

  // 2. Nmap Normal Text Output
  if (trimmed.includes('Nmap scan report for')) {
    const blocks = trimmed.split(/Nmap scan report for /g).slice(1);
    const hosts: ParsedHost[] = blocks.map((blk) => {
      const lines = blk.split(/\r?\n/);
      const first = lines[0] || '';
      const parenMatch = first.match(/^([^\s]+)\s+\(([^)]+)\)/);
      const ip = parenMatch ? parenMatch[2] : first.trim();
      const hostname = parenMatch ? parenMatch[1] : null;
      let mac: string | null = null;
      let vendor: string | null = null;
      let os: string | null = null;
      const ports: ParsedHost['ports'] = [];

      for (const line of lines) {
        const portMatch = line.match(/^(\d+)\/(tcp|udp)\s+(\S+)\s+(\S+)(?:\s+(.*))?$/);
        if (portMatch) {
          ports.push({
            port: Number(portMatch[1]),
            protocol: portMatch[2],
            state: portMatch[3],
            service: portMatch[4],
            product: portMatch[5]?.trim() || null,
          });
        }
        const macMatch = line.match(/MAC Address:\s+([0-9A-Fa-f:]{17})\s*(?:\(([^)]+)\))?/);
        if (macMatch) {
          mac = macMatch[1];
          vendor = macMatch[2] || null;
        }
        const osMatch = line.match(/(?:OS details|Running):\s+(.+)$/);
        if (osMatch) os = osMatch[1].trim();
      }
      return { ip, hostname, mac, vendor, os, state: 'up', ports };
    });
    return { sourceFormat: 'nmap-text', hosts };
  }

  // 3. ss -tulnp / netstat -tulnp
  if (/^(?:Netid|Proto)\s+State|LISTEN/m.test(trimmed)) {
    const lines = trimmed.split(/\r?\n/);
    const portList: ParsedHost['ports'] = [];
    for (const line of lines) {
      const m = line.match(/^(tcp|udp|tcp6|udp6)\s+\S+\s+\d+\s+\d+\s+\S+:(\d+)\s+/i);
      if (m) {
        const procMatch = line.match(/users:\(\("([^"]+)"/);
        portList.push({
          port: Number(m[2]),
          protocol: m[1].toLowerCase().replace('6', ''),
          state: line.includes('LISTEN') ? 'open' : 'active',
          service: procMatch ? procMatch[1] : 'local-socket',
          product: procMatch ? `processo: ${procMatch[1]}` : null,
        });
      }
    }
    if (portList.length > 0) {
      return {
        sourceFormat: 'ss-netstat',
        hosts: [{ ip: 'Localhost (ss/netstat)', hostname: 'local', mac: null, vendor: null, os: null, state: 'up', ports: portList }],
      };
    }
  }

  // 4. arp -a
  const arpHosts: ParsedHost[] = [];
  for (const line of trimmed.split(/\r?\n/)) {
    const m = line.match(/(\d{1,3}(?:\.\d{1,3}){3})\)?\s+(?:at\s+)?([0-9a-fA-F:-]{17})/);
    if (m) {
      arpHosts.push({
        ip: m[1],
        hostname: null,
        mac: m[2].replace(/-/g, ':').toUpperCase(),
        vendor: null,
        os: null,
        state: 'up',
        ports: [],
      });
    }
  }
  if (arpHosts.length > 0) {
    return { sourceFormat: 'arp', hosts: arpHosts };
  }

  return { sourceFormat: 'unknown', hosts: [] };
}

// ============================================================================
// Wi-Fi Survey Parser (nmcli / netsh wlan / airport -s / WiGLE CSV)
// ============================================================================

export interface WifiAccessPoint {
  ssid: string;
  bssid: string;
  channel: number;
  band: '2.4 GHz' | '5 GHz' | '6 GHz' | 'Desconhecida';
  signalPercent: number;
  security: string;
  risk: 'critical' | 'high' | 'medium' | 'low';
  riskNote: string;
}

function classifyWifiSecurity(secRaw: string): { risk: WifiAccessPoint['risk']; note: string } {
  const s = secRaw.toUpperCase();
  if (!s || s === '--' || s.includes('OPEN') || s.includes('ABERTA') || s === 'NONE') {
    return { risk: 'critical', note: 'Rede aberta sem cifragem — tráfego exposto.' };
  }
  if (s.includes('WEP')) {
    return { risk: 'critical', note: 'WEP é obsoleto e quebrável em minutos.' };
  }
  if (s.includes('TKIP') || (s.includes('WPA') && !s.includes('WPA2') && !s.includes('WPA3'))) {
    return { risk: 'high', note: 'WPA1/TKIP possui falhas criptográficas conhecidas.' };
  }
  if (s.includes('WPA3')) {
    return { risk: 'low', note: 'WPA3 (SAE) — norma atual recomendada.' };
  }
  if (s.includes('WPA2')) {
    return { risk: 'low', note: 'WPA2 (AES/CCMP) — seguro com palavra-passe forte.' };
  }
  return { risk: 'medium', note: `Modo de segurança: ${secRaw}` };
}

function bandFromChannel(ch: number): WifiAccessPoint['band'] {
  if (ch >= 1 && ch <= 14) return '2.4 GHz';
  if (ch >= 32 && ch <= 177) return '5 GHz';
  return 'Desconhecida';
}

export function parseWifiOutput(raw: string): { format: string; networks: WifiAccessPoint[] } {
  const lines = raw.trim().split(/\r?\n/);
  const networks: WifiAccessPoint[] = [];

  // Format 1: Windows netsh wlan show networks mode=bssid
  if (raw.includes('SSID') && raw.includes('BSSID')) {
    let currentSsid = '(Oculto)';
    let currentAuth = 'Desconhecida';
    let currentEnc = '';
    let currentBssid = '';
    let currentSignal = 0;
    let currentChannel = 0;

    const flush = () => {
      if (currentBssid) {
        const sec = `${currentAuth} ${currentEnc}`.trim();
        const { risk, note } = classifyWifiSecurity(sec);
        networks.push({
          ssid: currentSsid || '(Oculto)',
          bssid: currentBssid,
          channel: currentChannel,
          band: bandFromChannel(currentChannel),
          signalPercent: currentSignal,
          security: sec,
          risk,
          riskNote: note,
        });
        currentBssid = '';
      }
    };

    for (const line of lines) {
      const ssidMatch = line.match(/^\s*SSID\s+\d+\s*:\s*(.*)$/i);
      if (ssidMatch) {
        flush();
        currentSsid = ssidMatch[1].trim() || '(Oculto)';
        continue;
      }
      const authMatch = line.match(/^\s*(?:Authentication|Autentica[çc][ãa]o)\s*:\s*(.+)$/i);
      if (authMatch) {
        currentAuth = authMatch[1].trim();
        continue;
      }
      const encMatch = line.match(/^\s*(?:Encryption|Criptografia|Cifragem)\s*:\s*(.+)$/i);
      if (encMatch) {
        currentEnc = encMatch[1].trim();
        continue;
      }
      const bssidMatch = line.match(/^\s*BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})/i);
      if (bssidMatch) {
        flush();
        currentBssid = bssidMatch[1].toUpperCase();
        continue;
      }
      const sigMatch = line.match(/^\s*(?:Signal|Sinal)\s*:\s*(\d+)%/i);
      if (sigMatch) {
        currentSignal = Number(sigMatch[1]);
        continue;
      }
      const chMatch = line.match(/^\s*(?:Channel|Canal)\s*:\s*(\d+)/i);
      if (chMatch) {
        currentChannel = Number(chMatch[1]);
      }
    }
    flush();
    if (networks.length > 0) return { format: 'Windows netsh wlan', networks };
  }

  // Format 2: nmcli -t -f SSID,BSSID,CHAN,SIGNAL,SECURITY dev wifi
  for (const line of lines) {
    const unescaped = line.replace(/\\:/g, '|COLON|');
    const cols = unescaped.split(':').map((c) => c.replace(/\|COLON\|/g, ':'));
    if (cols.length >= 5 && /[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}/.test(cols[1])) {
      const ch = Number(cols[2]) || 0;
      const sig = Number(cols[3]) || 0;
      const sec = cols[4] || '--';
      const { risk, note } = classifyWifiSecurity(sec);
      networks.push({
        ssid: cols[0] || '(Oculto)',
        bssid: cols[1].toUpperCase(),
        channel: ch,
        band: bandFromChannel(ch),
        signalPercent: sig,
        security: sec,
        risk,
        riskNote: note,
      });
    }
  }
  if (networks.length > 0) return { format: 'Linux nmcli', networks };

  // Format 3: macOS airport -s (SSID BSSID RSSI CHANNEL HT CC SECURITY)
  for (const line of lines) {
    const m = line.trim().match(/^(.+?)\s+([0-9a-fA-F:]{17})\s+(-\d+)\s+(\d+)(?:,[+-]?\d+)?\s+\S+\s+\S+\s+(.*)$/);
    if (m) {
      const rssi = Number(m[3]);
      const sigPct = Math.max(0, Math.min(100, 2 * (rssi + 100)));
      const ch = Number(m[4]);
      const sec = m[5].trim();
      const { risk, note } = classifyWifiSecurity(sec);
      networks.push({
        ssid: m[1].trim() || '(Oculto)',
        bssid: m[2].toUpperCase(),
        channel: ch,
        band: bandFromChannel(ch),
        signalPercent: sigPct,
        security: sec,
        risk,
        riskNote: note,
      });
    }
  }
  if (networks.length > 0) return { format: 'macOS airport', networks };

  return { format: 'Desconhecido', networks: [] };
}

// ============================================================================
// Password Auditing & Generator
// ============================================================================

export interface PasswordAuditResult {
  length: number;
  poolSize: number;
  entropyBits: number;
  strengthLabel: 'Muito Fraca' | 'Fraca' | 'Razoável' | 'Forte' | 'Muito Forte';
  score: number;
  crackTimeOfflineFast: string;
  crackTimeArgon2: string;
  checks: Array<{ label: string; passed: boolean }>;
  sha1Hex: string;
  sha256Hex: string;
}

function formatDurationSeconds(sec: number): string {
  if (sec < 1) return 'Instantâneo (< 1 seg)';
  if (sec < 60) return `${Math.round(sec)} segundos`;
  if (sec < 3600) return `${Math.round(sec / 60)} minutos`;
  if (sec < 86400) return `${Math.round(sec / 3600)} horas`;
  if (sec < 86400 * 365) return `${Math.round(sec / 86400)} dias`;
  const years = sec / (86400 * 365);
  if (years < 1000) return `${Math.round(years)} anos`;
  if (years < 1e6) return `${(years / 1000).toFixed(1)} mil anos`;
  if (years < 1e9) return `${(years / 1e6).toFixed(1)} milhões de anos`;
  return '> 1 bilião de anos';
}

export async function auditPasswordLocally(password: string): Promise<PasswordAuditResult> {
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigits = /[0-9]/.test(password);
  const hasSymbols = /[^a-zA-Z0-9]/.test(password);

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasDigits) poolSize += 10;
  if (hasSymbols) poolSize += 33;

  const rawEntropy = password.length > 0 && poolSize > 0 ? password.length * Math.log2(poolSize) : 0;

  // Penalize sequences/repeats (NIST/pattern awareness)
  const hasRepeat = /(.)\1{2,}/.test(password);
  const hasSequence = /(?:0123|1234|2345|3456|4567|5678|6789|abcd|bcde|qwerty|asdf|zxcv|password|admin|123456)/i.test(password);
  let effectiveEntropy = rawEntropy;
  if (hasRepeat) effectiveEntropy *= 0.85;
  if (hasSequence) effectiveEntropy *= 0.7;

  const entropyBits = Number(effectiveEntropy.toFixed(1));
  const guesses = Math.pow(2, Math.min(entropyBits, 128));
  const crackTimeOfflineFast = formatDurationSeconds(guesses / 1e11); // ~100B MD5/s GPU rig
  const crackTimeArgon2 = formatDurationSeconds(guesses / 1e4); // ~10k Argon2id/s

  const score = Math.min(100, Math.round((entropyBits / 90) * 100));
  const strengthLabel: PasswordAuditResult['strengthLabel'] =
    entropyBits < 28 ? 'Muito Fraca' : entropyBits < 45 ? 'Fraca' : entropyBits < 64 ? 'Razoável' : entropyBits < 82 ? 'Forte' : 'Muito Forte';

  const enc = new TextEncoder().encode(password);
  const [sha1Buf, sha256Buf] = await Promise.all([
    crypto.subtle.digest('SHA-1', enc),
    crypto.subtle.digest('SHA-256', enc),
  ]);
  const toHex = (b: ArrayBuffer) =>
    Array.from(new Uint8Array(b))
      .map((v) => v.toString(16).padStart(2, '0'))
      .join('');

  return {
    length: password.length,
    poolSize,
    entropyBits,
    strengthLabel,
    score,
    crackTimeOfflineFast,
    crackTimeArgon2,
    checks: [
      { label: 'Mínimo NIST SP 800-63B (≥ 12 caracteres)', passed: password.length >= 12 },
      { label: 'Letras minúsculas e maiúsculas', passed: hasLower && hasUpper },
      { label: 'Contém dígitos numéricos', passed: hasDigits },
      { label: 'Contém símbolos especiais', passed: hasSymbols },
      { label: 'Sem repetições consecutivas (aaa, 111)', passed: !hasRepeat },
      { label: 'Sem sequências previsíveis (1234, qwerty, admin)', passed: !hasSequence },
    ],
    sha1Hex: toHex(sha1Buf).toUpperCase(),
    sha256Hex: toHex(sha256Buf),
  };
}

export function identifyHashFormat(hashStr: string): string[] {
  const s = hashStr.trim();
  const candidates: string[] = [];
  if (/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(s)) candidates.push('bcrypt');
  if (/^\$argon2(i|d|id)\$/.test(s)) candidates.push('Argon2');
  if (/^\$6\$/.test(s)) candidates.push('SHA-512 crypt ($6$)');
  if (/^\$5\$/.test(s)) candidates.push('SHA-256 crypt ($5$)');
  if (/^[a-f0-9]{32}$/i.test(s)) candidates.push('MD5 / NTLM (32 hex)');
  if (/^[a-f0-9]{40}$/i.test(s)) candidates.push('SHA-1 / RIPEMD-160 (40 hex)');
  if (/^[a-f0-9]{64}$/i.test(s)) candidates.push('SHA-256 / SHA3-256 (64 hex)');
  if (/^[a-f0-9]{128}$/i.test(s)) candidates.push('SHA-512 / Whirlpool (128 hex)');
  return candidates;
}

export function generateSecurePassword(length = 18, includeSymbols = true): string {
  const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789' + (includeSymbols ? '!@#$%^&*()-_=+[]{}' : '');
  const buf = new Uint32Array(length);
  crypto.getRandomValues(buf);
  return Array.from(buf)
    .map((v) => chars[v % chars.length])
    .join('');
}

// ============================================================================
// Phishing Email Header & URL Analyzer
// ============================================================================

export interface PhishingAnalysis {
  senderDomain: string | null;
  fromHeader: string | null;
  replyToHeader: string | null;
  returnPathHeader: string | null;
  subjectHeader: string | null;
  spfResult: string | null;
  dkimResult: string | null;
  dmarcResult: string | null;
  receivedHops: string[];
  extractedUrls: Array<{
    url: string;
    host: string;
    flags: string[];
  }>;
  alerts: Array<{ title: string; severity: 'low' | 'medium' | 'high'; detail: string }>;
}

export function analyzePhishingContent(rawInput: string): PhishingAnalysis {
  const alerts: PhishingAnalysis['alerts'] = [];
  const lines = rawInput.split(/\r?\n/);

  const getHeader = (name: string): string | null => {
    const regex = new RegExp(`^${name}:\\s*(.+)$`, 'i');
    const line = lines.find((l) => regex.test(l));
    return line ? line.replace(regex, '$1').trim() : null;
  };

  const fromHeader = getHeader('From');
  const replyToHeader = getHeader('Reply-To');
  const returnPathHeader = getHeader('Return-Path');
  const subjectHeader = getHeader('Subject');
  const authResults = lines
    .filter((l) => /^Authentication-Results:/i.test(l))
    .join(' ');

  const extractEmailDomain = (val: string | null): string | null => {
    if (!val) return null;
    const m = val.match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
    return m ? m[1].toLowerCase() : null;
  };

  const senderDomain = extractEmailDomain(fromHeader);
  const replyToDomain = extractEmailDomain(replyToHeader);
  const returnPathDomain = extractEmailDomain(returnPathHeader);

  if (senderDomain && replyToDomain && senderDomain !== replyToDomain) {
    alerts.push({
      title: 'Divergência entre From e Reply-To',
      severity: 'high',
      detail: `Remetente indica @${senderDomain}, mas respostas vão para @${replyToDomain}.`,
    });
  }
  if (senderDomain && returnPathDomain && senderDomain !== returnPathDomain) {
    alerts.push({
      title: 'Divergência entre From e Return-Path',
      severity: 'medium',
      detail: `From (@${senderDomain}) difere do Return-Path (@${returnPathDomain}).`,
    });
  }

  const spfMatch = authResults.match(/spf=(pass|fail|softfail|neutral|none)/i);
  const dkimMatch = authResults.match(/dkim=(pass|fail|none)/i);
  const dmarcMatch = authResults.match(/dmarc=(pass|fail|none)/i);

  if (spfMatch && spfMatch[1].toLowerCase() !== 'pass') {
    alerts.push({ title: `Falha/Aviso SPF (${spfMatch[1]})`, severity: 'high', detail: 'O servidor de envio não passou na validação SPF.' });
  }
  if (dkimMatch && dkimMatch[1].toLowerCase() !== 'pass') {
    alerts.push({ title: `Falha/Aviso DKIM (${dkimMatch[1]})`, severity: 'high', detail: 'Assinatura criptográfica DKIM inválida ou ausente.' });
  }
  if (dmarcMatch && dmarcMatch[1].toLowerCase() !== 'pass') {
    alerts.push({ title: `Falha/Aviso DMARC (${dmarcMatch[1]})`, severity: 'high', detail: 'Política DMARC não validada.' });
  }

  const receivedHops = lines
    .filter((l) => /^Received:/i.test(l))
    .map((l) => l.replace(/^Received:\s*/i, '').trim())
    .slice(0, 12);

  const rawUrls = [...new Set(rawInput.match(/https?:\/\/[^\s"'<>)]+/gi) || [])].slice(0, 30);
  const suspiciousTlds = ['.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.click', '.zip', '.mov'];

  const extractedUrls = rawUrls.map((urlStr) => {
    const flags: string[] = [];
    let host = '';
    try {
      const u = new URL(urlStr);
      host = u.hostname.toLowerCase();
      if (host.includes('xn--')) flags.push('Punycode / Possível homógrafo IDN');
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) flags.push('URL com IP literal em vez de domínio');
      if (u.username || urlStr.includes('@')) flags.push('Contém @ para mascarar destino');
      if (suspiciousTlds.some((t) => host.endsWith(t))) flags.push('TLD frequentemente abusado');
      if (u.protocol === 'http:') flags.push('Sem HTTPS (HTTP simples)');
      if (host.split('.').length >= 5) flags.push('Subdomínios excessivos');
    } catch {
      flags.push('URL malformado');
    }
    return { url: urlStr, host, flags };
  });

  for (const item of extractedUrls) {
    if (item.flags.length > 0) {
      alerts.push({
        title: `URL suspeito detetado: ${item.host || item.url}`,
        severity: item.flags.some((f) => f.includes('IP literal') || f.includes('Punycode')) ? 'high' : 'medium',
        detail: item.flags.join(' · '),
      });
    }
  }

  return {
    senderDomain,
    fromHeader,
    replyToHeader,
    returnPathHeader,
    subjectHeader,
    spfResult: spfMatch ? spfMatch[1] : null,
    dkimResult: dkimMatch ? dkimMatch[1] : null,
    dmarcResult: dmarcMatch ? dmarcMatch[1] : null,
    receivedHops,
    extractedUrls,
    alerts,
  };
}

// ============================================================================
// Web & Auth Log Analyzer
// ============================================================================

export interface LogEntry {
  lineNumber: number;
  timestamp: string;
  ip: string;
  methodOrService: string;
  target: string;
  status: string;
  userAgent: string;
  anomaly: string | null;
}

export interface LogSummary {
  totalLines: number;
  parsedCount: number;
  entries: LogEntry[];
  topIps: Array<{ ip: string; count: number; errors: number }>;
  statusBreakdown: Record<string, number>;
  anomaliesCount: number;
}

const LOG_ATTACK_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'Possível Path Traversal', regex: /(\.\.\/|\.\.%2f|%2e%2e)/i },
  { label: 'Padrão SQL Injection', regex: /(union\s+select|or\s+1=1|sleep\(|benchmark\(|information_schema)/i },
  { label: 'Padrão XSS', regex: /(<script|%3cscript|onerror=|onload=|javascript:)/i },
  { label: 'Scanner Automatizado', regex: /(sqlmap|nikto|nuclei|dirbuster|gobuster|wpscan|masscan|nmap)/i },
  { label: 'Acesso a Ficheiro Sensível', regex: /(\/\.env|\/\.git|\/wp-login\.php|\/phpmyadmin|\/etc\/passwd)/i },
  { label: 'Falha de Autenticação SSH', regex: /(Failed password|Invalid user|authentication failure)/i },
];

export function parseSecurityLogs(raw: string): LogSummary {
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const entries: LogEntry[] = [];
  const ipStats = new Map<string, { count: number; errors: number }>();
  const statusBreakdown: Record<string, number> = {};
  let anomaliesCount = 0;

  const clfRegex = /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^"\s]+)(?:\s+[^"]*)?"\s+(\d{3})\s+\S+(?:\s+"[^"]*"\s+"([^"]*)")?/;
  const authRegex = /^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+([^:]+):\s+(.*)$/;

  lines.slice(0, 2000).forEach((line, idx) => {
    let anomaly: string | null = null;
    for (const pat of LOG_ATTACK_PATTERNS) {
      if (pat.regex.test(line)) {
        anomaly = pat.label;
        break;
      }
    }
    if (anomaly) anomaliesCount++;

    const clf = line.match(clfRegex);
    if (clf) {
      const [, ip, timestamp, method, target, status, ua = ''] = clf;
      const statusGroup = `${status[0]}xx`;
      statusBreakdown[statusGroup] = (statusBreakdown[statusGroup] || 0) + 1;
      const prev = ipStats.get(ip) || { count: 0, errors: 0 };
      prev.count++;
      if (status.startsWith('4') || status.startsWith('5')) prev.errors++;
      ipStats.set(ip, prev);

      entries.push({
        lineNumber: idx + 1,
        timestamp,
        ip,
        methodOrService: method,
        target,
        status,
        userAgent: ua,
        anomaly,
      });
      return;
    }

    const auth = line.match(authRegex);
    if (auth) {
      const [, timestamp, service, msg] = auth;
      const ipMatch = msg.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
      const ip = ipMatch ? ipMatch[1] : '-';
      const isFail = /failed|invalid|error|denied/i.test(msg);
      const status = isFail ? 'FAIL' : 'OK';
      statusBreakdown[status] = (statusBreakdown[status] || 0) + 1;
      if (ip !== '-') {
        const prev = ipStats.get(ip) || { count: 0, errors: 0 };
        prev.count++;
        if (isFail) prev.errors++;
        ipStats.set(ip, prev);
      }
      entries.push({
        lineNumber: idx + 1,
        timestamp,
        ip,
        methodOrService: service.trim(),
        target: msg.slice(0, 120),
        status,
        userAgent: '-',
        anomaly,
      });
    }
  });

  const topIps = Array.from(ipStats.entries())
    .map(([ip, v]) => ({ ip, ...v }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);

  return {
    totalLines: lines.length,
    parsedCount: entries.length,
    entries,
    topIps,
    statusBreakdown,
    anomaliesCount,
  };
}

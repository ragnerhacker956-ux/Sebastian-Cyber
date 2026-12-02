// Real pure-TypeScript cryptographic, binary forensics, and static artifact analysis utilities

export function md5Bytes(data: Uint8Array): string {
  const S = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
  ];
  const K = new Uint32Array(64);
  for (let i = 0; i < 64; i++) {
    K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;
  }

  const origLen = data.length;
  const bitLen = origLen * 8;
  const padLen = ((56 - ((origLen + 1) % 64)) + 64) % 64;
  const totalLen = origLen + 1 + padLen + 8;
  const buf = new Uint8Array(totalLen);
  buf.set(data, 0);
  buf[origLen] = 0x80;

  const view = new DataView(buf.buffer);
  view.setUint32(totalLen - 8, bitLen >>> 0, true);
  view.setUint32(totalLen - 4, Math.floor(bitLen / 0x100000000) >>> 0, true);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;

  for (let offset = 0; offset < totalLen; offset += 64) {
    const M = new Uint32Array(16);
    for (let j = 0; j < 16; j++) {
      M[j] = view.getUint32(offset + j * 4, true);
    }
    let A = a0;
    let B = b0;
    let C = c0;
    let D = d0;

    for (let i = 0; i < 64; i++) {
      let F = 0;
      let g = 0;
      if (i < 16) {
        F = (B & C) | (~B & D);
        g = i;
      } else if (i < 32) {
        F = (D & B) | (~D & C);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (3 * i + 5) % 16;
      } else {
        F = C ^ (B | ~D);
        g = (7 * i) % 16;
      }
      F = (F + A + K[i] + M[g]) >>> 0;
      A = D;
      D = C;
      C = B;
      const rot = S[i];
      B = (B + ((F << rot) | (F >>> (32 - rot)))) >>> 0;
    }

    a0 = (a0 + A) >>> 0;
    b0 = (b0 + B) >>> 0;
    c0 = (c0 + C) >>> 0;
    d0 = (d0 + D) >>> 0;
  }

  const out = new Uint8Array(16);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, a0, true);
  outView.setUint32(4, b0, true);
  outView.setUint32(8, c0, true);
  outView.setUint32(12, d0, true);
  return Array.from(out)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function computeAllHashes(bytes: Uint8Array): Promise<{
  md5: string;
  sha1: string;
  sha256: string;
  sha512: string;
}> {
  const md5 = md5Bytes(bytes);
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const [sha1Buf, sha256Buf, sha512Buf] = await Promise.all([
    crypto.subtle.digest('SHA-1', copy),
    crypto.subtle.digest('SHA-256', copy),
    crypto.subtle.digest('SHA-512', copy),
  ]);
  const toHex = (buf: ArrayBuffer) =>
    Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');

  return {
    md5,
    sha1: toHex(sha1Buf),
    sha256: toHex(sha256Buf),
    sha512: toHex(sha512Buf),
  };
}

export function calculateByteEntropy(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) {
    counts[bytes[i]]++;
  }
  let entropy = 0;
  const len = bytes.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] > 0) {
      const p = counts[i] / len;
      entropy -= p * Math.log2(p);
    }
  }
  return Number(entropy.toFixed(4));
}

export interface MagicSignatureResult {
  detectedType: string;
  mimeGuess: string;
  expectedExtensions: string[];
  hexHeader: string;
  extensionMismatch: boolean;
}

export function detectMagicSignature(bytes: Uint8Array, fileName: string): MagicSignatureResult {
  const hexHeader = Array.from(bytes.slice(0, 16))
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join(' ');

  const ext = fileName.includes('.') ? fileName.split('.').pop()?.toLowerCase() || '' : '';

  const matchHex = (sig: number[]) =>
    sig.length <= bytes.length && sig.every((v, idx) => bytes[idx] === v);

  let detectedType = 'Dados / Texto desconhecido';
  let mimeGuess = 'application/octet-stream';
  let expectedExtensions: string[] = [];

  if (matchHex([0xff, 0xd8, 0xff])) {
    detectedType = 'Imagem JPEG';
    mimeGuess = 'image/jpeg';
    expectedExtensions = ['jpg', 'jpeg', 'jpe'];
  } else if (matchHex([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
    detectedType = 'Imagem PNG';
    mimeGuess = 'image/png';
    expectedExtensions = ['png'];
  } else if (matchHex([0x47, 0x49, 0x46, 0x38])) {
    detectedType = 'Imagem GIF';
    mimeGuess = 'image/gif';
    expectedExtensions = ['gif'];
  } else if (matchHex([0x25, 0x50, 0x44, 0x46])) {
    detectedType = 'Documento PDF';
    mimeGuess = 'application/pdf';
    expectedExtensions = ['pdf'];
  } else if (matchHex([0x50, 0x4b, 0x03, 0x04])) {
    detectedType = 'Arquivo ZIP / OOXML (DOCX, XLSX, APK, JAR)';
    mimeGuess = 'application/zip';
    expectedExtensions = ['zip', 'docx', 'xlsx', 'pptx', 'apk', 'jar', 'odt'];
  } else if (matchHex([0x4d, 0x5a])) {
    detectedType = 'Executável Windows PE (MZ)';
    mimeGuess = 'application/vnd.microsoft.portable-executable';
    expectedExtensions = ['exe', 'dll', 'sys', 'scr', 'ocx'];
  } else if (matchHex([0x7f, 0x45, 0x4c, 0x46])) {
    detectedType = 'Executável Linux ELF';
    mimeGuess = 'application/x-elf';
    expectedExtensions = ['elf', 'so', 'bin', 'out', ''];
  } else if (matchHex([0x1f, 0x8b])) {
    detectedType = 'Arquivo comprimido GZIP';
    mimeGuess = 'application/gzip';
    expectedExtensions = ['gz', 'tgz'];
  } else if (matchHex([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07])) {
    detectedType = 'Arquivo RAR';
    mimeGuess = 'application/vnd.rar';
    expectedExtensions = ['rar'];
  } else if (matchHex([0xd4, 0xc3, 0xb2, 0xa1]) || matchHex([0xa1, 0xb2, 0xc3, 0xd4]) || matchHex([0x0a, 0x0d, 0x0d, 0x0a])) {
    detectedType = 'Captura de Rede PCAP / PCAPNG';
    mimeGuess = 'application/vnd.tcpdump.pcap';
    expectedExtensions = ['pcap', 'pcapng', 'cap'];
  } else {
    // Check if mostly printable UTF-8 text
    let printable = 0;
    const sample = bytes.slice(0, Math.min(bytes.length, 512));
    for (let i = 0; i < sample.length; i++) {
      const b = sample[i];
      if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) printable++;
    }
    if (sample.length > 0 && printable / sample.length > 0.9) {
      detectedType = 'Texto / Script ASCII-UTF8';
      mimeGuess = 'text/plain';
      expectedExtensions = ['txt', 'log', 'csv', 'json', 'xml', 'html', 'js', 'ts', 'py', 'ps1', 'sh', 'eml', 'md', 'yml', 'yaml'];
    }
  }

  const extensionMismatch =
    expectedExtensions.length > 0 && ext !== '' && !expectedExtensions.includes(ext);

  return {
    detectedType,
    mimeGuess,
    expectedExtensions,
    hexHeader,
    extensionMismatch,
  };
}

export function extractPrintableStrings(bytes: Uint8Array, minLen = 5, maxStrings = 400): Array<{ offset: number; value: string }> {
  const results: Array<{ offset: number; value: string }> = [];
  let current = '';
  let startOffset = 0;

  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b >= 32 && b <= 126) {
      if (current.length === 0) startOffset = i;
      current += String.fromCharCode(b);
    } else {
      if (current.length >= minLen) {
        results.push({ offset: startOffset, value: current });
        if (results.length >= maxStrings) return results;
      }
      current = '';
    }
  }
  if (current.length >= minLen && results.length < maxStrings) {
    results.push({ offset: startOffset, value: current });
  }
  return results;
}

export interface ExtractedMetadata {
  format: string;
  entries: Array<{ key: string; value: string }>;
  gps?: { latitude: number; longitude: number } | null;
}

export function extractFileMetadata(bytes: Uint8Array, mimeGuess: string): ExtractedMetadata {
  const entries: Array<{ key: string; value: string }> = [];
  let gps: { latitude: number; longitude: number } | null = null;

  if (mimeGuess === 'image/jpeg') {
    const parsed = parseJpegExif(bytes);
    return { format: 'EXIF (JPEG)', entries: parsed.entries, gps: parsed.gps };
  }

  if (mimeGuess === 'image/png') {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let offset = 8;
    while (offset + 8 <= bytes.length) {
      const length = view.getUint32(offset, false);
      const type = String.fromCharCode(bytes[offset + 4], bytes[offset + 5], bytes[offset + 6], bytes[offset + 7]);
      if (type === 'IHDR' && offset + 8 + 13 <= bytes.length) {
        const w = view.getUint32(offset + 8, false);
        const h = view.getUint32(offset + 12, false);
        entries.push({ key: 'Dimensões', value: `${w} × ${h} px` });
        entries.push({ key: 'Profundidade de Cor', value: `${bytes[offset + 16]} bits` });
      }
      if (type === 'tEXt' && offset + 8 + length <= bytes.length) {
        const chunkData = bytes.slice(offset + 8, offset + 8 + length);
        const nul = chunkData.indexOf(0);
        if (nul > 0) {
          const k = new TextDecoder().decode(chunkData.slice(0, nul));
          const v = new TextDecoder().decode(chunkData.slice(nul + 1));
          entries.push({ key: `PNG:${k}`, value: v });
        }
      }
      offset += 12 + length;
      if (type === 'IEND') break;
    }
    return { format: 'PNG Chunks', entries, gps: null };
  }

  if (mimeGuess === 'application/pdf') {
    const text = new TextDecoder('latin1').decode(bytes.slice(0, Math.min(bytes.length, 512 * 1024)));
    const pdfVersion = text.match(/%PDF-(\d+\.\d+)/);
    if (pdfVersion) entries.push({ key: 'Versão PDF', value: pdfVersion[1] });
    const fields = ['Title', 'Author', 'Subject', 'Creator', 'Producer', 'CreationDate', 'ModDate'];
    for (const f of fields) {
      const m = text.match(new RegExp(`/${f}\\s*\\(([^)]{1,180})\\)`));
      if (m) entries.push({ key: f, value: m[1] });
    }
    if (/\/JavaScript|\/JS\b/i.test(text)) {
      entries.push({ key: 'Alerta Estrutural', value: 'Contém objetos /JavaScript embutidos' });
    }
    if (/\/OpenAction|\/AA\b/i.test(text)) {
      entries.push({ key: 'Alerta Estrutural', value: 'Contém ação automática (/OpenAction ou /AA)' });
    }
    return { format: 'PDF Info Dictionary', entries, gps: null };
  }

  return { format: 'Sem metadados estruturados', entries, gps };
}

function parseJpegExif(bytes: Uint8Array): { entries: Array<{ key: string; value: string }>; gps: { latitude: number; longitude: number } | null } {
  const entries: Array<{ key: string; value: string }> = [];
  let gps: { latitude: number; longitude: number } | null = null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  let offset = 2;
  while (offset + 4 < bytes.length) {
    if (bytes[offset] !== 0xff) break;
    const marker = bytes[offset + 1];
    if (marker === 0xda || marker === 0xd9) break;
    const size = view.getUint16(offset + 2, false);
    if (marker === 0xe1 && offset + 10 < bytes.length) {
      const header = String.fromCharCode(...bytes.slice(offset + 4, offset + 10));
      if (header === 'Exif\0\0') {
        const tiffStart = offset + 10;
        const little = bytes[tiffStart] === 0x49 && bytes[tiffStart + 1] === 0x49;
        const firstIfdOffset = view.getUint32(tiffStart + 4, little);
        const tagNames: Record<number, string> = {
          0x010f: 'Fabricante (Make)',
          0x0110: 'Modelo (Model)',
          0x0131: 'Software',
          0x0132: 'Data/Hora',
          0x013b: 'Artista/Autor',
          0x8298: 'Copyright',
          0x9003: 'DateTimeOriginal',
          0xa430: 'Proprietário da Câmara',
        };

        let exifIfdPtr = 0;
        let gpsIfdPtr = 0;

        const readString = (valOffset: number, count: number) => {
          const abs = tiffStart + valOffset;
          if (abs + count > bytes.length) return '';
          return new TextDecoder().decode(bytes.slice(abs, abs + count)).replace(/\0+$/, '').trim();
        };

        const readRationals = (valOffset: number, count: number) => {
          const abs = tiffStart + valOffset;
          const nums: number[] = [];
          for (let i = 0; i < count; i++) {
            if (abs + i * 8 + 8 > bytes.length) break;
            const num = view.getUint32(abs + i * 8, little);
            const den = view.getUint32(abs + i * 8 + 4, little);
            nums.push(den === 0 ? 0 : num / den);
          }
          return nums;
        };

        const parseIfd = (ifdRel: number, isGps = false) => {
          const ifdAbs = tiffStart + ifdRel;
          if (ifdAbs + 2 > bytes.length) return;
          const count = view.getUint16(ifdAbs, little);
          let latRef = 'N';
          let lonRef = 'E';
          let latArr: number[] | null = null;
          let lonArr: number[] | null = null;

          for (let i = 0; i < count; i++) {
            const entryAbs = ifdAbs + 2 + i * 12;
            if (entryAbs + 12 > bytes.length) break;
            const tag = view.getUint16(entryAbs, little);
            const type = view.getUint16(entryAbs + 2, little);
            const valCount = view.getUint32(entryAbs + 4, little);
            const valOffset = view.getUint32(entryAbs + 8, little);

            if (!isGps) {
              if (tag === 0x8769) exifIfdPtr = valOffset;
              if (tag === 0x8825) gpsIfdPtr = valOffset;
              if (tagNames[tag] && type === 2 && valCount > 1) {
                const str = valCount <= 4
                  ? new TextDecoder().decode(bytes.slice(entryAbs + 8, entryAbs + 8 + valCount)).replace(/\0+$/, '')
                  : readString(valOffset, valCount);
                if (str) entries.push({ key: tagNames[tag], value: str });
              }
            } else {
              if (tag === 1 && type === 2) {
                latRef = String.fromCharCode(bytes[entryAbs + 8]);
              } else if (tag === 2 && type === 5 && valCount === 3) {
                latArr = readRationals(valOffset, 3);
              } else if (tag === 3 && type === 2) {
                lonRef = String.fromCharCode(bytes[entryAbs + 8]);
              } else if (tag === 4 && type === 5 && valCount === 3) {
                lonArr = readRationals(valOffset, 3);
              }
            }
          }

          if (isGps && latArr && lonArr && latArr.length === 3 && lonArr.length === 3) {
            let lat = latArr[0] + latArr[1] / 60 + latArr[2] / 3600;
            let lon = lonArr[0] + lonArr[1] / 60 + lonArr[2] / 3600;
            if (latRef === 'S') lat = -lat;
            if (lonRef === 'W') lon = -lon;
            if (!Number.isNaN(lat) && !Number.isNaN(lon)) {
              gps = { latitude: Number(lat.toFixed(6)), longitude: Number(lon.toFixed(6)) };
              entries.push({ key: 'GPS Coordenadas', value: `${gps.latitude}, ${gps.longitude}` });
            }
          }
        };

        parseIfd(firstIfdOffset, false);
        if (exifIfdPtr) parseIfd(exifIfdPtr, false);
        if (gpsIfdPtr) parseIfd(gpsIfdPtr, true);
        break;
      }
    }
    offset += 2 + size;
  }

  return { entries, gps };
}

// ============================================================================
// Static Defensive Malware / Script Artifact Analyzer
// ============================================================================

export interface StaticBinaryAnalysis {
  format: 'PE' | 'ELF' | 'SCRIPT' | 'OTHER';
  architecture: string | null;
  sections: Array<{ name: string; size: number; entropy: number }>;
  indicators: Array<{ rule: string; severity: 'low' | 'medium' | 'high'; matchCount: number; description: string }>;
  extractedIocs: {
    urls: string[];
    ipv4s: string[];
    domains: string[];
    registryKeys: string[];
  };
  overallEntropy: number;
}

const DEFENSIVE_YARA_RULES: Array<{
  rule: string;
  severity: 'low' | 'medium' | 'high';
  pattern: RegExp;
  description: string;
}> = [
  {
    rule: 'Encoded_PowerShell_Execution',
    severity: 'high',
    pattern: /(-enc|-encodedcommand|FromBase64String|IEX\s*\(|Invoke-Expression)/gi,
    description: 'Padrão de execução PowerShell ofuscada ou codificada em Base64.',
  },
  {
    rule: 'Process_Injection_API',
    severity: 'high',
    pattern: /(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|QueueUserAPC)/g,
    description: 'Referências a APIs Windows associadas a injeção em processos.',
  },
  {
    rule: 'Credential_Access_Strings',
    severity: 'high',
    pattern: /(lsass\.exe|sekurlsa|mimikatz|SAM\\Domains|\/etc\/shadow|CryptUnprotectData)/gi,
    description: 'Strings associadas a acesso a credenciais do sistema ou navegador.',
  },
  {
    rule: 'Persistence_Registry_RunKeys',
    severity: 'medium',
    pattern: /(Software\\Microsoft\\Windows\\CurrentVersion\\Run|schtasks\s+\/create|crontab\s+-)/gi,
    description: 'Referências a chaves de persistência ou agendamento de tarefas.',
  },
  {
    rule: 'Dynamic_Code_Eval_Obfuscation',
    severity: 'medium',
    pattern: /(\beval\s*\(|Function\s*\(|atob\s*\(|exec\s*\(|marshal\.loads|pickle\.loads)/g,
    description: 'Execução dinâmica de código ou desserialização potencialmente ofuscada.',
  },
  {
    rule: 'Network_Download_Dropper',
    severity: 'medium',
    pattern: /(URLDownloadToFile|Invoke-WebRequest|curl\s+.*\|\s*(sh|bash)|wget\s+.*-O)/gi,
    description: 'Comandos de descarga e execução imediata de artefactos remotos.',
  },
  {
    rule: 'Anti_Analysis_Checks',
    severity: 'low',
    pattern: /(IsDebuggerPresent|CheckRemoteDebuggerPresent|VBoxService|VMware|SbieDll\.dll)/gi,
    description: 'Verificações de ambiente virtualizado ou depurador.',
  },
];

export function analyzeArtifactStatically(bytes: Uint8Array): StaticBinaryAnalysis {
  const overallEntropy = calculateByteEntropy(bytes);
  let format: StaticBinaryAnalysis['format'] = 'OTHER';
  let architecture: string | null = null;
  const sections: Array<{ name: string; size: number; entropy: number }> = [];

  // Check Windows PE header
  if (bytes.length > 64 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const peOffset = view.getUint32(0x3c, true);
    if (peOffset + 24 < bytes.length && bytes[peOffset] === 0x50 && bytes[peOffset + 1] === 0x45) {
      format = 'PE';
      const machine = view.getUint16(peOffset + 4, true);
      architecture = machine === 0x8664 ? 'x86-64 (AMD64)' : machine === 0x014c ? 'x86 (32-bit)' : machine === 0xaa64 ? 'ARM64' : `0x${machine.toString(16)}`;
      const numSections = Math.min(view.getUint16(peOffset + 6, true), 32);
      const optHeaderSize = view.getUint16(peOffset + 20, true);
      const secTableStart = peOffset + 24 + optHeaderSize;
      for (let i = 0; i < numSections; i++) {
        const sOff = secTableStart + i * 40;
        if (sOff + 40 > bytes.length) break;
        const name = new TextDecoder().decode(bytes.slice(sOff, sOff + 8)).replace(/\0+$/, '');
        const rawSize = view.getUint32(sOff + 16, true);
        const rawPtr = view.getUint32(sOff + 20, true);
        const end = Math.min(bytes.length, rawPtr + rawSize);
        const secEntropy = rawPtr < bytes.length && end > rawPtr ? calculateByteEntropy(bytes.slice(rawPtr, end)) : 0;
        sections.push({ name: name || `(sec_${i})`, size: rawSize, entropy: secEntropy });
      }
    }
  } else if (bytes.length > 52 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
    format = 'ELF';
    const elfClass = bytes[4];
    architecture = elfClass === 2 ? 'ELF 64-bit' : elfClass === 1 ? 'ELF 32-bit' : 'ELF';
  } else {
    const sampleText = new TextDecoder('utf8', { fatal: false }).decode(bytes.slice(0, 4096));
    if (/[a-zA-Z0-9_$\s(){};=]{15,}/.test(sampleText)) {
      format = 'SCRIPT';
    }
  }

  const fullLatinText = new TextDecoder('latin1').decode(bytes.slice(0, Math.min(bytes.length, 2 * 1024 * 1024)));
  const indicators = DEFENSIVE_YARA_RULES.map((rule) => {
    const matches = fullLatinText.match(rule.pattern);
    return {
      rule: rule.rule,
      severity: rule.severity,
      matchCount: matches ? matches.length : 0,
      description: rule.description,
    };
  }).filter((r) => r.matchCount > 0);

  const urls = [...new Set(fullLatinText.match(/https?:\/\/[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:\/[^\s"'<>)]*)?/g) || [])].slice(0, 40);
  const ipv4s = [...new Set(fullLatinText.match(/\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g) || [])].slice(0, 40);
  const domains = [...new Set(urls.map((u) => {
    try { return new URL(u).hostname; } catch { return ''; }
  }).filter(Boolean))].slice(0, 30);
  const registryKeys = [...new Set(fullLatinText.match(/(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU)\\[A-Za-z0-9_\\.-]+/gi) || [])].slice(0, 20);

  return {
    format,
    architecture,
    sections,
    indicators,
    extractedIocs: { urls, ipv4s, domains, registryKeys },
    overallEntropy,
  };
}

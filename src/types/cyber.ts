export type ToolId =
  | 'dashboard'
  | 'osint'
  | 'network'
  | 'web'
  | 'vuln-audit'
  | 'wifi'
  | 'ports'
  | 'ssl'
  | 'password'
  | 'forensics'
  | 'malware'
  | 'ai-advisor'
  | 'terminal'
  | 'reports'
  | 'settings'
  | 'help';

export type SeverityLevel = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface FindingItem {
  title: string;
  severity: SeverityLevel;
  detail: string;
  recommendation?: string;
}

export interface AnalysisRecord {
  id: string;
  toolId: ToolId;
  toolName: string;
  target: string;
  timestamp: string;
  durationMs: number;
  status: 'completed' | 'warning' | 'error';
  score?: number;
  targetsCount: number;
  findingsCount: number;
  summary: string;
  findings: FindingItem[];
  rawData?: unknown;
}

export interface AppSettings {
  operatorName: string;
  requestTimeoutMs: number;
  customUserAgent: string;
  courseName: string;
  studentName: string;
  authorizationScope: string;
}

export interface LabState {
  history: AnalysisRecord[];
  settings: AppSettings;
  serverStartedAt: string;
}

export interface OsintResponse {
  target: string;
  isIp: boolean;
  resolvedIps: Array<{ address: string; family: number }>;
  reverseDns: string[];
  dnsRecords: {
    A: string[];
    AAAA: string[];
    MX: Array<{ exchange: string; priority: number }>;
    NS: string[];
    TXT: string[];
    CAA: Array<{ critical: number; issue?: string; issuewild?: string; iodef?: string }>;
    SOA: Record<string, string | number> | null;
    CNAME: string[];
  };
  rdap: {
    handle?: string;
    name?: string;
    registrar?: string;
    country?: string;
    status?: string[];
    created?: string;
    updated?: string;
    expires?: string;
    nameservers?: string[];
    cidr?: string;
    abuseEmails?: string[];
    error?: string;
  };
  geoIp: {
    country?: string;
    region?: string;
    city?: string;
    isp?: string;
    org?: string;
    as?: string;
    lat?: number;
    lon?: number;
  } | null;
  bgpInfo?: {
    prefix?: string;
    asns?: string[];
  } | null;
  wayback?: {
    available: boolean;
    snapshotUrl?: string;
    timestamp?: string;
  } | null;
  subdomains: string[];
  urlScanHits?: Array<{
    url: string;
    ip?: string;
    country?: string;
    server?: string;
    title?: string;
    screenshotUrl?: string;
    reportUrl?: string;
  }>;
  crawledPages?: Array<{
    url: string;
    status: number;
    title: string | null;
    emailsCount: number;
    linksCount: number;
  }>;
  siteIntel: {
    emails: string[];
    phones: string[];
    socialLinks: Array<{ platform: string; url: string }>;
    images: string[];
    documents?: string[];
    externalDomains?: string[];
    internalRoutes?: string[];
    jsEndpoints?: string[];
  };
  wellKnown: {
    robotsTxtPresent: boolean;
    robotsPreview: string;
    securityTxtPresent: boolean;
    securityTxtContent: string;
    sitemapPresent?: boolean;
    sitemapUrlsCount?: number;
  };
  globalWebIntel?: {
    summary: string | null;
    webHits: Array<{ title: string; url: string; platform: string }>;
  } | null;
  durationMs: number;
}

export interface SocialProfileHit {
  platform: string;
  category: 'social' | 'dev' | 'identity' | 'community';
  found: boolean;
  url: string;
  displayName: string | null;
  bio: string | null;
  avatarUrl: string | null;
  extra: string | null;
}

export interface EmailCandidateCheck {
  email: string;
  mxValid: boolean;
  gravatarFound: boolean;
  gravatarName: string | null;
  gravatarAvatar: string | null;
  gravatarProfileUrl: string | null;
  openPgpFound: boolean;
  githubMatchUrl: string | null;
}

export interface PublicPhotoHit {
  source: string;
  title: string;
  imageUrl: string;
  pageUrl: string;
}

export interface PersonOsintResponse {
  query: string;
  usernameUsed: string | null;
  durationMs: number;
  socialProfiles: SocialProfileHit[];
  githubSearchMatches: Array<{
    login: string;
    url: string;
    avatarUrl: string;
  }>;
  emailChecks: EmailCandidateCheck[];
  publicPhotos: PublicPhotoHit[];
  knowledgeSummary: {
    title: string | null;
    abstract: string | null;
    abstractUrl: string | null;
    imageUrl: string | null;
    wikiResults: Array<{ title: string; snippet: string; url: string }>;
  };
  phoneAnalysis: {
    raw: string;
    e164: string;
    countryGuess: string | null;
    whatsappLink: string;
    telegramHint: string;
    variants: string[];
  } | null;
  globalSocialIntel?: {
    summary: string | null;
    discoveredLinks: Array<{ platform: string; title: string; url: string }>;
  } | null;
  surfaceDorks: Array<{
    label: string;
    engine: string;
    query: string;
    url: string;
  }>;
}

export interface WebHeaderAudit {
  header: string;
  present: boolean;
  value: string | null;
  status: 'pass' | 'warn' | 'fail';
  description: string;
  recommendation: string;
}

export interface WebScanResponse {
  url: string;
  finalUrl: string;
  statusCode: number;
  statusText: string;
  redirects: Array<{ from: string; to: string; status: number }>;
  durationMs: number;
  resolvedIp: string;
  isHttps: boolean;
  serverHeader: string | null;
  poweredByHeader: string | null;
  corsHeader: string | null;
  cookies: Array<{
    name: string;
    httpOnly: boolean;
    secure: boolean;
    sameSite: string | null;
  }>;
  headerAudits: WebHeaderAudit[];
  technologies: Array<{ name: string; category: string; evidence: string }>;
  discoveredPaths: Array<{ path: string; status: number; present: boolean }>;
  score: number;
  grade: string;
  metaTitle: string | null;
}

export type DirAuditProfile = 'deep' | 'all' | 'standard' | 'backups' | 'dev';

export type DirDiscoverySource = 'catalog' | 'robots' | 'sitemap' | 'html' | 'recursive' | 'custom';

export interface DirAuditEntry {
  path: string;
  url: string;
  category: 'listing' | 'backup' | 'config' | 'api' | 'metadata' | 'robots' | 'custom';
  discoveredVia: DirDiscoverySource;
  depth: number;
  parentPath?: string;
  status: number;
  statusGroup: 'exposed' | 'restricted' | 'redirect' | 'missing' | 'soft404' | 'error';
  contentType: string | null;
  contentLength: number | null;
  directoryListing: boolean;
  listedEntries: string[];
  severity: SeverityLevel;
  findingTitle: string | null;
  evidence: string | null;
  recommendation: string | null;
}

export interface DirScanResponse {
  targetUrl: string;
  origin: string;
  resolvedIp: string;
  profile: DirAuditProfile;
  maxDepth: number;
  durationMs: number;
  soft404Detected: boolean;
  baselineStatus: number;
  robotsDisallowedFound: string[];
  sitemapDirsFound: string[];
  htmlDirsFound: string[];
  recursiveHitsCount: number;
  totalChecked: number;
  exposedCount: number;
  directoryListingsCount: number;
  restrictedCount: number;
  entries: DirAuditEntry[];
}

export interface SslAnalyzeResponse {
  host: string;
  port: number;
  resolvedIp: string;
  durationMs: number;
  protocol: string | null;
  cipher: {
    name: string;
    standardName?: string;
    version?: string;
  } | null;
  authorized: boolean;
  authorizationError: string | null;
  certificate: {
    subject: Record<string, string>;
    issuer: Record<string, string>;
    validFrom: string;
    validTo: string;
    daysRemaining: number;
    expired: boolean;
    serialNumber: string;
    fingerprint256: string;
    bits: number | null;
    keyType: string | null;
    sigAlg: string | null;
    subjectAltNames: string[];
  };
  chainLength: number;
  score: number;
  grade: string;
  findings: FindingItem[];
}

export interface ServicePortResult {
  port: number;
  service: string;
  status: 'open' | 'closed' | 'timeout';
  latencyMs: number;
  banner: string | null;
}

export interface ServiceCheckResponse {
  host: string;
  resolvedIp: string;
  durationMs: number;
  results: ServicePortResult[];
}

export interface AiAdvisorResponse {
  generatedAt: string;
  durationMs: number;
  analyzedRecordsCount: number;
  executiveSummary: string;
  attackSurfaceCorrelation: Array<{
    asset: string;
    observation: string;
    riskLevel: 'critico' | 'alto' | 'medio' | 'baixo' | 'info';
    cweOrOwasp: string;
  }>;
  postHarvestNextSteps: Array<{
    phase: string;
    action: string;
    rationale: string;
    recommendedToolId: ToolId;
    safeVerificationHint: string;
  }>;
  theoreticalRiskAnalysis: Array<{
    weakness: string;
    conceptualMechanism: string;
    potentialImpact: string;
    defensiveValidation: string;
  }>;
  remediationPlan: Array<{
    priority: 'imediata' | 'curto-prazo' | 'preventiva';
    targetArea: string;
    hardeningAction: string;
  }>;
  educationalGovernanceNote: string;
}

export type VulnCheckId =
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

export interface VulnCheckResult {
  id: VulnCheckId;
  title: string;
  category: string;
  owaspRef: string;
  cvssHint?: string;
  status: 'vulnerable' | 'warning' | 'protected' | 'info';
  severity: SeverityLevel;
  summary: string;
  evidences: string[];
  affectedLocations?: string[];
  attackerImpact?: string;
  recommendation: string;
}

export interface VulnAuditResponse {
  targetUrl: string;
  finalUrl: string;
  origin: string;
  resolvedIp: string;
  statusCode: number;
  scanProfile: 'quick' | 'professional';
  durationMs: number;
  score: number;
  grade: string;
  vulnerableCount: number;
  warningCount: number;
  protectedCount: number;
  formsDetected: number;
  queryParamsDetected: string[];
  coverage: {
    pagesCrawled: number;
    endpointsProbed: number;
    formsAudited: number;
    paramsTested: number;
    cookiesAnalyzed: number;
    dirsProbed: number;
    crawledUrls: string[];
  };
  surfaceInventory: {
    forms: Array<{
      pageUrl: string;
      method: string;
      action: string;
      hasCsrf: boolean;
      hasPassword: boolean;
      hasFile: boolean;
      inputs: string[];
    }>;
    cookies: Array<{
      name: string;
      httpOnly: boolean;
      secure: boolean;
      sameSite: string | null;
    }>;
    disclosedHeaders: Array<{
      header: string;
      value: string;
    }>;
  };
  checks: VulnCheckResult[];
}

export type VulnAuditStreamEvent =
  | {
      type: 'init';
      targetUrl: string;
      finalUrl: string;
      resolvedIp: string;
      statusCode: number;
      scanProfile: 'quick' | 'professional';
    }
  | {
      type: 'phase';
      phase: 'connect' | 'soft404' | 'crawl' | 'audit' | 'finalize';
      message: string;
      progress: number;
    }
  | {
      type: 'log';
      level: 'info' | 'ok' | 'warn' | 'alert';
      timestamp: string;
      message: string;
    }
  | {
      type: 'surface';
      coverage: VulnAuditResponse['coverage'];
      surfaceInventory: VulnAuditResponse['surfaceInventory'];
    }
  | {
      type: 'check-start';
      id: VulnCheckId;
      title: string;
      index: number;
      total: number;
    }
  | {
      type: 'check-result';
      check: VulnCheckResult;
      completedCount: number;
      totalCount: number;
      progress: number;
    }
  | {
      type: 'complete';
      result: VulnAuditResponse;
    }
  | {
      type: 'error';
      error: string;
    };



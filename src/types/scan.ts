export type VerdictLevel = 'safe' | 'warning' | 'danger';

export type FindingSeverity = 'pass' | 'info' | 'warning' | 'danger';

export type FindingCategory = 'protocol' | 'structure' | 'ssl' | 'headers' | 'network' | 'domain' | 'content';

export interface Finding {
  id: string;
  category: FindingCategory;
  severity: FindingSeverity;
  title: string;
  description: string;
  scoreImpact: number;
}

export interface SecurityHeaderCheck {
  name: string;
  label: string;
  present: boolean;
  value: string | null;
  status: 'pass' | 'warning' | 'missing';
  recommendation: string;
}

export interface RedirectHop {
  url: string;
  status: number;
  location?: string | null;
}

export interface SslInfo {
  available: boolean;
  valid: boolean;
  issuer: string | null;
  subject: string | null;
  protocol: string | null;
  cipher: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  subjectAltNames: string[];
  authorized: boolean;
  authorizationError: string | null;
}

export interface DnsInfo {
  resolved: boolean;
  ipv4: string[];
  ipv6: string[];
  mx: string[];
  ns: string[];
  cname: string[];
  txtCount: number;
}

export interface DomainInfo {
  available: boolean;
  domain: string;
  registrar: string | null;
  createdAt: string | null;
  expiresAt: string | null;
  updatedAt: string | null;
  ageDays: number | null;
  status: string[];
  country: string | null;
}

export interface SiteMetadata {
  title: string | null;
  description: string | null;
  siteName: string | null;
  faviconUrl: string | null;
  ogImageUrl: string | null;
  canonicalUrl: string | null;
  language: string | null;
  hasPasswordForm: boolean;
  hasExternalMetaRefresh: boolean;
  externalMetaRefreshTarget: string | null;
  contentType: string | null;
  server: string | null;
  poweredBy: string | null;
  statusCode: number | null;
  statusText: string | null;
  responseTimeMs: number | null;
  contentLengthBytes: number | null;
}

export interface PillarScore {
  id: 'protocol' | 'structure' | 'ssl' | 'headers' | 'reputation';
  label: string;
  score: number;
  maxScore: number;
}

export interface RiskCategoryBreakdown {
  id: 'phishing' | 'malware' | 'encryption' | 'headers' | 'domain';
  label: string;
  riskPercent: number;
  status: 'safe' | 'warning' | 'danger';
  reason: string;
}

export interface MalwareIndicator {
  id: string;
  label: string;
  severity: 'pass' | 'warning' | 'danger';
  detail: string;
}

export interface MalwareScanResult {
  status: 'clean' | 'suspicious' | 'malicious';
  statusLabel: string;
  riskPercent: number;
  summary: string;
  checksPerformed: number;
  threatsDetected: number;
  indicators: MalwareIndicator[];
}

export interface ScanResult {
  id: string;
  inputUrl: string;
  normalizedUrl: string;
  finalUrl: string;
  hostname: string;
  protocol: string;
  port: string | null;
  pathname: string;
  scannedAt: string;
  durationMs: number;
  verdict: VerdictLevel;
  verdictLabel: string;
  verdictSummary: string;
  score: number;
  grade: string;
  reachable: boolean;
  reachabilityNote: string | null;
  blockedForSafety: boolean;
  findings: Finding[];
  pillars: PillarScore[];
  riskBreakdown: RiskCategoryBreakdown[];
  malware: MalwareScanResult;
  headers: SecurityHeaderCheck[];
  redirects: RedirectHop[];
  ssl: SslInfo;
  dns: DnsInfo;
  domain: DomainInfo;
  metadata: SiteMetadata;
}

export interface HistoryEntry {
  id: string;
  result: ScanResult;
}

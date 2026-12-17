export type Severity = 'High' | 'Medium' | 'Low' | 'Info';

export type Confidence = 'High' | 'Medium' | 'Low';

export type FindingStatus = 'detected' | 'not_detected' | 'not_tested' | 'inconclusive';

export type ModuleId =
  | 'scope'
  | 'recon'
  | 'tls'
  | 'headers'
  | 'cookies'
  | 'cors'
  | 'exposure'
  | 'api';

export interface FindingReference {
  label: string;
  url: string;
}

export interface Finding {
  id: string;
  ruleId: string;
  module: ModuleId;
  owaspCategory: string;
  title: string;
  affectedUrl: string;
  status: FindingStatus;
  severity: Severity;
  confidence: Confidence;
  description: string;
  evidence: string;
  impact: string;
  remediation: string;
  traceRequestIds: string[];
  references: FindingReference[];
}

export interface SafetyConfig {
  rateLimitMs: number;
  timeoutMs: number;
  maxResponseBytes: number;
  maxRedirects: number;
  userAgent: string;
  authorizationConfirmed: boolean;
  authorizationNote: string;
  useServerAuth: boolean;
}

export interface ScopeConfig {
  targets: string[];
  extraPaths: string[];
  allowlistedHosts: string[];
  allowSubdomains: boolean;
  blockOutOfScopeRedirects: boolean;
}

export interface TlsVersionProbe {
  version: 'TLSv1' | 'TLSv1.1' | 'TLSv1.2' | 'TLSv1.3';
  accepted: boolean | null; // null = inconclusive (e.g. client/OpenSSL policy or network failure)
  note: string;
}

export interface TlsInfo {
  protocol: string;
  cipher?: string;
  subject?: string;
  issuer?: string;
  validFrom?: string;
  validTo?: string;
  daysRemaining?: number;
  authorized: boolean;
  authorizationError?: string;
  acceptedProtocols?: TlsVersionProbe[];
}

export interface CookieAuditItem {
  name: string;
  valueRedacted: '[REDACTED]';
  category: 'session_like' | 'preference_or_non_session';
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
  path: string | null;
  domain: string | null;
}

export interface CorsObservation {
  url: string;
  testOrigin: string;
  allowOrigin: string | null;
  allowCredentials: string | null;
  allowMethods: string | null;
  preflightStatus: number | null;
  requestId?: string;
}

export interface ExposureCheckItem {
  path: string;
  url: string;
  status: number | null;
  contentType?: string;
  present: boolean;
  confirmedByContent: boolean;
  excerpt: string;
  requestId?: string;
  note?: string;
}

export interface HttpTraceEntry {
  requestId: string;
  timestamp: string;
  method: string;
  url: string;
  status: number | null;
  latencyMs: number;
  responseBytes: number;
  authHeaderSent?: boolean;
  note: string;
}

export interface ModuleOutcome {
  module: ModuleId;
  label: string;
  enabled: boolean;
  status: FindingStatus;
  findingsCount: number;
  summary: string;
  limitation: string;
}

export interface TargetReconSummary {
  requestedUrl: string;
  normalizedUrl: string;
  finalUrl: string;
  statusCode: number | null;
  title: string | null;
  serverHeader: string | null;
  poweredByHeader: string | null;
  authWallDetected: boolean;
  redirectChain: { from: string; to: string; status: number; blocked: boolean; reason?: string }[];
  tls: TlsInfo | null;
  cookies: CookieAuditItem[];
  corsChecks: CorsObservation[];
  exposures: ExposureCheckItem[];
}

export interface ScanReport {
  scanId: string;
  toolName: string;
  toolVersion: string;
  mode: 'live' | 'lab' | 'passive';
  isSimulated: boolean;
  simulationLabel?: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  aborted: boolean;
  scope: ScopeConfig;
  safety: SafetyConfig;
  modulesExecuted: ModuleOutcome[];
  targetSummaries: TargetReconSummary[];
  findings: Finding[];
  traceLog: HttpTraceEntry[];
  limitations: string[];
  notes: string[];
}

export interface AssessmentRequest {
  mode: 'live' | 'lab';
  labId?: string;
  scope: ScopeConfig;
  safety: SafetyConfig;
  enabledModules: ModuleId[];
  openApiSpec?: string;
}

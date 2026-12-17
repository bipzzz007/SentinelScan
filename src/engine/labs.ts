import {
  analyzeCookies,
  analyzeCors,
  analyzeExposure,
  analyzeHeaders,
  analyzeOpenApiSpec,
  analyzePassiveResponseSignals,
  analyzeTls,
  confirmExposureContent,
  deduplicateAndAssignIds,
  SCANNER_LIMITATIONS,
} from './analyzers';
import { validateTargetAgainstScope } from './scope';
import {
  CorsObservation,
  ExposureCheckItem,
  Finding,
  FindingStatus,
  HttpTraceEntry,
  ModuleId,
  ModuleOutcome,
  SafetyConfig,
  ScanReport,
  ScopeConfig,
  TargetReconSummary,
  TlsInfo,
} from '../types/scanner';

export interface LabProfile {
  id: string;
  name: string;
  subtitle: string;
  targetUrl: string;
  allowlistedHost: string;
  statusCode: number;
  title: string;
  headers: Record<string, string>;
  setCookies: string[];
  corsChecks: Omit<CorsObservation, 'requestId'>[];
  tls: TlsInfo | null;
  redirectHop?: {
    from: string;
    to: string;
    status: number;
  };
  exposures: Omit<ExposureCheckItem, 'requestId' | 'confirmedByContent'>[];
  extraPages: { path: string; status: number; bodyText: string }[];
  openApiSpec: string;
}

export const SAMPLE_OPENAPI_JUICESHOP = JSON.stringify(
  {
    openapi: '3.0.3',
    info: {
      title: 'OWASP Juice Shop Lab API (Excerpt)',
      version: '15.0.0-lab',
    },
    servers: [
      { url: 'http://juice-shop.lab.example/api', description: 'Lab HTTP endpoint' },
      { url: 'https://juice-shop.lab.example/api', description: 'Lab HTTPS endpoint' },
    ],
    components: {
      securitySchemes: {
        ApiKeyQuery: {
          type: 'apiKey',
          in: 'query',
          name: 'token',
        },
      },
      schemas: {
        UserAccount: {
          type: 'object',
          properties: {
            id: { type: 'integer' },
            email: { type: 'string' },
            passwordHash: { type: 'string' },
          },
        },
      },
    },
    paths: {
      '/Users': {
        get: { summary: 'List registered users (missing security block)' },
      },
      '/Products': {
        get: { summary: 'Catalog items', security: [] },
      },
      '/BasketItems': {
        post: { summary: 'Add item to basket' },
      },
    },
  },
  null,
  2
);

export const LAB_PROFILES: LabProfile[] = [
  {
    id: 'juice-shop-lab',
    name: 'OWASP Juice Shop (Simulated Dry-Run)',
    subtitle: 'Training fixture with missing CSP/HSTS, reflected CORS on /api/Users, preference vs session cookies, and static OpenAPI spec.',
    targetUrl: 'https://juice-shop.lab.example',
    allowlistedHost: 'juice-shop.lab.example',
    statusCode: 200,
    title: 'OWASP Juice Shop',
    headers: {
      server: 'Express/4.18.2',
      'x-powered-by': 'Express',
      'content-type': 'text/html; charset=utf-8',
    },
    setCookies: [
      'language=en; Path=/',
      'session_token=simulated-lab-secret-never-stored; Path=/; SameSite=None',
    ],
    corsChecks: [
      {
        url: 'https://juice-shop.lab.example/',
        testOrigin: 'https://untrusted-origin-check.example',
        allowOrigin: 'https://untrusted-origin-check.example',
        allowCredentials: 'true',
        allowMethods: 'GET, POST, OPTIONS',
        preflightStatus: 204,
      },
      {
        url: 'https://juice-shop.lab.example/api/Users',
        testOrigin: 'https://untrusted-origin-check.example',
        allowOrigin: 'https://untrusted-origin-check.example',
        allowCredentials: 'true',
        allowMethods: 'GET, POST, PUT, DELETE, OPTIONS',
        preflightStatus: 204,
      },
    ],
    tls: {
      protocol: 'TLSv1.2',
      cipher: 'ECDHE-RSA-AES128-GCM-SHA256',
      subject: 'CN=juice-shop.lab.example',
      issuer: 'CN=Lab Internal CA',
      validFrom: '2026-01-01T00:00:00Z',
      validTo: '2027-06-01T00:00:00Z',
      daysRemaining: 168,
      authorized: true,
      acceptedProtocols: [
        { version: 'TLSv1', accepted: false, note: 'Rejected' },
        { version: 'TLSv1.1', accepted: true, note: 'Server accepted TLSv1.1' },
        { version: 'TLSv1.2', accepted: true, note: 'Server accepted TLSv1.2' },
        { version: 'TLSv1.3', accepted: false, note: 'Not negotiated' },
      ],
    },
    exposures: [
      {
        path: '/robots.txt',
        url: 'https://juice-shop.lab.example/robots.txt',
        status: 200,
        contentType: 'text/plain',
        present: true,
        excerpt: 'User-agent: *\nDisallow: /ftp\nDisallow: /admin',
      },
      {
        path: '/.well-known/security.txt',
        url: 'https://juice-shop.lab.example/.well-known/security.txt',
        status: 200,
        contentType: 'text/html',
        present: true,
        excerpt: '<!doctype html><html><body>Page Not Found</body></html>',
      },
    ],
    extraPages: [
      { path: '/api/Users', status: 401, bodyText: '{"error":"Authentication required"}' },
    ],
    openApiSpec: SAMPLE_OPENAPI_JUICESHOP,
  },
  {
    id: 'northbridge-staging',
    name: 'Northbridge Fintech Staging (Simulated Dry-Run)',
    subtitle: 'Partial hardening fixture with expiring TLS cert, inconclusive TLS 1.0 probe, unsafe-inline CSP, and out-of-scope SSO redirect.',
    targetUrl: 'https://staging.northbridge.example',
    allowlistedHost: 'staging.northbridge.example',
    statusCode: 200,
    title: 'Northbridge Staging Portal',
    headers: {
      server: 'nginx/1.24.0',
      'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'self'",
      'strict-transport-security': 'max-age=86400',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'content-type': 'text/html; charset=utf-8',
    },
    setCookies: [
      'nb_pref=compact; Path=/; Secure; HttpOnly; SameSite=Lax',
      'nb_sid=simulated-session-value; Path=/; Secure; SameSite=Lax',
    ],
    corsChecks: [
      {
        url: 'https://staging.northbridge.example/',
        testOrigin: 'https://untrusted-origin-check.example',
        allowOrigin: null,
        allowCredentials: null,
        allowMethods: null,
        preflightStatus: 204,
      },
    ],
    tls: {
      protocol: 'TLSv1.3',
      cipher: 'TLS_AES_256_GCM_SHA384',
      subject: 'CN=staging.northbridge.example',
      issuer: "CN=Let's Encrypt R10",
      validFrom: '2026-09-29T00:00:00Z',
      validTo: '2026-12-28T00:00:00Z',
      daysRemaining: 13,
      authorized: true,
      acceptedProtocols: [
        { version: 'TLSv1', accepted: null, note: 'Local OpenSSL security policy restricts probing' },
        { version: 'TLSv1.1', accepted: false, note: 'Rejected' },
        { version: 'TLSv1.2', accepted: true, note: 'Accepted' },
        { version: 'TLSv1.3', accepted: true, note: 'Accepted' },
      ],
    },
    redirectHop: {
      from: 'https://staging.northbridge.example/sso',
      to: 'https://sso.external-vendor.example/login',
      status: 302,
    },
    exposures: [
      {
        path: '/robots.txt',
        url: 'https://staging.northbridge.example/robots.txt',
        status: 200,
        contentType: 'text/plain',
        present: true,
        excerpt: 'User-agent: *\nDisallow: /metrics',
      },
      {
        path: '/.well-known/security.txt',
        url: 'https://staging.northbridge.example/.well-known/security.txt',
        status: 200,
        contentType: 'text/plain',
        present: true,
        excerpt: 'Contact: mailto:security@northbridge.example\nExpires: 2027-06-01T00:00:00Z',
      },
    ],
    extraPages: [
      { path: '/admin', status: 403, bodyText: 'Forbidden' },
    ],
    openApiSpec: '',
  },
  {
    id: 'aegis-hardened',
    name: 'Aegis Hardened Baseline (Simulated Dry-Run)',
    subtitle: 'Reference compliant baseline verifying zero false positives across headers, TLS 1.2/1.3, cookies, CORS, and OpenAPI.',
    targetUrl: 'https://portal.aegis-baseline.example',
    allowlistedHost: 'portal.aegis-baseline.example',
    statusCode: 200,
    title: 'Aegis Customer Portal',
    headers: {
      'content-security-policy': "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'no-referrer',
      'permissions-policy': 'geolocation=(), camera=(), microphone=()',
      'content-type': 'text/html; charset=utf-8',
    },
    setCookies: [
      '__Host-sid=simulated-hardened-token; Path=/; Secure; HttpOnly; SameSite=Strict',
    ],
    corsChecks: [
      {
        url: 'https://portal.aegis-baseline.example/',
        testOrigin: 'https://untrusted-origin-check.example',
        allowOrigin: null,
        allowCredentials: null,
        allowMethods: null,
        preflightStatus: 204,
      },
    ],
    tls: {
      protocol: 'TLSv1.2',
      cipher: 'ECDHE-RSA-AES256-GCM-SHA384',
      subject: 'CN=portal.aegis-baseline.example',
      issuer: 'CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1',
      validFrom: '2026-06-01T00:00:00Z',
      validTo: '2027-06-01T00:00:00Z',
      daysRemaining: 168,
      authorized: true,
      acceptedProtocols: [
        { version: 'TLSv1', accepted: false, note: 'Rejected' },
        { version: 'TLSv1.1', accepted: false, note: 'Rejected' },
        { version: 'TLSv1.2', accepted: true, note: 'Accepted' },
        { version: 'TLSv1.3', accepted: true, note: 'Accepted' },
      ],
    },
    exposures: [
      {
        path: '/robots.txt',
        url: 'https://portal.aegis-baseline.example/robots.txt',
        status: 200,
        contentType: 'text/plain',
        present: true,
        excerpt: 'User-agent: *\nAllow: /',
      },
      {
        path: '/.well-known/security.txt',
        url: 'https://portal.aegis-baseline.example/.well-known/security.txt',
        status: 200,
        contentType: 'text/plain',
        present: true,
        excerpt: 'Contact: mailto:psirt@aegis-baseline.example\nExpires: 2027-12-31T23:59:59Z',
      },
    ],
    extraPages: [],
    openApiSpec: JSON.stringify(
      {
        openapi: '3.0.3',
        info: { title: 'Aegis Hardened API', version: '2.1.0' },
        servers: [{ url: 'https://portal.aegis-baseline.example/v2' }],
        components: {
          securitySchemes: {
            BearerJWT: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' },
          },
        },
        security: [{ BearerJWT: [] }],
        paths: {
          '/account/summary': { get: { summary: 'Get authenticated summary' } },
        },
      },
      null,
      2
    ),
  },
];

export function runSimulatedLabScan(
  lab: LabProfile,
  scope: ScopeConfig,
  safety: SafetyConfig,
  enabledModules: ModuleId[],
  customOpenApiSpec?: string
): ScanReport {
  const startedAt = new Date().toISOString();
  const scanId = `SIM-${Date.now().toString(36).toUpperCase()}`;
  const rawFindings: Finding[] = [];
  const traceLog: HttpTraceEntry[] = [];
  const notes: string[] = [
    `SIMULATED DRY-RUN: Executed against deterministic training fixture "${lab.name}" (${lab.targetUrl}). No live network traffic was sent.`,
  ];

  let reqCounter = 0;
  const addTrace = (entry: Omit<HttpTraceEntry, 'requestId'>): string => {
    reqCounter += 1;
    const requestId = `REQ-${String(reqCounter).padStart(3, '0')}`;
    traceLog.push({ requestId, ...entry });
    return requestId;
  };

  const effectiveScope: ScopeConfig = {
    ...scope,
    targets: scope.targets.length > 0 ? scope.targets : [lab.targetUrl],
    allowlistedHosts:
      scope.allowlistedHosts.length > 0 ? scope.allowlistedHosts : [lab.allowlistedHost],
  };

  const targetSummaries: TargetReconSummary[] = [];
  const validation = validateTargetAgainstScope(lab.targetUrl, effectiveScope, {
    allowLabDomains: true,
  });

  const inconclusiveModules = new Set<ModuleId>();

  if (!validation.valid || !validation.normalizedUrl) {
    notes.push(`Scope validation rejected target: ${validation.error}`);
    inconclusiveModules.add('scope');
  } else {
    const isHttps = validation.normalizedUrl.startsWith('https://');
    const redirectChain: TargetReconSummary['redirectChain'] = [];

    if (lab.redirectHop) {
      const redirValidation = validateTargetAgainstScope(lab.redirectHop.to, effectiveScope, {
        allowLabDomains: true,
      });
      redirectChain.push({
        from: lab.redirectHop.from,
        to: lab.redirectHop.to,
        status: lab.redirectHop.status,
        blocked: !redirValidation.valid,
        reason: redirValidation.valid ? undefined : redirValidation.error,
      });
      if (!redirValidation.valid) {
        notes.push(`Blocked out-of-scope redirect to ${lab.redirectHop.to}`);
        inconclusiveModules.add('scope');
      }
    }

    const primaryReqId = addTrace({
      timestamp: startedAt,
      method: 'GET',
      url: validation.normalizedUrl,
      status: lab.statusCode,
      latencyMs: 18,
      responseBytes: 4280,
      note: '[Simulated] Primary document GET',
    });

    if (enabledModules.includes('headers') || enabledModules.includes('recon')) {
      const headerFindings = analyzeHeaders(validation.normalizedUrl, lab.headers, isHttps, [primaryReqId]);
      for (const f of headerFindings) {
        if (enabledModules.includes(f.module)) {
          rawFindings.push(f);
        }
      }
    }

    let authWallDetected = false;
    for (const page of lab.extraPages) {
      const pageUrl = new URL(page.path, validation.normalizedUrl).toString();
      const pageReqId = addTrace({
        timestamp: startedAt,
        method: 'GET',
        url: pageUrl,
        status: page.status,
        latencyMs: 12,
        responseBytes: page.bodyText.length,
        note: `[Simulated] Extra in-scope path (${page.path})`,
      });
      const sig = analyzePassiveResponseSignals(pageUrl, page.status, page.bodyText, null, [pageReqId]);
      if (sig.authWallDetected) {
        authWallDetected = true;
        inconclusiveModules.add('recon');
      }
      if (enabledModules.includes('recon')) {
        rawFindings.push(...sig.findings);
      }
    }

    let auditedCookies: TargetReconSummary['cookies'] = [];
    if (enabledModules.includes('cookies')) {
      const cookieResult = analyzeCookies(validation.normalizedUrl, lab.setCookies, isHttps, [primaryReqId]);
      auditedCookies = cookieResult.cookies;
      rawFindings.push(...cookieResult.findings);
    }

    const corsChecks: CorsObservation[] = [];
    if (enabledModules.includes('cors')) {
      for (const c of lab.corsChecks) {
        const corsReqId = addTrace({
          timestamp: new Date(Date.now() + 120).toISOString(),
          method: 'OPTIONS',
          url: c.url,
          status: c.preflightStatus,
          latencyMs: 14,
          responseBytes: 0,
          note: `[Simulated] Safe CORS preflight check (Origin: ${c.testOrigin})`,
        });
        const obs: CorsObservation = { ...c, requestId: corsReqId };
        corsChecks.push(obs);
        rawFindings.push(...analyzeCors(c.url, obs, [corsReqId]));
      }
    }

    if (enabledModules.includes('tls')) {
      const tlsReqId = addTrace({
        timestamp: new Date(Date.now() + 180).toISOString(),
        method: 'TLS',
        url: `${validation.hostname}:443`,
        status: 200,
        latencyMs: 22,
        responseBytes: 0,
        note: `[Simulated] TLS probe (${lab.tls?.acceptedProtocols?.map((p) => `${p.version}=${p.accepted === true ? 'accepted' : p.accepted === false ? 'rejected' : 'inconclusive'}`).join(', ') ?? lab.tls?.protocol})`,
      });
      const tlsRes = analyzeTls(validation.normalizedUrl, lab.tls, isHttps, [primaryReqId, tlsReqId]);
      rawFindings.push(...tlsRes.findings);
      if (tlsRes.probeInconclusive) {
        inconclusiveModules.add('tls');
      }
    }

    const exposures: ExposureCheckItem[] = [];
    if (enabledModules.includes('exposure')) {
      for (const exp of lab.exposures) {
        const conf = confirmExposureContent(exp.path, exp.status, exp.contentType, exp.excerpt);
        const expReqId = addTrace({
          timestamp: new Date(Date.now() + 240).toISOString(),
          method: 'GET',
          url: exp.url,
          status: exp.status,
          latencyMs: 11,
          responseBytes: exp.excerpt.length,
          note: `[Simulated] Exposure check (${exp.path}): ${conf.reason}`,
        });
        exposures.push({
          ...exp,
          confirmedByContent: conf.confirmed,
          requestId: expReqId,
          note: conf.reason,
        });
      }
      rawFindings.push(...analyzeExposure(validation.normalizedUrl, exposures));
    }

    if (enabledModules.includes('api')) {
      const specToInspect = customOpenApiSpec?.trim() ? customOpenApiSpec : lab.openApiSpec;
      if (specToInspect) {
        const apiReqId = addTrace({
          timestamp: new Date(Date.now() + 290).toISOString(),
          method: 'OPENAPI',
          url: `${validation.normalizedUrl}/openapi.json (simulated fixture)`,
          status: 200,
          latencyMs: 3,
          responseBytes: specToInspect.length,
          note: '[Simulated] Passive OpenAPI schema analysis',
        });
        const apiResult = analyzeOpenApiSpec(specToInspect, validation.normalizedUrl, [apiReqId]);
        if (apiResult.valid) {
          rawFindings.push(...apiResult.findings);
          notes.push(`Passively inspected OpenAPI spec "${apiResult.title}" (${apiResult.endpointsCount} operations).`);
        } else {
          inconclusiveModules.add('api');
        }
      }
    }

    targetSummaries.push({
      requestedUrl: lab.targetUrl,
      normalizedUrl: validation.normalizedUrl,
      finalUrl: validation.normalizedUrl,
      statusCode: lab.statusCode,
      title: lab.title,
      serverHeader: lab.headers['server'] ?? null,
      poweredByHeader: lab.headers['x-powered-by'] ?? null,
      authWallDetected,
      redirectChain,
      tls: enabledModules.includes('tls') ? lab.tls : null,
      cookies: auditedCookies,
      corsChecks,
      exposures,
    });
  }

  const findings = deduplicateAndAssignIds(rawFindings);
  const completedAt = new Date(Date.now() + 45).toISOString();

  const moduleMeta: { id: ModuleId; label: string; limitation: string }[] = [
    { id: 'scope', label: 'Target & Scope Validation', limitation: 'Validates URL syntax, allowlists, and redirect confinement before requests run.' },
    { id: 'recon', label: 'HTTP Reconnaissance', limitation: 'Passive header, auth-wall, and title observation only; does not crawl dynamically.' },
    { id: 'tls', label: 'TLS Certificate & Protocol', limitation: 'Evaluates TLS 1.0/1.1 acceptance and certificate expiry; marks inconclusive if probes cannot run.' },
    { id: 'headers', label: 'Security Headers', limitation: 'Checks response header presence and basic directives; cannot verify runtime JS CSP nonces.' },
    { id: 'cookies', label: 'Cookie Attribute Review', limitation: 'Consolidates attribute issues per cookie; cookie values are redacted and never stored.' },
    { id: 'cors', label: 'CORS Configuration', limitation: 'Sends benign untrusted Origin to landing and API paths; regex allowlists need manual review.' },
    { id: 'exposure', label: 'Public Exposure Checks', limitation: 'Checks robots.txt and /.well-known/security.txt with soft-404 content confirmation.' },
    { id: 'api', label: 'OpenAPI Passive Audit', limitation: 'Analyses OpenAPI JSON passively (static findings capped at Low/Info).' },
  ];

  const modulesExecuted: ModuleOutcome[] = moduleMeta.map((m) => {
    const enabled = m.id === 'scope' || enabledModules.includes(m.id);
    if (!enabled) {
      return {
        module: m.id,
        label: m.label,
        enabled: false,
        status: 'not_tested',
        findingsCount: 0,
        summary: 'Module disabled by operator configuration.',
        limitation: m.limitation,
      };
    }
    if (m.id === 'api' && !customOpenApiSpec?.trim() && !lab.openApiSpec.trim()) {
      return {
        module: m.id,
        label: m.label,
        enabled: true,
        status: 'not_tested',
        findingsCount: 0,
        summary: 'No OpenAPI specification provided for this target.',
        limitation: m.limitation,
      };
    }

    const modFindings = findings.filter((f) => f.module === m.id);
    let status: FindingStatus = modFindings.length > 0 ? 'detected' : 'not_detected';
    if (inconclusiveModules.has(m.id) && (modFindings.length === 0 || modFindings.every((f) => f.status === 'inconclusive'))) {
      status = 'inconclusive';
    }

    return {
      module: m.id,
      label: m.label,
      enabled: true,
      status,
      findingsCount: modFindings.length,
      summary:
        status === 'inconclusive'
          ? 'Partial or inconclusive observation (e.g. legacy TLS probe restricted or auth wall encountered).'
          : modFindings.length > 0
          ? `${modFindings.length} finding(s) recorded.`
          : 'No misconfigurations detected by passive checks.',
      limitation: m.limitation,
    };
  });

  return {
    scanId,
    toolName: 'SentinelScan',
    toolVersion: '1.1.0',
    mode: 'lab',
    isSimulated: true,
    simulationLabel: 'SIMULATED TRAINING LAB DRY-RUN (NOT A LIVE NETWORK SCAN)',
    startedAt,
    completedAt,
    durationMs: 45,
    aborted: false,
    scope: effectiveScope,
    safety,
    modulesExecuted,
    targetSummaries,
    findings,
    traceLog,
    limitations: SCANNER_LIMITATIONS,
    notes,
  };
}

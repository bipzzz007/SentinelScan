import {
  CookieAuditItem,
  CorsObservation,
  ExposureCheckItem,
  Finding,
  TlsInfo,
} from '../types/scanner';

const REFS = {
  csp: { label: 'OWASP Content Security Policy Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html' },
  headers: { label: 'OWASP HTTP Security Response Headers', url: 'https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html' },
  hsts: { label: 'RFC 6797 — HTTP Strict Transport Security', url: 'https://datatracker.ietf.org/doc/html/rfc6797' },
  cookies: { label: 'OWASP Session Management & Cookie Security', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html' },
  cors: { label: 'MDN Cross-Origin Resource Sharing (CORS)', url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS' },
  tls: { label: 'OWASP Transport Layer Security Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html' },
  securityTxt: { label: 'RFC 9116 — security.txt Standard', url: 'https://datatracker.ietf.org/doc/html/rfc9116' },
  api: { label: 'OWASP API Security Top 10', url: 'https://owasp.org/API-Security/' },
};

export const SCANNER_LIMITATIONS: string[] = [
  'SentinelScan performs passive, non-destructive configuration and transport checks; it does not execute active exploit payloads (XSS, SQLi injection, or open-redirect exploitation) against live applications.',
  'Static OpenAPI specification checks reflect documented schema posture only and cannot prove whether runtime API gateways enforce authentication or authorization.',
  'Pages returning HTTP 401/403 or redirecting to login forms without configured credentials cannot be inspected beyond the authentication boundary.',
  'TLS 1.0/1.1 acceptance probes depend on underlying OpenSSL/runtime cipher policies; when a legacy handshake cannot be initiated locally, the check is reported as Inconclusive rather than Not Detected.',
];

export function computeStableFindingId(ruleId: string, affectedUrl: string, module: string): string {
  const input = `${module}::${ruleId}::${affectedUrl}`;
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  const hex = (hash >>> 0).toString(16).toUpperCase().padStart(8, '0');
  return `SS-${hex}`;
}

export function normalizeHeadersMap(rawHeaders: Record<string, string | string[] | undefined>): Record<string, string> {
  const normalized: Record<string, string> = {};
  for (const [key, val] of Object.entries(rawHeaders)) {
    if (val === undefined) continue;
    normalized[key.toLowerCase()] = Array.isArray(val) ? val.join(', ') : val;
  }
  return normalized;
}

export function parseRawHeadersBlock(rawText: string): {
  headers: Record<string, string>;
  setCookies: string[];
} {
  const headers: Record<string, string> = {};
  const setCookies: string[] = [];

  for (const rawLine of rawText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('HTTP/')) continue;
    const sepIdx = line.indexOf(':');
    if (sepIdx <= 0) continue;
    const name = line.slice(0, sepIdx).trim().toLowerCase();
    const value = line.slice(sepIdx + 1).trim();
    if (name === 'set-cookie') {
      setCookies.push(value);
    } else if (headers[name]) {
      headers[name] = `${headers[name]}, ${value}`;
    } else {
      headers[name] = value;
    }
  }

  return { headers, setCookies };
}

function classifyCookieName(name: string): 'session_like' | 'preference_or_non_session' {
  const lower = name.toLowerCase();
  if (
    /^(lang|language|locale|theme|mode|tz|timezone|currency|cookie_?consent|gdpr|pref|ui_|sidebar|sort|layout)/.test(lower) ||
    /(preference|consent|locale|language|theme)$/.test(lower)
  ) {
    return 'preference_or_non_session';
  }
  return 'session_like';
}

export function parseSetCookieHeader(rawHeader: string): CookieAuditItem {
  const parts = rawHeader.split(';').map((p) => p.trim()).filter(Boolean);
  const nameValue = parts[0] || '';
  const eqIdx = nameValue.indexOf('=');
  const cookieName = eqIdx > 0 ? nameValue.slice(0, eqIdx).trim() : nameValue || '(unnamed)';

  let secure = false;
  let httpOnly = false;
  let sameSite: string | null = null;
  let path: string | null = null;
  let domain: string | null = null;

  for (const attr of parts.slice(1)) {
    const lower = attr.toLowerCase();
    if (lower === 'secure') {
      secure = true;
    } else if (lower === 'httponly') {
      httpOnly = true;
    } else if (lower.startsWith('samesite=')) {
      sameSite = attr.slice('samesite='.length).trim();
    } else if (lower.startsWith('path=')) {
      path = attr.slice('path='.length).trim();
    } else if (lower.startsWith('domain=')) {
      domain = attr.slice('domain='.length).trim();
    }
  }

  return {
    name: cookieName,
    valueRedacted: '[REDACTED]',
    category: classifyCookieName(cookieName),
    secure,
    httpOnly,
    sameSite,
    path,
    domain,
  };
}

export function analyzeHeaders(
  url: string,
  headersInput: Record<string, string | string[] | undefined>,
  isHttps: boolean,
  requestIds: string[] = []
): Finding[] {
  const headers = normalizeHeadersMap(headersInput);
  const findings: Finding[] = [];

  const csp = headers['content-security-policy'];
  const hasCspFrameAncestors = Boolean(csp && /frame-ancestors\s+/i.test(csp));

  if (!csp) {
    findings.push({
      id: '',
      ruleId: 'SS-HDR-CSP-MISSING',
      module: 'headers',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      title: 'Missing Content-Security-Policy (CSP) Header',
      affectedUrl: url,
      status: 'detected',
      severity: 'Medium',
      confidence: 'High',
      description: 'The HTTP response does not include a Content-Security-Policy header to restrict script, style, and framing sources.',
      evidence: 'Response header "Content-Security-Policy" was absent.',
      impact: 'Without a CSP, the browser lacks defense-in-depth restrictions against unexpected inline scripts or external resource loading.',
      remediation: "Configure a restrictive Content-Security-Policy header (e.g., default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'self').",
      traceRequestIds: requestIds,
      references: [REFS.csp, REFS.headers],
    });
  } else {
    const weakDirectives: string[] = [];
    if (/'unsafe-inline'/i.test(csp)) weakDirectives.push("'unsafe-inline'");
    if (/'unsafe-eval'/i.test(csp)) weakDirectives.push("'unsafe-eval'");
    if (/(?:default-src|script-src)\s+[^;]*\*/i.test(csp)) weakDirectives.push('wildcard (*) source');

    if (weakDirectives.length > 0) {
      findings.push({
        id: '',
        ruleId: 'SS-HDR-CSP-WEAK',
        module: 'headers',
        owaspCategory: 'A05:2021 Security Misconfiguration',
        title: 'Permissive Content-Security-Policy Directives',
        affectedUrl: url,
        status: 'detected',
        severity: 'Low',
        confidence: 'High',
        description: `A Content-Security-Policy header is present, but includes permissive directives (${weakDirectives.join(', ')}) that weaken script execution boundaries.`,
        evidence: `Content-Security-Policy: ${csp.slice(0, 260)}`,
        impact: 'Permissive CSP directives reduce the effectiveness of CSP as a defense-in-depth mitigation against script injection.',
        remediation: "Replace 'unsafe-inline' and 'unsafe-eval' with cryptographic nonces or hashes, and avoid wildcard (*) sources in script-src and default-src.",
        traceRequestIds: requestIds,
        references: [REFS.csp],
      });
    }
  }

  const hsts = headers['strict-transport-security'];
  if (isHttps && !hsts) {
    findings.push({
      id: '',
      ruleId: 'SS-HDR-HSTS-MISSING',
      module: 'headers',
      owaspCategory: 'A02:2021 Cryptographic Failures',
      title: 'Missing Strict-Transport-Security (HSTS) Header',
      affectedUrl: url,
      status: 'detected',
      severity: 'Medium',
      confidence: 'High',
      description: 'The HTTPS response omits the Strict-Transport-Security header, leaving first-visit downgrade opportunities unprotected.',
      evidence: 'HTTPS response did not contain a "Strict-Transport-Security" header.',
      impact: 'Clients navigating via plain HTTP links before caching HTTPS preference could be exposed to protocol downgrade interception.',
      remediation: 'Send "Strict-Transport-Security: max-age=31536000; includeSubDomains" on all HTTPS responses once TLS is verified across subdomains.',
      traceRequestIds: requestIds,
      references: [REFS.hsts, REFS.headers],
    });
  } else if (isHttps && hsts) {
    const maxAgeMatch = hsts.match(/max-age\s*=\s*(\d+)/i);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    if (maxAge < 15552000) {
      findings.push({
        id: '',
        ruleId: 'SS-HDR-HSTS-SHORT',
        module: 'headers',
        owaspCategory: 'A02:2021 Cryptographic Failures',
        title: 'Short HSTS max-age Duration',
        affectedUrl: url,
        status: 'detected',
        severity: 'Low',
        confidence: 'High',
        description: 'Strict-Transport-Security is configured with a max-age shorter than 6 months (15,552,000 seconds).',
        evidence: `Strict-Transport-Security: ${hsts}`,
        impact: 'Short HSTS durations expire quickly and weaken long-term protection against SSL stripping.',
        remediation: 'Increase max-age to at least 31536000 (1 year) and add includeSubDomains where appropriate.',
        traceRequestIds: requestIds,
        references: [REFS.hsts],
      });
    }
  }

  const xcto = headers['x-content-type-options'];
  if (!xcto || xcto.toLowerCase() !== 'nosniff') {
    findings.push({
      id: '',
      ruleId: 'SS-HDR-XCTO-MISSING',
      module: 'headers',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      title: 'Missing or Invalid X-Content-Type-Options Header',
      affectedUrl: url,
      status: 'detected',
      severity: 'Low',
      confidence: 'High',
      description: 'The response does not enforce MIME-type sniffing protection via "X-Content-Type-Options: nosniff".',
      evidence: xcto ? `X-Content-Type-Options: ${xcto}` : 'Header "X-Content-Type-Options" was absent.',
      impact: 'Permissive user agents may MIME-sniff non-script responses into executable content types.',
      remediation: 'Set "X-Content-Type-Options: nosniff" globally across application and static asset responses.',
      traceRequestIds: requestIds,
      references: [REFS.headers],
    });
  }

  const xfo = headers['x-frame-options'];
  if (!xfo && !hasCspFrameAncestors) {
    findings.push({
      id: '',
      ruleId: 'SS-HDR-FRAMING-MISSING',
      module: 'headers',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      title: 'Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)',
      affectedUrl: url,
      status: 'detected',
      severity: 'Low',
      confidence: 'High',
      description: 'Neither X-Frame-Options nor a CSP frame-ancestors directive was detected to govern page embedding.',
      evidence: 'Absent: X-Frame-Options and CSP frame-ancestors.',
      impact: 'Third-party origins could embed sensitive pages inside an iframe, exposing users to UI redressing (clickjacking).',
      remediation: "Add \"frame-ancestors 'self'\" (or 'none') in Content-Security-Policy and optionally \"X-Frame-Options: SAMEORIGIN\".",
      traceRequestIds: requestIds,
      references: [REFS.headers, REFS.csp],
    });
  }

  const referrerPolicy = headers['referrer-policy'];
  if (!referrerPolicy) {
    findings.push({
      id: '',
      ruleId: 'SS-HDR-REFERRER-MISSING',
      module: 'headers',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      title: 'Missing Referrer-Policy Header',
      affectedUrl: url,
      status: 'detected',
      severity: 'Info',
      confidence: 'High',
      description: 'The response omits a Referrer-Policy header, relying on browser default referrer behavior.',
      evidence: 'Header "Referrer-Policy" was absent.',
      impact: 'URL paths or query parameters may be exposed to external origins during cross-site navigation.',
      remediation: 'Configure "Referrer-Policy: strict-origin-when-cross-origin" or "no-referrer".',
      traceRequestIds: requestIds,
      references: [REFS.headers],
    });
  } else if (/unsafe-url/i.test(referrerPolicy)) {
    findings.push({
      id: '',
      ruleId: 'SS-HDR-REFERRER-UNSAFE',
      module: 'headers',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      title: 'Unsafe Referrer-Policy Configuration',
      affectedUrl: url,
      status: 'detected',
      severity: 'Low',
      confidence: 'High',
      description: 'Referrer-Policy is set to "unsafe-url", sending full paths and query strings on all cross-origin requests.',
      evidence: `Referrer-Policy: ${referrerPolicy}`,
      impact: 'Sensitive URL paths or tokens in query strings can leak to third-party servers.',
      remediation: 'Change Referrer-Policy to "strict-origin-when-cross-origin" or "no-referrer".',
      traceRequestIds: requestIds,
      references: [REFS.headers],
    });
  }

  if (!headers['permissions-policy']) {
    findings.push({
      id: '',
      ruleId: 'SS-HDR-PERMISSIONS-MISSING',
      module: 'headers',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      title: 'Missing Permissions-Policy Header',
      affectedUrl: url,
      status: 'detected',
      severity: 'Info',
      confidence: 'High',
      description: 'The response does not define a Permissions-Policy header to constrain browser hardware APIs.',
      evidence: 'Header "Permissions-Policy" was absent.',
      impact: 'Embedded frames or scripts are not explicitly restricted from requesting camera, microphone, or geolocation access.',
      remediation: 'Define a minimal Permissions-Policy such as "Permissions-Policy: geolocation=(), camera=(), microphone=()".',
      traceRequestIds: requestIds,
      references: [REFS.headers],
    });
  }

  if (headers['server'] || headers['x-powered-by']) {
    const hints = [
      headers['server'] ? `Server: ${headers['server']}` : null,
      headers['x-powered-by'] ? `X-Powered-By: ${headers['x-powered-by']}` : null,
    ].filter(Boolean);
    findings.push({
      id: '',
      ruleId: 'SS-RECON-TECH-HINT',
      module: 'recon',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      title: 'Server Technology Fingerprinting Headers Present',
      affectedUrl: url,
      status: 'detected',
      severity: 'Info',
      confidence: 'High',
      description: 'Response headers expose server or framework implementation hints.',
      evidence: hints.join(' | '),
      impact: 'Product and version banners aid passive reconnaissance of the technology stack.',
      remediation: 'Suppress or genericize Server and X-Powered-By headers at the reverse proxy or application middleware.',
      traceRequestIds: requestIds,
      references: [REFS.headers],
    });
  }

  return findings;
}

/**
 * Merges all attribute gaps for a single cookie into ONE root-cause finding (#3),
 * and scales severity by cookie category (session-like vs harmless preference cookie, #2).
 */
export function analyzeCookies(
  url: string,
  setCookieHeaders: string[],
  isHttps: boolean,
  requestIds: string[] = []
): { cookies: CookieAuditItem[]; findings: Finding[] } {
  const cookies = setCookieHeaders.map(parseSetCookieHeader);
  const findings: Finding[] = [];

  for (const cookie of cookies) {
    const gaps: string[] = [];
    if (!cookie.secure) gaps.push('missing Secure attribute');
    if (!cookie.httpOnly) gaps.push('missing HttpOnly attribute');
    if (!cookie.sameSite) {
      gaps.push('missing SameSite attribute');
    } else if (cookie.sameSite.toLowerCase() === 'none' && !cookie.secure) {
      gaps.push('SameSite=None configured without Secure');
    }

    if (gaps.length === 0) continue;

    const isPreference = cookie.category === 'preference_or_non_session';
    let severity: Finding['severity'];
    let confidence: Finding['confidence'];

    if (isPreference) {
      severity = cookie.sameSite?.toLowerCase() === 'none' && !cookie.secure ? 'Low' : 'Info';
      confidence = 'Medium';
    } else {
      const hasMajorGap =
        !cookie.secure ||
        !cookie.httpOnly ||
        (cookie.sameSite?.toLowerCase() === 'none' && !cookie.secure);
      severity = hasMajorGap ? (isHttps ? 'Medium' : 'Low') : 'Low';
      confidence = 'High';
    }

    const evidenceAttrs = [
      `Cookie: ${cookie.name}=[REDACTED]`,
      `Category=${isPreference ? 'preference/non-session' : 'session/application'}`,
      `Secure=${cookie.secure}`,
      `HttpOnly=${cookie.httpOnly}`,
      `SameSite=${cookie.sameSite ?? 'unset'}`,
      `Issues=[${gaps.join(', ')}]`,
    ].join('; ');

    findings.push({
      id: '',
      ruleId: `SS-COOKIE-HARDENING-${cookie.name}`,
      module: 'cookies',
      owaspCategory: 'A07:2021 Identification and Authentication Failures',
      title: `Cookie "${cookie.name}" Attribute Hardening Gaps (${gaps.length} issue${gaps.length > 1 ? 's' : ''})`,
      affectedUrl: url,
      status: 'detected',
      severity,
      confidence,
      description: isPreference
        ? `Cookie "${cookie.name}" appears to store a non-sensitive UI or locale preference, and exhibits: ${gaps.join('; ')}. Live cookie values are redacted and never stored.`
        : `Cookie "${cookie.name}" exhibits the following attribute hardening gaps: ${gaps.join('; ')}. Live cookie values are redacted and never stored.`,
      evidence: evidenceAttrs,
      impact: isPreference
        ? 'Low direct impact if the cookie holds non-sensitive UI state only; confirm no session or authorization data is stored in this cookie.'
        : 'Missing Secure, HttpOnly, or SameSite flags increase exposure of session or state cookies to network interception, script access, or cross-site request forgery.',
      remediation: isPreference
        ? 'Add Secure and SameSite=Lax if transmitted over HTTPS, and confirm the cookie never stores session identifiers.'
        : 'Set Secure, HttpOnly, and SameSite=Lax (or Strict) on session and authentication cookies.',
      traceRequestIds: requestIds,
      references: [REFS.cookies],
    });
  }

  return { cookies, findings };
}

export function analyzeCors(
  url: string,
  cors: CorsObservation,
  requestIds: string[] = []
): Finding[] {
  const findings: Finding[] = [];
  const acao = cors.allowOrigin?.trim() ?? null;
  const acac = cors.allowCredentials?.trim().toLowerCase() === 'true';
  const linkedIds = cors.requestId ? Array.from(new Set([...requestIds, cors.requestId])) : requestIds;

  if (!acao) {
    return findings;
  }

  if (acao === cors.testOrigin && acac) {
    findings.push({
      id: '',
      ruleId: 'SS-CORS-REFLECT-CREDS',
      module: 'cors',
      owaspCategory: 'A01:2021 Broken Access Control',
      title: 'Arbitrary Origin Reflection with Credentials Enabled',
      affectedUrl: url,
      status: 'detected',
      severity: 'High',
      confidence: 'High',
      description: 'The endpoint reflected an untrusted test Origin header verbatim in Access-Control-Allow-Origin while also setting Access-Control-Allow-Credentials: true.',
      evidence: `Sent Origin: ${cors.testOrigin} -> Access-Control-Allow-Origin: ${acao}; Access-Control-Allow-Credentials: true`,
      impact: 'Confirmed cross-origin exposure: third-party websites can trigger authenticated requests from a victim browser and read sensitive responses.',
      remediation: 'Validate the Origin header against a strict server-side allowlist of trusted origins and never reflect arbitrary origins with credentials.',
      traceRequestIds: linkedIds,
      references: [REFS.cors],
    });
  } else if (acao === '*' && acac) {
    findings.push({
      id: '',
      ruleId: 'SS-CORS-WILDCARD-CREDS',
      module: 'cors',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      title: 'Misconfigured Wildcard CORS with Credentials Header',
      affectedUrl: url,
      status: 'detected',
      severity: 'Medium',
      confidence: 'High',
      description: 'The response pairs Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.',
      evidence: `Access-Control-Allow-Origin: * | Access-Control-Allow-Credentials: true`,
      impact: 'Browsers reject this combination, and it indicates an unsafe or misconfigured CORS policy.',
      remediation: 'Remove Access-Control-Allow-Credentials: true on public wildcard endpoints, or use an explicit origin allowlist for authenticated routes.',
      traceRequestIds: linkedIds,
      references: [REFS.cors],
    });
  } else if (acao === cors.testOrigin) {
    findings.push({
      id: '',
      ruleId: 'SS-CORS-REFLECT-NOCREDS',
      module: 'cors',
      owaspCategory: 'A01:2021 Broken Access Control',
      title: 'Untrusted Origin Reflected in Access-Control-Allow-Origin',
      affectedUrl: url,
      status: 'detected',
      severity: 'Low',
      confidence: 'Medium',
      description: 'The endpoint echoed the untrusted test Origin header without Access-Control-Allow-Credentials: true.',
      evidence: `Sent Origin: ${cors.testOrigin} -> Access-Control-Allow-Origin: ${acao}`,
      impact: 'While browsers withhold cookies here, endpoints relying on IP or ambient network trust could still be read cross-origin.',
      remediation: 'Restrict Access-Control-Allow-Origin to known trusted origins or use "*" only for strictly public unauthenticated resources.',
      traceRequestIds: linkedIds,
      references: [REFS.cors],
    });
  } else if (acao === '*') {
    findings.push({
      id: '',
      ruleId: 'SS-CORS-WILDCARD-PUBLIC',
      module: 'cors',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      title: 'Wildcard Access-Control-Allow-Origin Policy',
      affectedUrl: url,
      status: 'detected',
      severity: 'Info',
      confidence: 'High',
      description: 'The endpoint responds with Access-Control-Allow-Origin: *, allowing any web origin to read unauthenticated responses.',
      evidence: `Access-Control-Allow-Origin: * (Allow-Credentials: ${cors.allowCredentials ?? 'absent'})`,
      impact: 'Appropriate only for intentionally public APIs; unsafe if the endpoint returns user-specific or network-restricted data.',
      remediation: 'Confirm this endpoint exposes only intentionally public data.',
      traceRequestIds: linkedIds,
      references: [REFS.cors],
    });
  }

  return findings;
}

/**
 * Evaluates TLS strictly by accepted legacy protocols (TLS 1.0 / 1.1) and certificate validity (#1).
 * Never flags TLS 1.2 itself. Reports inconclusive flag when legacy probes could not run.
 */
export function analyzeTls(
  url: string,
  tls: TlsInfo | null,
  isHttps: boolean,
  requestIds: string[] = []
): { findings: Finding[]; probeInconclusive: boolean } {
  const findings: Finding[] = [];
  if (!isHttps) {
    findings.push({
      id: '',
      ruleId: 'SS-TLS-PLAINTEXT',
      module: 'tls',
      owaspCategory: 'A02:2021 Cryptographic Failures',
      title: 'Target Assessed Over Unencrypted HTTP',
      affectedUrl: url,
      status: 'detected',
      severity: 'High',
      confidence: 'High',
      description: 'The target URL uses plain HTTP rather than HTTPS transport encryption.',
      evidence: `URL scheme is http:// (${url})`,
      impact: 'Traffic between client and server can be observed or modified in transit.',
      remediation: 'Enable TLS (HTTPS) with a trusted certificate and redirect all HTTP requests to HTTPS.',
      traceRequestIds: requestIds,
      references: [REFS.tls],
    });
    return { findings, probeInconclusive: false };
  }

  if (!tls) {
    return { findings, probeInconclusive: true };
  }

  if (!tls.authorized && tls.authorizationError) {
    findings.push({
      id: '',
      ruleId: 'SS-TLS-UNTRUSTED-CERT',
      module: 'tls',
      owaspCategory: 'A02:2021 Cryptographic Failures',
      title: 'TLS Certificate Trust Validation Failed',
      affectedUrl: url,
      status: 'detected',
      severity: 'High',
      confidence: 'High',
      description: 'The TLS handshake reported a certificate validation error against the standard trust store.',
      evidence: `TLS verification error: ${tls.authorizationError} (Subject: ${tls.subject ?? 'unknown'}, Issuer: ${tls.issuer ?? 'unknown'})`,
      impact: 'Clients cannot reliably verify server identity, exposing connections to interception or browser security warnings.',
      remediation: 'Install a valid certificate chain issued by a trusted Certificate Authority matching the target hostname.',
      traceRequestIds: requestIds,
      references: [REFS.tls],
    });
  }

  if (typeof tls.daysRemaining === 'number') {
    if (tls.daysRemaining < 0) {
      findings.push({
        id: '',
        ruleId: 'SS-TLS-CERT-EXPIRED',
        module: 'tls',
        owaspCategory: 'A02:2021 Cryptographic Failures',
        title: 'TLS Certificate Expired',
        affectedUrl: url,
        status: 'detected',
        severity: 'High',
        confidence: 'High',
        description: `The server TLS certificate expired ${Math.abs(tls.daysRemaining)} day(s) ago.`,
        evidence: `Valid To: ${tls.validTo ?? 'unknown'} (${tls.daysRemaining} days remaining)`,
        impact: 'Users receive blocking browser errors and automated clients fail TLS verification.',
        remediation: 'Renew and deploy a valid TLS certificate immediately and automate certificate renewal (e.g., ACME).',
        traceRequestIds: requestIds,
        references: [REFS.tls],
      });
    } else if (tls.daysRemaining <= 30) {
      findings.push({
        id: '',
        ruleId: 'SS-TLS-CERT-EXPIRING',
        module: 'tls',
        owaspCategory: 'A02:2021 Cryptographic Failures',
        title: 'TLS Certificate Expiring Within 30 Days',
        affectedUrl: url,
        status: 'detected',
        severity: 'Medium',
        confidence: 'High',
        description: `The server TLS certificate expires in ${tls.daysRemaining} day(s).`,
        evidence: `Valid To: ${tls.validTo ?? 'unknown'} (${tls.daysRemaining} days remaining)`,
        impact: 'Imminent certificate expiration can cause service outages and trust warnings.',
        remediation: 'Renew the TLS certificate before expiration and verify automated renewal jobs.',
        traceRequestIds: requestIds,
        references: [REFS.tls],
      });
    }
  }

  // Flag TLS 1.0 / 1.1 ONLY if explicitly accepted by the server; never flag TLS 1.2 itself
  const probes = tls.acceptedProtocols ?? [];
  const acceptedDeprecated = probes.filter(
    (p) => (p.version === 'TLSv1' || p.version === 'TLSv1.1') && p.accepted === true
  );
  const inconclusiveDeprecated = probes.some(
    (p) => (p.version === 'TLSv1' || p.version === 'TLSv1.1') && p.accepted === null
  );

  if (acceptedDeprecated.length > 0) {
    findings.push({
      id: '',
      ruleId: 'SS-TLS-LEGACY-ACCEPTED',
      module: 'tls',
      owaspCategory: 'A02:2021 Cryptographic Failures',
      title: `Server Accepts Deprecated TLS Protocol (${acceptedDeprecated.map((p) => p.version).join(', ')})`,
      affectedUrl: url,
      status: 'detected',
      severity: 'High',
      confidence: 'High',
      description: `Explicit TLS protocol probing confirmed the server accepts deprecated protocol version(s): ${acceptedDeprecated.map((p) => p.version).join(', ')}.`,
      evidence: probes.map((p) => `${p.version}: ${p.accepted === true ? 'ACCEPTED' : p.accepted === false ? 'REJECTED' : `INCONCLUSIVE (${p.note})`}`).join(' | '),
      impact: 'Supporting legacy TLS 1.0/1.1 allows downgrade attacks and weak cipher negotiation.',
      remediation: 'Disable TLS 1.0 and TLS 1.1 on the TLS terminator; permit TLS 1.2 and TLS 1.3 only.',
      traceRequestIds: requestIds,
      references: [REFS.tls],
    });
  } else if (
    probes.length === 0 &&
    tls.protocol &&
    /^(TLSv1(\.0)?|TLSv1\.1|SSLv)/i.test(tls.protocol)
  ) {
    findings.push({
      id: '',
      ruleId: 'SS-TLS-LEGACY-ACCEPTED',
      module: 'tls',
      owaspCategory: 'A02:2021 Cryptographic Failures',
      title: `Deprecated TLS Protocol Negotiated (${tls.protocol})`,
      affectedUrl: url,
      status: 'detected',
      severity: 'High',
      confidence: 'High',
      description: `The server negotiated ${tls.protocol}, which is deprecated due to known cryptographic weaknesses.`,
      evidence: `Negotiated protocol: ${tls.protocol}${tls.cipher ? ` | Cipher: ${tls.cipher}` : ''}`,
      impact: 'Legacy TLS versions are vulnerable to downgrade and padding oracle weaknesses.',
      remediation: 'Disable TLS 1.0 and TLS 1.1; support TLS 1.2 and TLS 1.3 with AEAD cipher suites only.',
      traceRequestIds: requestIds,
      references: [REFS.tls],
    });
  }

  return {
    findings,
    probeInconclusive: inconclusiveDeprecated && acceptedDeprecated.length === 0,
  };
}

/**
 * Confirms file existence by actual content signature & non-HTML content type to eliminate soft-404 false positives (#4).
 */
export function confirmExposureContent(
  path: string,
  status: number | null,
  contentType: string | undefined,
  body: string
): { confirmed: boolean; reason: string } {
  if (!status || status < 200 || status >= 300) {
    return { confirmed: false, reason: `HTTP ${status ?? 'unavailable'}` };
  }
  const trimmed = body.trim();
  const ct = (contentType ?? '').toLowerCase();
  const looksLikeHtml =
    ct.includes('text/html') ||
    /^<!doctype\s+html/i.test(trimmed) ||
    /^<html[\s>]/i.test(trimmed);

  if (looksLikeHtml) {
    return { confirmed: false, reason: 'Soft-404 or HTML fallback page detected (text/html).' };
  }

  if (path === '/robots.txt') {
    const validRobots = /^(user-agent|disallow|allow|sitemap)\s*:/im.test(trimmed);
    return validRobots
      ? { confirmed: true, reason: 'Confirmed robots.txt directives.' }
      : { confirmed: false, reason: '200 OK body lacked valid robots.txt directives.' };
  }

  if (path === '/.well-known/security.txt') {
    const validSecurityTxt = /^(contact|expires|encryption|policy|acknowledgments)\s*:/im.test(trimmed);
    return validSecurityTxt
      ? { confirmed: true, reason: 'Confirmed RFC 9116 security.txt fields.' }
      : { confirmed: false, reason: '200 OK body lacked RFC 9116 security.txt fields.' };
  }

  return { confirmed: trimmed.length > 0, reason: trimmed.length > 0 ? 'Non-HTML content confirmed.' : 'Empty body.' };
}

export function analyzeExposure(baseUrl: string, exposures: ExposureCheckItem[]): Finding[] {
  const findings: Finding[] = [];

  const robots = exposures.find((e) => e.path === '/robots.txt');
  if (robots && robots.confirmedByContent && robots.excerpt) {
    const sensitiveHints = robots.excerpt
      .split(/\r?\n/)
      .filter((line) => /^disallow\s*:/i.test(line.trim()))
      .map((line) => line.replace(/^disallow\s*:/i, '').trim())
      .filter((p) => /admin|backup|internal|private|config|debug|secret|staging|ftp/i.test(p));

    if (sensitiveHints.length > 0) {
      findings.push({
        id: '',
        ruleId: 'SS-EXP-ROBOTS-HINTS',
        module: 'exposure',
        owaspCategory: 'A05:2021 Security Misconfiguration',
        title: 'robots.txt Disallows Sensitive-Looking Paths',
        affectedUrl: robots.url,
        status: 'detected',
        severity: 'Info',
        confidence: 'Medium',
        description: 'The verified robots.txt file lists Disallow directives referencing administrative or internal-sounding paths. SentinelScan did not probe or crawl these paths.',
        evidence: `Disallow entries observed: ${sensitiveHints.slice(0, 6).join(', ')}`,
        impact: 'robots.txt is publicly readable and provides an unauthenticated directory map if server-side access controls are omitted.',
        remediation: 'Ensure all administrative and internal paths enforce server-side authentication rather than relying on robots.txt exclusion.',
        traceRequestIds: robots.requestId ? [robots.requestId] : [],
        references: [REFS.headers],
      });
    }
  }

  const securityTxt = exposures.find((e) => e.path === '/.well-known/security.txt');
  if (securityTxt && !securityTxt.confirmedByContent) {
    findings.push({
      id: '',
      ruleId: 'SS-EXP-SECURITYTXT-MISSING',
      module: 'exposure',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      title: 'Missing or Unverified /.well-known/security.txt Disclosure Policy',
      affectedUrl: `${baseUrl.replace(/\/$/, '')}/.well-known/security.txt`,
      status: 'detected',
      severity: 'Info',
      confidence: 'High',
      description: 'No valid RFC 9116 security.txt file was confirmed at /.well-known/security.txt (soft-404 HTML responses are excluded).',
      evidence: `GET /.well-known/security.txt status ${securityTxt.status ?? 'unavailable'} (${securityTxt.note ?? 'not confirmed'}).`,
      impact: 'Security researchers lack a standardized, authoritative contact channel for coordinated vulnerability disclosure.',
      remediation: 'Publish an RFC 9116 compliant /.well-known/security.txt file with Contact, Expires, and Policy fields.',
      traceRequestIds: securityTxt.requestId ? [securityTxt.requestId] : [],
      references: [REFS.securityTxt],
    });
  }

  return findings;
}

/**
 * Passive check for login walls (401/403 or login redirect) and accidental verbose error leakage (#7, passive #11).
 */
export function analyzePassiveResponseSignals(
  url: string,
  statusCode: number,
  bodyText: string,
  redirectLocation: string | null,
  requestIds: string[] = []
): { findings: Finding[]; authWallDetected: boolean } {
  const findings: Finding[] = [];
  const isLoginRedirect = Boolean(redirectLocation && /\/(login|signin|sign-in|auth|sso)\b/i.test(redirectLocation));
  const authWallDetected = statusCode === 401 || statusCode === 403 || isLoginRedirect;

  if (authWallDetected) {
    findings.push({
      id: '',
      ruleId: 'SS-RECON-AUTH-WALL',
      module: 'recon',
      owaspCategory: 'A07:2021 Identification and Authentication Failures',
      title: 'Endpoint Protected Behind Authentication Boundary',
      affectedUrl: url,
      status: 'inconclusive',
      severity: 'Info',
      confidence: 'High',
      description: 'This path returned an authentication challenge (HTTP 401/403 or redirect to login). Unauthenticated scanning cannot assess content behind the login boundary.',
      evidence: isLoginRedirect
        ? `HTTP ${statusCode} redirecting to ${redirectLocation}`
        : `HTTP ${statusCode} authentication required`,
      impact: 'Assessment coverage of authenticated views is incomplete unless server-side credentials are configured.',
      remediation: 'Enable server-side authenticated scanning via SENTINELSCAN_AUTH_HEADER if authorized to test authenticated routes.',
      traceRequestIds: requestIds,
      references: [REFS.headers],
    });
  }

  // Passive database/framework error signature check in already-received response (no active payloads!)
  const dbErrorMatch = bodyText.match(
    /(SQLITE_ERROR|SQL syntax.*MySQL|Warning.*mysqli_|PostgreSQL.*ERROR|ORA-\d{5}|Unclosed quotation mark after the character string)/i
  );
  if (dbErrorMatch) {
    findings.push({
      id: '',
      ruleId: 'SS-RECON-VERBOSE-DB-ERROR',
      module: 'recon',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      title: 'Verbose Database Error Message Observed in Response',
      affectedUrl: url,
      status: 'detected',
      severity: 'Medium',
      confidence: 'Medium',
      description: 'Passive inspection of the HTTP response body observed a database error string. No active injection payloads were sent.',
      evidence: `Matched passive error pattern: "${dbErrorMatch[0]}"`,
      impact: 'Detailed backend error messages disclose schema or query structure and suggest unhandled exception handling.',
      remediation: 'Configure generic error responses in production and log detailed database exceptions strictly server-side.',
      traceRequestIds: requestIds,
      references: [REFS.api],
    });
  }

  return { findings, authWallDetected };
}

/**
 * OpenAPI passive audit (#2: static spec-only findings are strictly capped at Low or Info).
 */
export function analyzeOpenApiSpec(
  specRaw: string,
  fallbackUrl: string,
  requestIds: string[] = []
): {
  findings: Finding[];
  endpointsCount: number;
  title: string;
  valid: boolean;
  error?: string;
} {
  if (!specRaw.trim()) {
    return { findings: [], endpointsCount: 0, title: '', valid: false, error: 'Empty OpenAPI specification.' };
  }
  if (specRaw.length > 512 * 1024) {
    return { findings: [], endpointsCount: 0, title: '', valid: false, error: 'OpenAPI spec exceeds 512 KB passive analysis limit.' };
  }

  let doc: Record<string, unknown>;
  try {
    doc = JSON.parse(specRaw) as Record<string, unknown>;
  } catch {
    return {
      findings: [],
      endpointsCount: 0,
      title: '',
      valid: false,
      error: 'Unable to parse OpenAPI document as JSON. Provide a valid OpenAPI 3.x or Swagger 2.0 JSON file.',
    };
  }

  const info = (doc.info as Record<string, unknown> | undefined) ?? {};
  const apiTitle = typeof info.title === 'string' ? info.title : 'Imported OpenAPI Specification';
  const findings: Finding[] = [];

  // 1. Insecure HTTP servers in spec -> capped at Low since spec-only
  const servers = Array.isArray(doc.servers) ? (doc.servers as Array<Record<string, unknown>>) : [];
  for (const srv of servers) {
    const srvUrl = typeof srv.url === 'string' ? srv.url : '';
    if (srvUrl.toLowerCase().startsWith('http://') && !srvUrl.includes('localhost')) {
      findings.push({
        id: '',
        ruleId: `SS-API-INSECURE-SERVER-${srvUrl}`,
        module: 'api',
        owaspCategory: 'API8:2023 Security Misconfiguration',
        title: 'OpenAPI Spec Declares Unencrypted HTTP Server URL',
        affectedUrl: srvUrl,
        status: 'detected',
        severity: 'Low',
        confidence: 'Medium',
        description: `The static OpenAPI specification lists a plaintext HTTP server URL (${srvUrl}). Because this check inspects the spec file only, verify whether live traffic enforces HTTPS redirection.`,
        evidence: `servers[].url = "${srvUrl}"`,
        impact: 'Clients generated directly from this specification may default to unencrypted HTTP transport.',
        remediation: 'Update the OpenAPI servers list to use https:// exclusively.',
        traceRequestIds: requestIds,
        references: [REFS.api, REFS.tls],
      });
    }
  }

  // 2. Security schemes
  const components = (doc.components as Record<string, unknown> | undefined) ?? {};
  const schemes = (components.securitySchemes as Record<string, Record<string, unknown>> | undefined) ??
    (doc.securityDefinitions as Record<string, Record<string, unknown>> | undefined) ?? {};
  const schemeNames = Object.keys(schemes);

  if (schemeNames.length === 0) {
    findings.push({
      id: '',
      ruleId: 'SS-API-NO-SECURITY-SCHEMES',
      module: 'api',
      owaspCategory: 'API2:2023 Broken Authentication',
      title: 'OpenAPI Specification Defines No Authentication Schemes',
      affectedUrl: fallbackUrl,
      status: 'detected',
      severity: 'Low',
      confidence: 'Medium',
      description: 'The imported OpenAPI document does not declare any components.securitySchemes or securityDefinitions (static schema check only).',
      evidence: `API "${apiTitle}" has 0 security schemes declared.`,
      impact: 'API consumers and gateways lack formal authentication definitions in the contract.',
      remediation: 'Define explicit authentication schemes (OAuth2, OIDC, or Bearer JWT) in components.securitySchemes.',
      traceRequestIds: requestIds,
      references: [REFS.api],
    });
  } else {
    for (const [name, scheme] of Object.entries(schemes)) {
      if (scheme.type === 'apiKey' && scheme.in === 'query') {
        findings.push({
          id: '',
          ruleId: `SS-API-KEY-IN-QUERY-${name}`,
          module: 'api',
          owaspCategory: 'API2:2023 Broken Authentication',
          title: `API Key Scheme "${name}" Defined in Query String`,
          affectedUrl: fallbackUrl,
          status: 'detected',
          severity: 'Low',
          confidence: 'High',
          description: `Static OpenAPI scheme "${name}" specifies API credentials via URL query parameters (in: query).`,
          evidence: `securitySchemes.${name} = { type: "apiKey", in: "query" }`,
          impact: 'Query parameters are commonly recorded in proxy logs and browser history.',
          remediation: 'Move API key or token transmission into the Authorization HTTP header.',
          traceRequestIds: requestIds,
          references: [REFS.api],
        });
      }
      if (scheme.type === 'http' && String(scheme.scheme).toLowerCase() === 'basic') {
        findings.push({
          id: '',
          ruleId: `SS-API-BASIC-AUTH-${name}`,
          module: 'api',
          owaspCategory: 'API2:2023 Broken Authentication',
          title: `HTTP Basic Authentication Declared (${name})`,
          affectedUrl: fallbackUrl,
          status: 'detected',
          severity: 'Info',
          confidence: 'High',
          description: `Security scheme "${name}" uses HTTP Basic authentication in the OpenAPI schema.`,
          evidence: `securitySchemes.${name} = { type: "http", scheme: "basic" }`,
          impact: 'Basic credentials lack built-in expiration or scoped delegation compared to short-lived tokens.',
          remediation: 'Prefer short-lived Bearer tokens (OAuth 2.0 / OIDC) with scoped permissions.',
          traceRequestIds: requestIds,
          references: [REFS.api],
        });
      }
    }
  }

  // 3. Operations missing security requirements
  const globalSecurity = Array.isArray(doc.security) ? doc.security : [];
  const paths = (doc.paths as Record<string, Record<string, unknown>> | undefined) ?? {};
  const httpMethods = ['get', 'post', 'put', 'patch', 'delete'];
  let endpointsCount = 0;
  const unprotectedOps: string[] = [];

  for (const [pathKey, pathItem] of Object.entries(paths)) {
    if (!pathItem || typeof pathItem !== 'object') continue;
    for (const method of httpMethods) {
      const op = pathItem[method] as Record<string, unknown> | undefined;
      if (!op) continue;
      endpointsCount += 1;

      const opSecurity = Array.isArray(op.security) ? op.security : null;
      const hasEffectiveSecurity = opSecurity ? opSecurity.length > 0 : globalSecurity.length > 0;
      const isPublicExpected = /\/(health|ping|login|auth\/token|docs|openapi)/i.test(pathKey);

      if (!hasEffectiveSecurity && !isPublicExpected) {
        unprotectedOps.push(`${method.toUpperCase()} ${pathKey}`);
      }
    }
  }

  if (unprotectedOps.length > 0) {
    findings.push({
      id: '',
      ruleId: 'SS-API-UNPROTECTED-OPERATIONS',
      module: 'api',
      owaspCategory: 'API5:2023 Broken Function Level Authorization',
      title: 'API Operations Missing Security Requirements in Schema',
      affectedUrl: fallbackUrl,
      status: 'detected',
      severity: 'Low',
      confidence: 'Medium',
      description: `${unprotectedOps.length} non-public operation(s) lack security declarations in the OpenAPI schema. This is a static schema check; verify runtime gateway enforcement.`,
      evidence: `Operations without security block: ${unprotectedOps.slice(0, 8).join(', ')}`,
      impact: 'Documentation or generated clients may omit auth headers on endpoints that actually require authorization.',
      remediation: 'Declare a global security requirement on the OpenAPI root and explicitly opt out only public routes with security: [].',
      traceRequestIds: requestIds,
      references: [REFS.api],
    });
  }

  // 4. Sensitive property names in schemas
  const schemas = (components.schemas as Record<string, Record<string, unknown>> | undefined) ?? {};
  const sensitiveProps: string[] = [];
  for (const [schemaName, schemaObj] of Object.entries(schemas)) {
    const props = (schemaObj?.properties as Record<string, unknown> | undefined) ?? {};
    for (const propName of Object.keys(props)) {
      if (/^(password|passwordhash|secret|privatekey|apikey|token)$/i.test(propName)) {
        sensitiveProps.push(`${schemaName}.${propName}`);
      }
    }
  }

  if (sensitiveProps.length > 0) {
    findings.push({
      id: '',
      ruleId: 'SS-API-SENSITIVE-SCHEMA-FIELDS',
      module: 'api',
      owaspCategory: 'API3:2023 Broken Object Property Level Authorization',
      title: 'Sensitive Property Names Defined in API Component Schemas',
      affectedUrl: fallbackUrl,
      status: 'detected',
      severity: 'Info',
      confidence: 'Low',
      description: 'OpenAPI component schemas include property names commonly associated with credentials or secrets. Verify these are marked writeOnly or omitted from response DTOs.',
      evidence: `Matched schema properties: ${sensitiveProps.slice(0, 8).join(', ')}`,
      impact: 'Informational schema warning; returning credential hashes or secrets in responses would violate least privilege.',
      remediation: 'Exclude sensitive properties from response schemas or mark them writeOnly: true when input-only.',
      traceRequestIds: requestIds,
      references: [REFS.api],
    });
  }

  return {
    findings,
    endpointsCount,
    title: apiTitle,
    valid: true,
  };
}

export function deduplicateAndAssignIds(rawFindings: Finding[]): Finding[] {
  const seen = new Map<string, Finding>();
  const confidenceRank: Record<string, number> = { High: 3, Medium: 2, Low: 1 };

  for (const item of rawFindings) {
    const key = `${item.ruleId}::${item.affectedUrl}`;
    const existing = seen.get(key);
    if (!existing) {
      seen.set(key, item);
    } else {
      const mergedTraceIds = Array.from(
        new Set([...existing.traceRequestIds, ...item.traceRequestIds])
      );
      if (confidenceRank[item.confidence] > confidenceRank[existing.confidence]) {
        seen.set(key, { ...item, traceRequestIds: mergedTraceIds });
      } else {
        seen.set(key, { ...existing, traceRequestIds: mergedTraceIds });
      }
    }
  }

  const severityRank: Record<string, number> = { High: 4, Medium: 3, Low: 2, Info: 1 };
  const sorted = Array.from(seen.values()).sort((a, b) => {
    const sevDiff = severityRank[b.severity] - severityRank[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return a.ruleId.localeCompare(b.ruleId);
  });

  return sorted.map((finding) => ({
    ...finding,
    id: computeStableFindingId(finding.ruleId, finding.affectedUrl, finding.module),
  }));
}

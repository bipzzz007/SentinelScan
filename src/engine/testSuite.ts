import {
  analyzeCookies,
  analyzeCors,
  analyzeHeaders,
  analyzeOpenApiSpec,
  analyzePassiveResponseSignals,
  analyzeTls,
  confirmExposureContent,
  deduplicateAndAssignIds,
} from './analyzers';
import {
  isPrivateOrReservedIp,
  normalizeTargetUrl,
  validateTargetAgainstScope,
} from './scope';
import { ScopeConfig } from '../types/scanner';

export interface UnitTestResult {
  id: string;
  category: string;
  name: string;
  passed: boolean;
  details: string;
}

export function runMinimumTestSuite(): UnitTestResult[] {
  const results: UnitTestResult[] = [];

  const test = (id: string, category: string, name: string, fn: () => string | void) => {
    try {
      const detail = fn();
      results.push({ id, category, name, passed: true, details: detail || 'Assertion passed.' });
    } catch (err) {
      results.push({
        id,
        category,
        name,
        passed: false,
        details: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const assert = (cond: boolean, message: string) => {
    if (!cond) throw new Error(message);
  };

  test('T-01', 'Scope & Safety', 'Rejects malformed URLs and non-HTTP schemes', () => {
    const bad1 = normalizeTargetUrl('not a valid url');
    const bad2 = normalizeTargetUrl('file:///etc/passwd');
    const bad3 = normalizeTargetUrl('javascript:alert(1)');
    assert(!bad1.ok && !bad2.ok && !bad3.ok, 'Expected malformed/non-HTTP URLs to be rejected.');
    return 'Rejected malformed, file://, and javascript: inputs.';
  });

  test('T-02', 'Scope & Safety', 'Blocks loopback, RFC1918, and cloud metadata IPs (SSRF guard)', () => {
    assert(isPrivateOrReservedIp('127.0.0.1'), 'Failed to block 127.0.0.1');
    assert(isPrivateOrReservedIp('169.254.169.254'), 'Failed to block metadata IP');
    assert(isPrivateOrReservedIp('10.24.1.5'), 'Failed to block 10.0.0.0/8');
    assert(isPrivateOrReservedIp('192.168.1.10'), 'Failed to block 192.168.0.0/16');
    assert(isPrivateOrReservedIp('localhost'), 'Failed to block localhost');
    assert(!isPrivateOrReservedIp('93.184.216.34'), 'Incorrectly blocked public IP');
    return 'Blocked 127.0.0.1, 169.254.169.254, 10.x, 192.168.x, localhost; permitted public IP.';
  });

  test('T-03', 'Scope & Safety', 'Enforces allowlist and blocks out-of-scope redirect targets', () => {
    const scope: ScopeConfig = {
      targets: ['https://app.example.com'],
      extraPaths: [],
      allowlistedHosts: ['app.example.com'],
      allowSubdomains: false,
      blockOutOfScopeRedirects: true,
    };
    const inScope = validateTargetAgainstScope('https://app.example.com/login', scope);
    const outScope = validateTargetAgainstScope('https://evil.example.org/phish', scope);
    assert(inScope.valid === true, 'Allowlisted host should pass.');
    assert(outScope.valid === false, 'Out-of-scope redirect host should be blocked.');
    return 'In-scope host permitted; out-of-scope redirect host blocked.';
  });

  test('T-04', 'TLS Accuracy', 'Does not flag TLS 1.2; flags TLS 1.1 only when accepted and marks inconclusive when unprobeable', () => {
    const tls12Clean = analyzeTls(
      'https://app.example.com',
      {
        protocol: 'TLSv1.2',
        authorized: true,
        daysRemaining: 120,
        acceptedProtocols: [
          { version: 'TLSv1', accepted: false, note: 'Rejected' },
          { version: 'TLSv1.1', accepted: false, note: 'Rejected' },
          { version: 'TLSv1.2', accepted: true, note: 'Accepted' },
        ],
      },
      true,
      ['REQ-001']
    );
    assert(tls12Clean.findings.length === 0 && !tls12Clean.probeInconclusive, 'TLS 1.2 alone must not trigger findings.');

    const tlsInconclusive = analyzeTls(
      'https://app.example.com',
      {
        protocol: 'TLSv1.3',
        authorized: true,
        daysRemaining: 120,
        acceptedProtocols: [
          { version: 'TLSv1', accepted: null, note: 'Blocked by local OpenSSL policy' },
        ],
      },
      true,
      ['REQ-002']
    );
    assert(tlsInconclusive.probeInconclusive === true, 'Unprobeable legacy TLS must mark probeInconclusive.');
    return 'TLS 1.2 clean (0 findings); unprobeable legacy TLS flagged inconclusive.';
  });

  test('T-05', 'Security Headers', 'Avoids false positive when CSP frame-ancestors replaces X-Frame-Options', () => {
    const findings = analyzeHeaders(
      'https://app.example.com',
      {
        'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
        'strict-transport-security': 'max-age=31536000; includeSubDomains',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
        'permissions-policy': 'camera=()',
      },
      true,
      ['REQ-001']
    );
    assert(findings.length === 0, `Expected 0 findings on hardened headers, got ${findings.length}`);
    return '0 false positives emitted on compliant CSP frame-ancestors configuration.';
  });

  test('T-06', 'Cookies & Severity', 'Merges gaps per cookie, scales preference cookie to Info, and redacts secret values', () => {
    const secretVal = 'SUPER_SECRET_SESSION_XYZ_987654';
    const { cookies, findings } = analyzeCookies(
      'https://app.example.com',
      [`language=en; Path=/`, `sid=${secretVal}; Path=/; SameSite=Lax`],
      true,
      ['REQ-001']
    );
    assert(findings.length === 2, `Expected 1 merged finding per cookie (2 total), got ${findings.length}`);
    assert(findings[0].severity === 'Info', 'Preference cookie "language" should be rated Info.');
    assert(findings[1].severity === 'Medium', 'Session cookie "sid" missing Secure/HttpOnly should be Medium.');
    assert(cookies.every((c) => c.valueRedacted === '[REDACTED]'), 'All cookie values must be [REDACTED].');
    assert(!JSON.stringify({ cookies, findings }).includes(secretVal), 'Live cookie value leaked!');
    return 'Merged 2 cookies into 2 findings; rated language=Info, sid=Medium; redacted session secret.';
  });

  test('T-07', 'Soft-404 & Auth Wall', 'Rejects HTML soft-404 on security.txt and detects 401 auth wall as inconclusive', () => {
    const soft404 = confirmExposureContent('/.well-known/security.txt', 200, 'text/html', '<html>404</html>');
    const validTxt = confirmExposureContent('/.well-known/security.txt', 200, 'text/plain', 'Contact: mailto:sec@example.com');
    const authWall = analyzePassiveResponseSignals('https://app.example.com/admin', 401, 'Unauthorized', null, ['REQ-003']);
    assert(!soft404.confirmed && validTxt.confirmed, 'Soft-404 HTML must be rejected while RFC 9116 text passes.');
    assert(authWall.authWallDetected && authWall.findings[0].status === 'inconclusive', '401 must emit inconclusive auth wall notice.');
    return 'Rejected HTML soft-404; confirmed RFC 9116 text; detected 401 auth wall.';
  });

  test('T-08', 'CORS, API & Hash IDs', 'Caps static OpenAPI findings at Low/Info, generates stable hash IDs, and flags reflected+creds High', () => {
    const corsHigh = analyzeCors('https://api.example.com', {
      url: 'https://api.example.com',
      testOrigin: 'https://untrusted-origin-check.example',
      allowOrigin: 'https://untrusted-origin-check.example',
      allowCredentials: 'true',
      allowMethods: 'GET',
      preflightStatus: 204,
      requestId: 'REQ-004',
    });
    assert(corsHigh[0].severity === 'High', 'CORS reflection with credentials must be High.');

    const spec = JSON.stringify({
      openapi: '3.0.0',
      info: { title: 'Test API', version: '1.0' },
      servers: [{ url: 'http://api.example.com' }],
      paths: { '/orders': { get: { summary: 'List orders' } } },
    });
    const apiRes = analyzeOpenApiSpec(spec, 'https://api.example.com', ['REQ-005']);
    assert(apiRes.findings.every((f) => f.severity === 'Low' || f.severity === 'Info'), 'Static OpenAPI findings must be Low or Info.');

    const dedup1 = deduplicateAndAssignIds([...apiRes.findings, ...apiRes.findings]);
    const dedup2 = deduplicateAndAssignIds(apiRes.findings);
    assert(dedup1[0].id.startsWith('SS-') && dedup1[0].id === dedup2[0].id, 'Stable hash IDs must match across runs.');
    return `Stable hash ID ${dedup1[0].id} verified; OpenAPI capped at Low/Info; CORS+creds rated High.`;
  });

  return results;
}

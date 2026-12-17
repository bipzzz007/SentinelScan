import React, { useState } from 'react';
import { FileCode2, Play } from 'lucide-react';
import {
  analyzeCookies,
  analyzeExposure,
  analyzeHeaders,
  analyzeOpenApiSpec,
  confirmExposureContent,
  deduplicateAndAssignIds,
  parseRawHeadersBlock,
  SCANNER_LIMITATIONS,
} from '../engine/analyzers';
import { SAMPLE_OPENAPI_JUICESHOP } from '../engine/labs';
import { HttpTraceEntry, ModuleOutcome, ScanReport } from '../types/scanner';

interface PassiveAnalyzerViewProps {
  onReportGenerated: (report: ScanReport) => void;
}

const SAMPLE_RAW_HEADERS = `HTTP/1.1 200 OK
Server: Express/4.18.2
X-Powered-By: Express
Content-Type: text/html; charset=utf-8
Set-Cookie: language=en; Path=/
Set-Cookie: session_id=example-sensitive-value-redacted; Path=/; SameSite=None
Set-Cookie: ui_theme=light; Path=/; Secure; HttpOnly; SameSite=Lax
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'`;

const SAMPLE_ROBOTS = `User-agent: *
Disallow: /admin
Disallow: /backup-exports`;

export const PassiveAnalyzerView: React.FC<PassiveAnalyzerViewProps> = ({
  onReportGenerated,
}) => {
  const [targetUrl, setTargetUrl] = useState('https://app.example.com');
  const [rawHeaders, setRawHeaders] = useState(SAMPLE_RAW_HEADERS);
  const [robotsTxt, setRobotsTxt] = useState(SAMPLE_ROBOTS);
  const [openApiText, setOpenApiText] = useState(SAMPLE_OPENAPI_JUICESHOP);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const runPassiveInspection = () => {
    const cleanUrl = targetUrl.trim() || 'https://app.example.com';
    const isHttps = cleanUrl.toLowerCase().startsWith('https://');
    const startedAt = new Date().toISOString();

    const traceLog: HttpTraceEntry[] = [
      {
        requestId: 'REQ-001',
        timestamp: startedAt,
        method: 'ARTIFACT',
        url: cleanUrl,
        status: 200,
        latencyMs: 1,
        responseBytes: rawHeaders.length,
        note: 'Offline pasted HTTP response headers',
      },
    ];

    const parsed = parseRawHeadersBlock(rawHeaders);
    const headerFindings = analyzeHeaders(cleanUrl, parsed.headers, isHttps, ['REQ-001']);
    const cookieRes = analyzeCookies(cleanUrl, parsed.setCookies, isHttps, ['REQ-001']);

    let exposureFindings: ReturnType<typeof analyzeExposure> = [];
    if (robotsTxt.trim()) {
      const conf = confirmExposureContent('/robots.txt', 200, 'text/plain', robotsTxt);
      traceLog.push({
        requestId: 'REQ-002',
        timestamp: startedAt,
        method: 'ARTIFACT',
        url: `${cleanUrl.replace(/\/$/, '')}/robots.txt`,
        status: 200,
        latencyMs: 1,
        responseBytes: robotsTxt.length,
        note: `Offline robots.txt input (${conf.reason})`,
      });
      exposureFindings = analyzeExposure(cleanUrl, [
        {
          path: '/robots.txt',
          url: `${cleanUrl.replace(/\/$/, '')}/robots.txt`,
          status: 200,
          contentType: 'text/plain',
          present: true,
          confirmedByContent: conf.confirmed,
          excerpt: robotsTxt,
          requestId: 'REQ-002',
          note: conf.reason,
        },
      ]);
    }

    let apiFindings: ReturnType<typeof analyzeOpenApiSpec>['findings'] = [];
    let apiOutcomeNote = 'No OpenAPI specification pasted.';
    let apiStatus: ModuleOutcome['status'] = 'not_tested';

    if (openApiText.trim()) {
      traceLog.push({
        requestId: 'REQ-003',
        timestamp: startedAt,
        method: 'OPENAPI',
        url: `${cleanUrl.replace(/\/$/, '')}/openapi.json`,
        status: 200,
        latencyMs: 2,
        responseBytes: openApiText.length,
        note: 'Offline OpenAPI JSON specification input',
      });
      const apiRes = analyzeOpenApiSpec(openApiText, cleanUrl, ['REQ-003']);
      if (apiRes.valid) {
        apiFindings = apiRes.findings;
        apiOutcomeNote = `Inspected "${apiRes.title}" (${apiRes.endpointsCount} operations).`;
        apiStatus = apiFindings.length > 0 ? 'detected' : 'not_detected';
      } else {
        apiOutcomeNote = apiRes.error ?? 'Failed to parse OpenAPI JSON.';
        apiStatus = 'inconclusive';
      }
    }

    const findings = deduplicateAndAssignIds([
      ...headerFindings,
      ...cookieRes.findings,
      ...exposureFindings,
      ...apiFindings,
    ]);

    const modulesExecuted: ModuleOutcome[] = [
      {
        module: 'headers',
        label: 'Security Headers (Offline)',
        enabled: true,
        status: headerFindings.some((f) => f.module === 'headers') ? 'detected' : 'not_detected',
        findingsCount: findings.filter((f) => f.module === 'headers').length,
        summary: 'Evaluated pasted HTTP response headers.',
        limitation: 'Offline header analysis only.',
      },
      {
        module: 'cookies',
        label: 'Cookie Attribute Review (Offline)',
        enabled: true,
        status:
          parsed.setCookies.length === 0
            ? 'not_tested'
            : cookieRes.findings.length > 0
            ? 'detected'
            : 'not_detected',
        findingsCount: findings.filter((f) => f.module === 'cookies').length,
        summary: `Audited ${cookieRes.cookies.length} Set-Cookie header(s) with values redacted.`,
        limitation: 'Offline header inspection only.',
      },
      {
        module: 'exposure',
        label: 'robots.txt Review (Offline)',
        enabled: true,
        status: robotsTxt.trim() ? (exposureFindings.length > 0 ? 'detected' : 'not_detected') : 'not_tested',
        findingsCount: findings.filter((f) => f.module === 'exposure').length,
        summary: robotsTxt.trim() ? 'Checked pasted robots.txt directives.' : 'No robots.txt input provided.',
        limitation: 'Offline passive text check.',
      },
      {
        module: 'api',
        label: 'OpenAPI Passive Audit',
        enabled: true,
        status: apiStatus,
        findingsCount: findings.filter((f) => f.module === 'api').length,
        summary: apiOutcomeNote,
        limitation: 'Parses OpenAPI 3.x / Swagger 2.0 JSON passively (findings capped at Low/Info).',
      },
    ];

    const report: ScanReport = {
      scanId: `PASSIVE-${Date.now().toString(36).toUpperCase()}`,
      toolName: 'SentinelScan',
      toolVersion: '1.1.0',
      mode: 'passive',
      isSimulated: false,
      startedAt,
      completedAt: new Date().toISOString(),
      durationMs: 12,
      aborted: false,
      scope: {
        targets: [cleanUrl],
        extraPaths: [],
        allowlistedHosts: [cleanUrl.replace(/^https?:\/\//, '').split('/')[0]],
        allowSubdomains: false,
        blockOutOfScopeRedirects: true,
      },
      safety: {
        rateLimitMs: 0,
        timeoutMs: 0,
        maxResponseBytes: 524288,
        maxRedirects: 0,
        userAgent: 'SentinelScan-Offline-Analyzer/1.1',
        authorizationConfirmed: true,
        authorizationNote: 'Offline passive artifact analysis (zero network requests)',
        useServerAuth: false,
      },
      modulesExecuted,
      targetSummaries: [
        {
          requestedUrl: cleanUrl,
          normalizedUrl: cleanUrl,
          finalUrl: cleanUrl,
          statusCode: 200,
          title: 'Offline Artifact Input',
          serverHeader: parsed.headers['server'] ?? null,
          poweredByHeader: parsed.headers['x-powered-by'] ?? null,
          authWallDetected: false,
          redirectChain: [],
          tls: null,
          cookies: cookieRes.cookies,
          corsChecks: [],
          exposures: [],
        },
      ],
      findings,
      traceLog,
      limitations: SCANNER_LIMITATIONS,
      notes: ['Executed offline passive analysis on user-supplied HTTP headers, cookies, robots.txt, and OpenAPI schema.'],
    };

    setStatusMessage(`Generated ${findings.length} de-duplicated finding(s). Opening Findings view...`);
    onReportGenerated(report);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between border-b border-slate-200 pb-5">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Offline Evidence & OpenAPI Analyzer
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Paste raw HTTP response headers, Set-Cookie lines, robots.txt, or an OpenAPI JSON schema to run checks without making any network requests.
          </p>
        </div>

        <button
          type="button"
          onClick={runPassiveInspection}
          className="inline-flex items-center gap-2 rounded-lg bg-blue-700 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0"
        >
          <Play className="h-4 w-4" />
          Analyze Artifacts
        </button>
      </div>

      {statusMessage && (
        <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs text-emerald-800">
          {statusMessage}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white p-6 space-y-4">
          <div className="flex items-center gap-2">
            <FileCode2 className="h-4 w-4 text-slate-500" />
            <h2 className="text-base font-semibold text-slate-900">
              HTTP Response Headers & Cookies
            </h2>
          </div>

          <div>
            <label htmlFor="passive-url" className="block text-xs font-medium text-slate-700">
              Context URL (for HTTPS & finding attribution)
            </label>
            <input
              id="passive-url"
              type="text"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="passive-headers" className="block text-xs font-medium text-slate-700">
              Raw HTTP Response Headers (Set-Cookie values are automatically redacted)
            </label>
            <textarea
              id="passive-headers"
              rows={9}
              value={rawHeaders}
              onChange={(e) => setRawHeaders(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:bg-white focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="passive-robots" className="block text-xs font-medium text-slate-700">
              robots.txt Content (Optional)
            </label>
            <textarea
              id="passive-robots"
              rows={3}
              value={robotsTxt}
              onChange={(e) => setRobotsTxt(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:bg-white focus:outline-none"
            />
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900">
              OpenAPI / Swagger JSON Schema
            </h2>
            <button
              type="button"
              onClick={() => setOpenApiText(SAMPLE_OPENAPI_JUICESHOP)}
              className="text-xs font-medium text-blue-700 hover:text-blue-800"
            >
              Reset Sample
            </button>
          </div>
          <p className="text-xs text-slate-500">
            Validates transport security, authentication scheme hygiene, unprotected endpoints, and sensitive property names passively (static findings capped at Low/Info).
          </p>
          <textarea
            rows={16}
            value={openApiText}
            onChange={(e) => setOpenApiText(e.target.value)}
            placeholder='{"openapi": "3.0.3", ...}'
            className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:bg-white focus:outline-none"
          />
        </div>
      </div>
    </div>
  );
};

import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { createServer as createViteServer } from 'vite';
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
} from './src/engine/analyzers';
import { isPrivateOrReservedIp, validateTargetAgainstScope } from './src/engine/scope';
import {
  AssessmentRequest,
  CookieAuditItem,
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
  TlsVersionProbe,
} from './src/types/scanner';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = 3000;
const TOOL_VERSION = '1.1.0';
const TEST_CORS_ORIGIN = 'https://untrusted-origin-check.example';

interface SafeFetchResult {
  statusCode: number;
  headers: Record<string, string | string[]>;
  bodyText: string;
  byteLength: number;
  latencyMs: number;
  tlsInfo: TlsInfo | null;
  truncated: boolean;
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

function parseServerAuthHeader(): { name: string; value: string } | null {
  const raw = process.env.SENTINELSCAN_AUTH_HEADER?.trim();
  if (!raw) return null;
  const colonIdx = raw.indexOf(':');
  if (colonIdx > 0 && !raw.slice(0, colonIdx).includes(' ')) {
    return {
      name: raw.slice(0, colonIdx).trim(),
      value: raw.slice(colonIdx + 1).trim(),
    };
  }
  return { name: 'Authorization', value: raw };
}

async function resolveSafePublicIp(hostname: string): Promise<{ ip: string; family: 4 | 6 }> {
  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new Error(`Blocked private or reserved IP address: ${hostname}`);
    }
    return { ip: hostname, family: net.isIPv6(hostname) ? 6 : 4 };
  }

  const records = await dns.lookup(hostname, { all: true, verbatim: true });
  if (!records || records.length === 0) {
    throw new Error(`DNS resolution returned no addresses for ${hostname}`);
  }

  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error(`DNS for ${hostname} resolved to blocked private/reserved IP (${rec.address})`);
    }
  }

  const first = records[0];
  return { ip: first.address, family: first.family === 6 ? 6 : 4 };
}

async function probeSingleTlsVersion(
  hostname: string,
  port: number,
  resolvedIp: string,
  version: TlsVersionProbe['version'],
  timeoutMs: number
): Promise<TlsVersionProbe> {
  return new Promise<TlsVersionProbe>((resolve) => {
    let settled = false;
    const finish = (accepted: boolean | null, note: string) => {
      if (settled) return;
      settled = true;
      resolve({ version, accepted, note });
    };

    try {
      const socket = tls.connect(
        {
          host: resolvedIp,
          port,
          servername: hostname,
          minVersion: version,
          maxVersion: version,
          rejectUnauthorized: false,
          timeout: Math.min(timeoutMs, 3500),
        },
        () => {
          const negotiated = socket.getProtocol();
          socket.end();
          finish(negotiated === version, `Server accepted ${negotiated ?? version}`);
        }
      );

      socket.on('timeout', () => {
        socket.destroy();
        finish(null, 'Handshake probe timed out');
      });

      socket.on('error', (err) => {
        const msg = err.message || '';
        // OpenSSL locally blocks legacy TLSv1/1.1 at SECLEVEL>=2 with "no protocols available" or "unsupported protocol"
        if (/no protocols available|unsupported protocol|invalid.*version|internal error/i.test(msg)) {
          finish(null, 'Local OpenSSL security policy restricts probing this legacy version');
          return;
        }
        if (/alert|protocol version|handshake failure|wrong version|ECONNRESET/i.test(msg)) {
          finish(false, 'Server rejected protocol handshake');
          return;
        }
        finish(null, `Probe inconclusive (${msg.slice(0, 80)})`);
      });
    } catch (err) {
      finish(null, `Client TLS policy blocked probe (${err instanceof Error ? err.message : 'error'})`);
    }
  });
}

async function probeTlsVersions(
  hostname: string,
  port: number,
  timeoutMs: number
): Promise<{ probes: TlsVersionProbe[]; latencyMs: number }> {
  const start = Date.now();
  const resolved = await resolveSafePublicIp(hostname);
  const versions: TlsVersionProbe['version'][] = ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'];
  const probes: TlsVersionProbe[] = [];

  for (const v of versions) {
    const res = await probeSingleTlsVersion(hostname, port, resolved.ip, v, timeoutMs);
    probes.push(res);
  }

  return { probes, latencyMs: Date.now() - start };
}

async function safeHttpRequest(
  targetUrl: string,
  method: 'GET' | 'OPTIONS',
  safety: SafetyConfig,
  extraHeaders: Record<string, string> = {},
  signal?: AbortSignal
): Promise<SafeFetchResult> {
  const parsed = new URL(targetUrl);
  const resolved = await resolveSafePublicIp(parsed.hostname);
  const start = Date.now();
  const timeoutMs = Math.min(Math.max(safety.timeoutMs || 5000, 1500), 8000);
  const maxBytes = Math.min(Math.max(safety.maxResponseBytes || 262144, 16384), 524288);

  return new Promise<SafeFetchResult>((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error('Scan aborted by operator.'));
      return;
    }

    const isHttps = parsed.protocol === 'https:';
    const transport = isHttps ? https : http;
    let tlsInfo: TlsInfo | null = null;
    let settled = false;

    const finishError = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const req = transport.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port ? Number(parsed.port) : isHttps ? 443 : 80,
        path: `${parsed.pathname}${parsed.search}`,
        method,
        timeout: timeoutMs,
        headers: {
          'User-Agent': safety.userAgent || 'SentinelScan-Assessment/1.1 (+educational-safe-audit)',
          Accept: 'text/html,application/json,text/plain;q=0.8,*/*;q=0.5',
          'Accept-Encoding': 'identity',
          ...extraHeaders,
        },
        lookup: (_host, _opts, cb) => {
          cb(null, resolved.ip, resolved.family);
        },
        rejectUnauthorized: false,
      },
      (res) => {
        if (isHttps && res.socket && 'getPeerCertificate' in res.socket) {
          const tlsSocket = res.socket as import('node:tls').TLSSocket;
          const cert = tlsSocket.getPeerCertificate(false);
          const protocol = tlsSocket.getProtocol() || 'unknown';
          const cipherObj = tlsSocket.getCipher();
          let daysRemaining: number | undefined;
          if (cert && cert.valid_to) {
            const expiryMs = Date.parse(cert.valid_to);
            if (!Number.isNaN(expiryMs)) {
              daysRemaining = Math.floor((expiryMs - Date.now()) / (1000 * 60 * 60 * 24));
            }
          }
          tlsInfo = {
            protocol,
            cipher: cipherObj?.name,
            subject: cert?.subject?.CN ? `CN=${cert.subject.CN}` : undefined,
            issuer: cert?.issuer?.CN ? `CN=${cert.issuer.CN}` : undefined,
            validFrom: cert?.valid_from,
            validTo: cert?.valid_to,
            daysRemaining,
            authorized: tlsSocket.authorized,
            authorizationError: tlsSocket.authorizationError
              ? String(tlsSocket.authorizationError)
              : undefined,
          };
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let truncated = false;

        res.on('data', (chunk: Buffer) => {
          if (totalBytes + chunk.length > maxBytes) {
            const remaining = maxBytes - totalBytes;
            if (remaining > 0) {
              chunks.push(chunk.subarray(0, remaining));
              totalBytes += remaining;
            }
            truncated = true;
            res.destroy();
          } else {
            chunks.push(chunk);
            totalBytes += chunk.length;
          }
        });

        const finalize = () => {
          if (settled) return;
          settled = true;
          const rawHeaders: Record<string, string | string[]> = {};
          for (const [k, v] of Object.entries(res.headers)) {
            if (v !== undefined) rawHeaders[k.toLowerCase()] = v;
          }
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: rawHeaders,
            bodyText: Buffer.concat(chunks).toString('utf8'),
            byteLength: totalBytes,
            latencyMs: Date.now() - start,
            tlsInfo,
            truncated,
          });
        };

        res.on('end', finalize);
        res.on('close', finalize);
      }
    );

    const onAbort = () => {
      req.destroy(new Error('Scan aborted by operator.'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });

    req.on('timeout', () => {
      req.destroy(new Error(`Request timed out after ${timeoutMs} ms`));
    });
    req.on('error', (err) => {
      finishError(err instanceof Error ? err : new Error(String(err)));
    });
    req.end();
  });
}

function extractHtmlTitle(html: string): string | null {
  const match = html.match(/<title[^>]*>([\s\S]{1,160}?)<\/title>/i);
  if (!match) return null;
  return match[1].replace(/\s+/g, ' ').trim();
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '700kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      tool: 'SentinelScan',
      version: TOOL_VERSION,
      authConfigured: Boolean(parseServerAuthHeader()),
    });
  });

  app.post('/api/assess', async (req, res) => {
    const body = req.body as Partial<AssessmentRequest> | undefined;
    if (!body || typeof body !== 'object') {
      res.status(400).json({ error: 'Invalid request body.' });
      return;
    }

    const extraPaths = Array.isArray(body.scope?.extraPaths)
      ? body.scope.extraPaths
          .slice(0, 5)
          .map((p) => String(p).trim())
          .filter((p) => p.startsWith('/') && !p.startsWith('//'))
      : [];

    const scope: ScopeConfig = {
      targets: Array.isArray(body.scope?.targets) ? body.scope.targets.slice(0, 5).map(String) : [],
      extraPaths,
      allowlistedHosts: Array.isArray(body.scope?.allowlistedHosts)
        ? body.scope.allowlistedHosts.slice(0, 20).map(String)
        : [],
      allowSubdomains: Boolean(body.scope?.allowSubdomains),
      blockOutOfScopeRedirects: body.scope?.blockOutOfScopeRedirects !== false,
    };

    const safety: SafetyConfig = {
      rateLimitMs: Math.min(Math.max(Number(body.safety?.rateLimitMs) || 500, 300), 3000),
      timeoutMs: Math.min(Math.max(Number(body.safety?.timeoutMs) || 5000, 1500), 8000),
      maxResponseBytes: Math.min(Math.max(Number(body.safety?.maxResponseBytes) || 262144, 16384), 524288),
      maxRedirects: Math.min(Math.max(Number(body.safety?.maxRedirects) || 3, 0), 5),
      userAgent:
        typeof body.safety?.userAgent === 'string' && body.safety.userAgent.trim()
          ? body.safety.userAgent.trim().slice(0, 120)
          : 'SentinelScan-Assessment/1.1 (+educational-safe-audit)',
      authorizationConfirmed: Boolean(body.safety?.authorizationConfirmed),
      authorizationNote:
        typeof body.safety?.authorizationNote === 'string'
          ? body.safety.authorizationNote.trim().slice(0, 200)
          : '',
      useServerAuth: Boolean(body.safety?.useServerAuth),
    };

    if (!safety.authorizationConfirmed) {
      res.status(400).json({ error: 'Explicit authorization confirmation is required before running an assessment.' });
      return;
    }

    if (scope.targets.length === 0) {
      res.status(400).json({ error: 'At least one target URL is required.' });
      return;
    }

    const serverAuth = safety.useServerAuth ? parseServerAuthHeader() : null;
    const enabledModules: ModuleId[] = Array.isArray(body.enabledModules)
      ? (body.enabledModules as ModuleId[])
      : ['scope', 'recon', 'tls', 'headers', 'cookies', 'cors', 'exposure', 'api'];

    const abortController = new AbortController();
    req.on('close', () => {
      if (!res.writableEnded) {
        abortController.abort();
      }
    });

    const startedAtMs = Date.now();
    const startedAt = new Date(startedAtMs).toISOString();
    const scanId = `SCAN-${startedAtMs.toString(36).toUpperCase()}`;

    const rawFindings: Finding[] = [];
    const traceLog: HttpTraceEntry[] = [];
    const targetSummaries: TargetReconSummary[] = [];
    const notes: string[] = [];
    const inconclusiveModules = new Set<ModuleId>();
    let aborted = false;
    let reqCounter = 0;

    const addTrace = (entry: Omit<HttpTraceEntry, 'requestId'>): string => {
      reqCounter += 1;
      const requestId = `REQ-${String(reqCounter).padStart(3, '0')}`;
      traceLog.push({ requestId, ...entry });
      return requestId;
    };

    if (safety.useServerAuth && !serverAuth) {
      notes.push('Authenticated scanning requested, but SENTINELSCAN_AUTH_HEADER is not set on the server; running unauthenticated.');
    }

    for (const rawTarget of scope.targets) {
      if (abortController.signal.aborted) {
        aborted = true;
        break;
      }

      const validation = validateTargetAgainstScope(rawTarget, scope, { allowLabDomains: false });
      if (!validation.valid || !validation.normalizedUrl) {
        inconclusiveModules.add('scope');
        notes.push(`Target "${rawTarget}" rejected by scope validator: ${validation.error}`);
        addTrace({
          timestamp: new Date().toISOString(),
          method: 'SCOPE',
          url: rawTarget,
          status: null,
          latencyMs: 0,
          responseBytes: 0,
          note: validation.error || 'Rejected by scope validator',
        });
        continue;
      }

      const primaryOrigin = new URL(validation.normalizedUrl).origin;
      let currentUrl = validation.normalizedUrl;
      const redirectChain: TargetReconSummary['redirectChain'] = [];
      let primaryResponse: SafeFetchResult | null = null;
      let primaryReqId = '';
      let authWallDetected = false;

      const buildOriginAuthHeaders = (urlStr: string): { headers: Record<string, string>; sent: boolean } => {
        if (!serverAuth) return { headers: {}, sent: false };
        const parsed = new URL(urlStr);
        // Send credentials ONLY over HTTPS to the primary target's exact origin
        if (parsed.protocol === 'https:' && parsed.origin === primaryOrigin) {
          return { headers: { [serverAuth.name]: serverAuth.value }, sent: true };
        }
        return { headers: {}, sent: false };
      };

      try {
        for (let hop = 0; hop <= safety.maxRedirects; hop++) {
          const authCfg = buildOriginAuthHeaders(currentUrl);
          const resp = await safeHttpRequest(currentUrl, 'GET', safety, authCfg.headers, abortController.signal);
          primaryReqId = addTrace({
            timestamp: new Date().toISOString(),
            method: 'GET',
            url: currentUrl,
            status: resp.statusCode,
            latencyMs: resp.latencyMs,
            responseBytes: resp.byteLength,
            authHeaderSent: authCfg.sent,
            note: resp.truncated ? 'Response truncated at safety byte limit' : 'Primary HTTP inspection',
          });

          const isRedirect = resp.statusCode >= 300 && resp.statusCode < 400 && typeof resp.headers['location'] === 'string';
          if (isRedirect && hop < safety.maxRedirects) {
            const locRaw = Array.isArray(resp.headers['location'])
              ? resp.headers['location'][0]
              : resp.headers['location'];
            let nextUrl: string;
            try {
              nextUrl = new URL(locRaw, currentUrl).toString();
            } catch {
              redirectChain.push({ from: currentUrl, to: locRaw, status: resp.statusCode, blocked: true, reason: 'Malformed redirect target' });
              inconclusiveModules.add('scope');
              primaryResponse = resp;
              break;
            }

            const redirCheck = validateTargetAgainstScope(nextUrl, scope, { allowLabDomains: false });
            if (scope.blockOutOfScopeRedirects && (!redirCheck.valid || !redirCheck.normalizedUrl)) {
              redirectChain.push({
                from: currentUrl,
                to: nextUrl,
                status: resp.statusCode,
                blocked: true,
                reason: redirCheck.error || 'Out-of-scope redirect blocked',
              });
              notes.push(`Stopped redirect chain from ${currentUrl} to out-of-scope URL ${nextUrl}.`);
              inconclusiveModules.add('scope');
              primaryResponse = resp;
              break;
            }

            redirectChain.push({
              from: currentUrl,
              to: redirCheck.normalizedUrl || nextUrl,
              status: resp.statusCode,
              blocked: false,
            });
            currentUrl = redirCheck.normalizedUrl || nextUrl;
            await sleep(safety.rateLimitMs);
            continue;
          }

          primaryResponse = resp;
          break;
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.includes('aborted')) {
          aborted = true;
          break;
        }
        inconclusiveModules.add('recon');
        inconclusiveModules.add('headers');
        inconclusiveModules.add('tls');
        notes.push(`Connection to ${currentUrl} inconclusive: ${msg}`);
        addTrace({
          timestamp: new Date().toISOString(),
          method: 'GET',
          url: currentUrl,
          status: null,
          latencyMs: 0,
          responseBytes: 0,
          note: `Inconclusive: ${msg}`,
        });
        continue;
      }

      if (!primaryResponse) continue;
      const isHttps = currentUrl.startsWith('https://');

      if (enabledModules.includes('headers') || enabledModules.includes('recon')) {
        const hFindings = analyzeHeaders(currentUrl, primaryResponse.headers, isHttps, [primaryReqId]);
        for (const f of hFindings) {
          if (enabledModules.includes(f.module)) rawFindings.push(f);
        }
        const locHeader = typeof primaryResponse.headers['location'] === 'string' ? primaryResponse.headers['location'] : null;
        const passiveSignals = analyzePassiveResponseSignals(
          currentUrl,
          primaryResponse.statusCode,
          primaryResponse.bodyText,
          locHeader,
          [primaryReqId]
        );
        if (passiveSignals.authWallDetected) {
          authWallDetected = true;
          inconclusiveModules.add('recon');
        }
        if (enabledModules.includes('recon')) {
          rawFindings.push(...passiveSignals.findings);
        }
      }

      let auditedCookies: CookieAuditItem[] = [];
      if (enabledModules.includes('cookies')) {
        const rawSetCookie = primaryResponse.headers['set-cookie'];
        const setCookieList = Array.isArray(rawSetCookie)
          ? rawSetCookie
          : rawSetCookie
          ? [rawSetCookie]
          : [];
        const cRes = analyzeCookies(currentUrl, setCookieList, isHttps, [primaryReqId]);
        auditedCookies = cRes.cookies;
        rawFindings.push(...cRes.findings);
      }

      let finalTlsInfo = primaryResponse.tlsInfo;
      if (enabledModules.includes('tls')) {
        let tlsTraceIds = [primaryReqId];
        if (isHttps && finalTlsInfo) {
          try {
            const parsedHttps = new URL(currentUrl);
            const tlsPort = parsedHttps.port ? Number(parsedHttps.port) : 443;
            const probeRes = await probeTlsVersions(parsedHttps.hostname, tlsPort, safety.timeoutMs);
            finalTlsInfo = { ...finalTlsInfo, acceptedProtocols: probeRes.probes };
            const tlsReqId = addTrace({
              timestamp: new Date().toISOString(),
              method: 'TLS',
              url: `${parsedHttps.hostname}:${tlsPort}`,
              status: 200,
              latencyMs: probeRes.latencyMs,
              responseBytes: 0,
              note: `TLS protocol matrix: ${probeRes.probes.map((p) => `${p.version}=${p.accepted === true ? 'accepted' : p.accepted === false ? 'rejected' : 'inconclusive'}`).join(', ')}`,
            });
            tlsTraceIds = [primaryReqId, tlsReqId];
          } catch (err) {
            inconclusiveModules.add('tls');
            notes.push(`TLS version probing inconclusive: ${err instanceof Error ? err.message : String(err)}`);
          }
        }

        const tlsAnalysis = analyzeTls(currentUrl, finalTlsInfo, isHttps, tlsTraceIds);
        rawFindings.push(...tlsAnalysis.findings);
        if (tlsAnalysis.probeInconclusive) {
          inconclusiveModules.add('tls');
        }
      }

      // Scan additional in-scope paths (#10) and run CORS checks on landing + API paths
      const candidatePaths = Array.from(new Set(scope.extraPaths)).slice(0, 5);
      const corsUrlsToCheck = [currentUrl];

      for (const relPath of candidatePaths) {
        if (abortController.signal.aborted) break;
        await sleep(safety.rateLimitMs);
        const pathUrl = new URL(relPath, primaryOrigin).toString();
        const pathCheck = validateTargetAgainstScope(pathUrl, scope, { allowLabDomains: false });
        if (!pathCheck.valid || !pathCheck.normalizedUrl) continue;

        try {
          const authCfg = buildOriginAuthHeaders(pathCheck.normalizedUrl);
          const pResp = await safeHttpRequest(pathCheck.normalizedUrl, 'GET', safety, authCfg.headers, abortController.signal);
          const pReqId = addTrace({
            timestamp: new Date().toISOString(),
            method: 'GET',
            url: pathCheck.normalizedUrl,
            status: pResp.statusCode,
            latencyMs: pResp.latencyMs,
            responseBytes: pResp.byteLength,
            authHeaderSent: authCfg.sent,
            note: `Extra in-scope path check (${relPath})`,
          });

          if (enabledModules.includes('headers') || enabledModules.includes('recon')) {
            const pHeaders = analyzeHeaders(pathCheck.normalizedUrl, pResp.headers, pathCheck.normalizedUrl.startsWith('https://'), [pReqId]);
            for (const f of pHeaders) {
              if (enabledModules.includes(f.module)) rawFindings.push(f);
            }
            const pSignals = analyzePassiveResponseSignals(
              pathCheck.normalizedUrl,
              pResp.statusCode,
              pResp.bodyText,
              typeof pResp.headers['location'] === 'string' ? pResp.headers['location'] : null,
              [pReqId]
            );
            if (pSignals.authWallDetected) authWallDetected = true;
            if (enabledModules.includes('recon')) rawFindings.push(...pSignals.findings);
          }

          if (enabledModules.includes('cookies')) {
            const pSetCookie = pResp.headers['set-cookie'];
            const list = Array.isArray(pSetCookie) ? pSetCookie : pSetCookie ? [pSetCookie] : [];
            if (list.length > 0) {
              const pCookieRes = analyzeCookies(pathCheck.normalizedUrl, list, pathCheck.normalizedUrl.startsWith('https://'), [pReqId]);
              auditedCookies.push(...pCookieRes.cookies);
              rawFindings.push(...pCookieRes.findings);
            }
          }

          if (/\/api\b|\/v\d+\/|\/graphql/i.test(relPath) || corsUrlsToCheck.length < 3) {
            corsUrlsToCheck.push(pathCheck.normalizedUrl);
          }
        } catch (err) {
          addTrace({
            timestamp: new Date().toISOString(),
            method: 'GET',
            url: pathCheck.normalizedUrl,
            status: null,
            latencyMs: 0,
            responseBytes: 0,
            note: `Path check inconclusive: ${err instanceof Error ? err.message : String(err)}`,
          });
          inconclusiveModules.add('recon');
        }
      }

      const corsChecks: CorsObservation[] = [];
      if (enabledModules.includes('cors')) {
        for (const corsUrl of Array.from(new Set(corsUrlsToCheck)).slice(0, 4)) {
          if (abortController.signal.aborted) break;
          await sleep(safety.rateLimitMs);
          try {
            const corsResp = await safeHttpRequest(
              corsUrl,
              'OPTIONS',
              safety,
              {
                Origin: TEST_CORS_ORIGIN,
                'Access-Control-Request-Method': 'GET',
              },
              abortController.signal
            );
            const corsReqId = addTrace({
              timestamp: new Date().toISOString(),
              method: 'OPTIONS',
              url: corsUrl,
              status: corsResp.statusCode,
              latencyMs: corsResp.latencyMs,
              responseBytes: corsResp.byteLength,
              note: `Safe CORS preflight check (Origin: ${TEST_CORS_ORIGIN})`,
            });

            const acao = corsResp.headers['access-control-allow-origin'] ?? (corsUrl === currentUrl ? primaryResponse.headers['access-control-allow-origin'] : undefined);
            const acac = corsResp.headers['access-control-allow-credentials'] ?? (corsUrl === currentUrl ? primaryResponse.headers['access-control-allow-credentials'] : undefined);
            const acam = corsResp.headers['access-control-allow-methods'];

            const obs: CorsObservation = {
              url: corsUrl,
              testOrigin: TEST_CORS_ORIGIN,
              allowOrigin: Array.isArray(acao) ? acao[0] : acao ?? null,
              allowCredentials: Array.isArray(acac) ? acac[0] : acac ?? null,
              allowMethods: Array.isArray(acam) ? acam[0] : acam ?? null,
              preflightStatus: corsResp.statusCode,
              requestId: corsReqId,
            };
            corsChecks.push(obs);
            rawFindings.push(...analyzeCors(corsUrl, obs, [corsReqId]));
          } catch (err) {
            inconclusiveModules.add('cors');
            notes.push(`CORS preflight check inconclusive for ${corsUrl}: ${err instanceof Error ? err.message : String(err)}`);
          }
        }
      }

      const exposures: ExposureCheckItem[] = [];
      if (enabledModules.includes('exposure')) {
        for (const expPath of ['/robots.txt', '/.well-known/security.txt']) {
          if (abortController.signal.aborted) break;
          await sleep(safety.rateLimitMs);
          const expUrl = `${primaryOrigin}${expPath}`;
          try {
            const expResp = await safeHttpRequest(expUrl, 'GET', safety, {}, abortController.signal);
            const ct = Array.isArray(expResp.headers['content-type'])
              ? expResp.headers['content-type'][0]
              : expResp.headers['content-type'];
            const confirmation = confirmExposureContent(expPath, expResp.statusCode, ct, expResp.bodyText);
            const expReqId = addTrace({
              timestamp: new Date().toISOString(),
              method: 'GET',
              url: expUrl,
              status: expResp.statusCode,
              latencyMs: expResp.latencyMs,
              responseBytes: expResp.byteLength,
              note: `Exposure check (${expPath}): ${confirmation.reason}`,
            });
            exposures.push({
              path: expPath,
              url: expUrl,
              status: expResp.statusCode,
              contentType: ct,
              present: expResp.statusCode >= 200 && expResp.statusCode < 300,
              confirmedByContent: confirmation.confirmed,
              excerpt: expResp.bodyText.slice(0, 600),
              requestId: expReqId,
              note: confirmation.reason,
            });
          } catch (err) {
            inconclusiveModules.add('exposure');
            exposures.push({
              path: expPath,
              url: expUrl,
              status: null,
              present: false,
              confirmedByContent: false,
              excerpt: '',
              note: err instanceof Error ? err.message : 'Request failed',
            });
          }
        }
        rawFindings.push(...analyzeExposure(primaryOrigin, exposures));
      }

      if (enabledModules.includes('api') && typeof body.openApiSpec === 'string' && body.openApiSpec.trim()) {
        const apiReqId = addTrace({
          timestamp: new Date().toISOString(),
          method: 'OPENAPI',
          url: `${primaryOrigin}/openapi.json (supplied schema)`,
          status: 200,
          latencyMs: 2,
          responseBytes: Buffer.byteLength(body.openApiSpec, 'utf8'),
          note: 'Passive static OpenAPI schema analysis',
        });
        const apiRes = analyzeOpenApiSpec(body.openApiSpec, currentUrl, [apiReqId]);
        if (apiRes.valid) {
          rawFindings.push(...apiRes.findings);
          notes.push(`Passively audited OpenAPI spec "${apiRes.title}" (${apiRes.endpointsCount} operations).`);
        } else {
          inconclusiveModules.add('api');
          notes.push(`OpenAPI check inconclusive: ${apiRes.error}`);
        }
      }

      const srvHdr = primaryResponse.headers['server'];
      const pwrHdr = primaryResponse.headers['x-powered-by'];

      targetSummaries.push({
        requestedUrl: rawTarget,
        normalizedUrl: validation.normalizedUrl,
        finalUrl: currentUrl,
        statusCode: primaryResponse.statusCode,
        title: extractHtmlTitle(primaryResponse.bodyText),
        serverHeader: Array.isArray(srvHdr) ? srvHdr.join(', ') : srvHdr ?? null,
        poweredByHeader: Array.isArray(pwrHdr) ? pwrHdr.join(', ') : pwrHdr ?? null,
        authWallDetected,
        redirectChain,
        tls: enabledModules.includes('tls') ? finalTlsInfo : null,
        cookies: auditedCookies,
        corsChecks,
        exposures,
      });
    }

    const findings = deduplicateAndAssignIds(rawFindings);
    const completedAtMs = Date.now();

    const moduleDefs: { id: ModuleId; label: string; limitation: string }[] = [
      { id: 'scope', label: 'Target & Scope Validation', limitation: 'Enforces allowlist, URL normalization, private-IP SSRF guard, and redirect confinement.' },
      { id: 'recon', label: 'HTTP Reconnaissance', limitation: 'Passive header, auth-wall, and title observation across configured paths; no active crawling.' },
      { id: 'tls', label: 'TLS Certificate & Protocol', limitation: 'Probes TLS 1.0/1.1/1.2/1.3 acceptance and leaf certificate validity; reports Inconclusive if local OpenSSL blocks legacy handshakes.' },
      { id: 'headers', label: 'Security Headers', limitation: 'Checks header presence and basic directives; cannot validate runtime CSP nonces.' },
      { id: 'cookies', label: 'Cookie Attribute Review', limitation: 'Consolidates attribute issues per cookie; values are redacted and never stored.' },
      { id: 'cors', label: 'CORS Configuration', limitation: 'Tests untrusted Origin on landing and API paths; regex allowlists require manual verification.' },
      { id: 'exposure', label: 'Public Exposure Checks', limitation: 'Fetches robots.txt and /.well-known/security.txt and confirms by content signature to avoid soft-404s.' },
      { id: 'api', label: 'OpenAPI Passive Audit', limitation: 'Passively inspects imported OpenAPI JSON schema (findings capped at Low/Info without runtime verification).' },
    ];

    const modulesExecuted: ModuleOutcome[] = moduleDefs.map((m) => {
      const enabled = m.id === 'scope' || enabledModules.includes(m.id);
      if (!enabled) {
        return {
          module: m.id,
          label: m.label,
          enabled: false,
          status: 'not_tested',
          findingsCount: 0,
          summary: 'Module disabled by operator.',
          limitation: m.limitation,
        };
      }
      if (m.id === 'api' && !(typeof body.openApiSpec === 'string' && body.openApiSpec.trim())) {
        return {
          module: m.id,
          label: m.label,
          enabled: true,
          status: 'not_tested',
          findingsCount: 0,
          summary: 'No OpenAPI specification provided.',
          limitation: m.limitation,
        };
      }

      const modFindings = findings.filter((f) => f.module === m.id);
      let status: FindingStatus = modFindings.length > 0 ? 'detected' : 'not_detected';
      if (targetSummaries.length === 0 && m.id !== 'scope') {
        status = 'inconclusive';
      } else if (inconclusiveModules.has(m.id) && (modFindings.length === 0 || modFindings.every((f) => f.status === 'inconclusive'))) {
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
            ? 'Check could not complete conclusively; review scan notes and trace log.'
            : modFindings.length > 0
            ? `${modFindings.length} finding(s) recorded.`
            : 'No misconfigurations detected within tested scope.',
        limitation: m.limitation,
      };
    });

    const report: ScanReport = {
      scanId,
      toolName: 'SentinelScan',
      toolVersion: TOOL_VERSION,
      mode: 'live',
      isSimulated: false,
      startedAt,
      completedAt: new Date(completedAtMs).toISOString(),
      durationMs: completedAtMs - startedAtMs,
      aborted,
      scope,
      safety,
      modulesExecuted,
      targetSummaries,
      findings,
      traceLog,
      limitations: SCANNER_LIMITATIONS,
      notes,
    };

    res.json(report);
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SentinelScan v${TOOL_VERSION} running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start SentinelScan server:', err);
  process.exit(1);
});

import React, { useMemo, useState } from 'react';
import { Play, Square, ShieldCheck, AlertTriangle, CheckCircle2, XCircle, Lock } from 'lucide-react';
import { LAB_PROFILES, LabProfile, SAMPLE_OPENAPI_JUICESHOP } from '../engine/labs';
import { parseTargetListInput, validateTargetAgainstScope } from '../engine/scope';
import { ModuleId, SafetyConfig, ScopeConfig } from '../types/scanner';

interface AssessmentRunnerProps {
  mode: 'lab' | 'live';
  setMode: (mode: 'lab' | 'live') => void;
  selectedLabId: string;
  setSelectedLabId: (id: string) => void;
  targetsInput: string;
  setTargetsInput: (val: string) => void;
  extraPathsInput: string;
  setExtraPathsInput: (val: string) => void;
  allowlistInput: string;
  setAllowlistInput: (val: string) => void;
  allowSubdomains: boolean;
  setAllowSubdomains: (val: boolean) => void;
  blockOutOfScopeRedirects: boolean;
  setBlockOutOfScopeRedirects: (val: boolean) => void;
  safety: SafetyConfig;
  setSafety: React.Dispatch<React.SetStateAction<SafetyConfig>>;
  serverAuthConfigured: boolean;
  enabledModules: ModuleId[];
  setEnabledModules: React.Dispatch<React.SetStateAction<ModuleId[]>>;
  openApiSpec: string;
  setOpenApiSpec: (val: string) => void;
  isRunning: boolean;
  errorMsg: string | null;
  onRun: () => void;
  onStop: () => void;
}

const MODULE_OPTIONS: { id: ModuleId; label: string; desc: string }[] = [
  { id: 'recon', label: 'HTTP Reconnaissance', desc: 'Status code, title, server hints, redirect chain, auth-wall detection' },
  { id: 'tls', label: 'TLS Certificate & Protocol Matrix', desc: 'Probes TLS 1.0/1.1/1.2/1.3 acceptance and certificate validity' },
  { id: 'headers', label: 'Security Headers', desc: 'CSP, HSTS, X-Content-Type-Options, Referrer-Policy, Permissions, Framing' },
  { id: 'cookies', label: 'Cookie Attributes (Merged)', desc: 'Consolidated Secure, HttpOnly, SameSite audit per cookie (values redacted)' },
  { id: 'cors', label: 'CORS Configuration', desc: 'Benign untrusted Origin check on landing and API paths' },
  { id: 'exposure', label: 'Public Exposures', desc: 'Documented /robots.txt and /.well-known/security.txt confirmed by content' },
  { id: 'api', label: 'OpenAPI Passive Audit', desc: 'Static OpenAPI schema review (findings capped at Low/Info)' },
];

export const AssessmentRunner: React.FC<AssessmentRunnerProps> = ({
  mode,
  setMode,
  selectedLabId,
  setSelectedLabId,
  targetsInput,
  setTargetsInput,
  extraPathsInput,
  setExtraPathsInput,
  allowlistInput,
  setAllowlistInput,
  allowSubdomains,
  setAllowSubdomains,
  blockOutOfScopeRedirects,
  setBlockOutOfScopeRedirects,
  safety,
  setSafety,
  serverAuthConfigured,
  enabledModules,
  setEnabledModules,
  openApiSpec,
  setOpenApiSpec,
  isRunning,
  errorMsg,
  onRun,
  onStop,
}) => {
  const [showOpenApiEditor, setShowOpenApiEditor] = useState(false);

  const selectedLab: LabProfile =
    LAB_PROFILES.find((l) => l.id === selectedLabId) ?? LAB_PROFILES[0];

  const liveScopePreview = useMemo(() => {
    const targets = parseTargetListInput(targetsInput);
    const allowlistedHosts = parseTargetListInput(allowlistInput);
    const scope: ScopeConfig = {
      targets,
      extraPaths: [],
      allowlistedHosts,
      allowSubdomains,
      blockOutOfScopeRedirects,
    };
    return targets.map((t) => ({
      raw: t,
      result: validateTargetAgainstScope(t, scope, { allowLabDomains: false }),
    }));
  }, [targetsInput, allowlistInput, allowSubdomains, blockOutOfScopeRedirects]);

  const syncAllowlistFromTargets = () => {
    const targets = parseTargetListInput(targetsInput);
    const hosts = new Set<string>(parseTargetListInput(allowlistInput));
    for (const t of targets) {
      try {
        const u = new URL(t);
        if (u.hostname) hosts.add(u.hostname.toLowerCase());
      } catch {
        // ignore invalid URLs while syncing
      }
    }
    setAllowlistInput(Array.from(hosts).join('\n'));
  };

  const toggleModule = (id: ModuleId) => {
    setEnabledModules((prev) =>
      prev.includes(id) ? prev.filter((m) => m !== id) : [...prev, id]
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between border-b border-slate-200 pb-5">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Assessment Configuration
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Define an authorized target scope, additional in-scope paths, conservative safety controls, and passive inspection modules.
          </p>
        </div>

        <div className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-100 p-1 shrink-0">
          <button
            type="button"
            onClick={() => setMode('lab')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              mode === 'lab'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Simulated Dry-Run
          </button>
          <button
            type="button"
            onClick={() => setMode('live')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              mode === 'live'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Live Safe Target
          </button>
        </div>
      </div>

      {errorMsg && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
        >
          <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0 text-red-600" />
          <div>{errorMsg}</div>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        <div className="lg:col-span-7 space-y-6">
          <section className="rounded-xl border border-slate-200 bg-white p-6">
            <h2 className="text-base font-semibold text-slate-900">
              01. Target & Scope Validation
            </h2>
            <p className="mt-1 text-xs text-slate-500">
              {mode === 'lab'
                ? 'Deterministic simulated fixtures clearly labeled as dry-runs in all exports—never presented as live network scans.'
                : 'Only normalized HTTP/HTTPS URLs matching your explicit allowlist are permitted. Loopback, RFC1918 private, and metadata IPs are blocked.'}
            </p>

            {mode === 'lab' ? (
              <div className="mt-4 space-y-3">
                {LAB_PROFILES.map((lab) => {
                  const active = lab.id === selectedLab.id;
                  return (
                    <button
                      key={lab.id}
                      type="button"
                      onClick={() => setSelectedLabId(lab.id)}
                      className={`w-full text-left rounded-lg border p-4 transition-colors ${
                        active
                          ? 'border-blue-600 bg-blue-50/40'
                          : 'border-slate-200 bg-white hover:bg-slate-50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-sm font-semibold text-slate-900">
                          {lab.name}
                        </span>
                        <span className="font-mono text-xs text-slate-500">
                          {lab.targetUrl}
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-slate-600">{lab.subtitle}</p>
                    </button>
                  );
                })}
              </div>
            ) : (
              <div className="mt-4 space-y-4">
                <div>
                  <label
                    htmlFor="targets-input"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Target URLs (single URL or batch list, one per line)
                  </label>
                  <textarea
                    id="targets-input"
                    rows={2}
                    value={targetsInput}
                    onChange={(e) => setTargetsInput(e.target.value)}
                    placeholder="https://example.com"
                    className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/15"
                  />
                </div>

                <div>
                  <label
                    htmlFor="extra-paths-input"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Additional In-Scope Paths (up to 5 relative paths; API paths also tested for CORS)
                  </label>
                  <textarea
                    id="extra-paths-input"
                    rows={2}
                    value={extraPathsInput}
                    onChange={(e) => setExtraPathsInput(e.target.value)}
                    placeholder="/api/health&#10;/login"
                    className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/15"
                  />
                </div>

                <div>
                  <div className="flex items-center justify-between">
                    <label
                      htmlFor="allowlist-input"
                      className="block text-xs font-medium text-slate-700"
                    >
                      Allowlisted Hosts (strict scope boundary)
                    </label>
                    <button
                      type="button"
                      onClick={syncAllowlistFromTargets}
                      className="text-xs font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap"
                    >
                      Extract hosts from targets
                    </button>
                  </div>
                  <textarea
                    id="allowlist-input"
                    rows={2}
                    value={allowlistInput}
                    onChange={(e) => setAllowlistInput(e.target.value)}
                    placeholder="example.com"
                    className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/15"
                  />
                </div>

                <div className="flex flex-wrap gap-5 pt-1">
                  <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={allowSubdomains}
                      onChange={(e) => setAllowSubdomains(e.target.checked)}
                      className="h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-600"
                    />
                    Allow subdomains of allowlisted hosts
                  </label>

                  <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={blockOutOfScopeRedirects}
                      onChange={(e) => setBlockOutOfScopeRedirects(e.target.checked)}
                      className="h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-600"
                    />
                    Block redirects to out-of-scope hosts
                  </label>
                </div>

                {liveScopePreview.length > 0 && (
                  <div className="border-t border-slate-200 pt-3">
                    <div className="text-xs font-medium text-slate-700 mb-2">
                      Pre-Flight Scope Validation
                    </div>
                    <div className="space-y-1.5">
                      {liveScopePreview.map((item, idx) => (
                        <div
                          key={`${item.raw}-${idx}`}
                          className="flex items-start gap-2 text-xs font-mono"
                        >
                          {item.result.valid ? (
                            <CheckCircle2 className="h-3.5 w-3.5 mt-0.5 shrink-0 text-emerald-600" />
                          ) : (
                            <XCircle className="h-3.5 w-3.5 mt-0.5 shrink-0 text-red-600" />
                          )}
                          <div className="min-w-0">
                            <span className="text-slate-800 break-all">
                              {item.result.normalizedUrl ?? item.raw}
                            </span>
                            {!item.result.valid && (
                              <div className="text-red-700 font-sans">
                                {item.result.error}
                              </div>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </section>

          <section className="rounded-xl border border-slate-200 bg-white p-6">
            <div className="flex items-center justify-between gap-4">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  02. Assessment Modules
                </h2>
                <p className="mt-1 text-xs text-slate-500">
                  Disabled modules are explicitly marked as &ldquo;Not Tested&rdquo; in reports.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowOpenApiEditor((s) => !s)}
                className="text-xs font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap shrink-0"
              >
                {showOpenApiEditor ? 'Hide OpenAPI Input' : 'Attach OpenAPI Spec'}
              </button>
            </div>

            <div className="mt-4 divide-y divide-slate-100 border-t border-slate-100">
              {MODULE_OPTIONS.map((mod) => {
                const checked = enabledModules.includes(mod.id);
                return (
                  <label
                    key={mod.id}
                    className="flex items-start gap-3 py-3 cursor-pointer hover:bg-slate-50/70 px-1 rounded"
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleModule(mod.id)}
                      className="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-600"
                    />
                    <div className="min-w-0">
                      <div className="text-sm font-medium text-slate-900">
                        {mod.label}
                      </div>
                      <div className="text-xs text-slate-500">{mod.desc}</div>
                    </div>
                  </label>
                );
              })}
            </div>

            {showOpenApiEditor && (
              <div className="mt-4 border-t border-slate-200 pt-4">
                <div className="flex items-center justify-between mb-1.5">
                  <label
                    htmlFor="runner-openapi"
                    className="text-xs font-medium text-slate-700"
                  >
                    Optional OpenAPI 3.x / Swagger 2.0 JSON (Passive Check)
                  </label>
                  <button
                    type="button"
                    onClick={() => setOpenApiSpec(SAMPLE_OPENAPI_JUICESHOP)}
                    className="text-xs font-medium text-blue-700 hover:text-blue-800"
                  >
                    Load Sample Spec
                  </button>
                </div>
                <textarea
                  id="runner-openapi"
                  rows={5}
                  value={openApiSpec}
                  onChange={(e) => setOpenApiSpec(e.target.value)}
                  placeholder='{"openapi": "3.0.3", "info": {"title": "My API", "version": "1.0"}, ...}'
                  className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:bg-white focus:outline-none focus:ring-2 focus:ring-blue-600/15"
                />
              </div>
            )}
          </section>
        </div>

        <div className="lg:col-span-5 space-y-6">
          <section className="rounded-xl border border-slate-200 bg-white p-6">
            <h2 className="text-base font-semibold text-slate-900">
              03. Safety Controls & Authenticated Mode
            </h2>
            <p className="mt-1 text-xs text-slate-500">
              Conservative bounds prevent excessive traffic and protect credentials.
            </p>

            <div className="mt-4 grid grid-cols-2 gap-4">
              <div>
                <label
                  htmlFor="rate-limit"
                  className="block text-xs font-medium text-slate-700"
                >
                  Request Delay (ms)
                </label>
                <input
                  id="rate-limit"
                  type="number"
                  min={300}
                  max={3000}
                  step={100}
                  value={safety.rateLimitMs}
                  onChange={(e) =>
                    setSafety((s) => ({ ...s, rateLimitMs: Number(e.target.value) || 500 }))
                  }
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 tabular-nums focus:border-blue-600 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="timeout-ms"
                  className="block text-xs font-medium text-slate-700"
                >
                  Request Timeout (ms)
                </label>
                <input
                  id="timeout-ms"
                  type="number"
                  min={1500}
                  max={8000}
                  step={500}
                  value={safety.timeoutMs}
                  onChange={(e) =>
                    setSafety((s) => ({ ...s, timeoutMs: Number(e.target.value) || 5000 }))
                  }
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 tabular-nums focus:border-blue-600 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="max-bytes"
                  className="block text-xs font-medium text-slate-700"
                >
                  Max Response (KB)
                </label>
                <input
                  id="max-bytes"
                  type="number"
                  min={16}
                  max={512}
                  step={16}
                  value={Math.round(safety.maxResponseBytes / 1024)}
                  onChange={(e) =>
                    setSafety((s) => ({
                      ...s,
                      maxResponseBytes: (Number(e.target.value) || 256) * 1024,
                    }))
                  }
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 tabular-nums focus:border-blue-600 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="max-redirects"
                  className="block text-xs font-medium text-slate-700"
                >
                  Max Scope Redirects
                </label>
                <input
                  id="max-redirects"
                  type="number"
                  min={0}
                  max={5}
                  value={safety.maxRedirects}
                  onChange={(e) =>
                    setSafety((s) => ({ ...s, maxRedirects: Number(e.target.value) || 3 }))
                  }
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 tabular-nums focus:border-blue-600 focus:outline-none"
                />
              </div>
            </div>

            <div className="mt-4">
              <label
                htmlFor="user-agent"
                className="block text-xs font-medium text-slate-700"
              >
                Scanner User-Agent Identification
              </label>
              <input
                id="user-agent"
                type="text"
                value={safety.userAgent}
                onChange={(e) =>
                  setSafety((s) => ({ ...s, userAgent: e.target.value }))
                }
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
              />
            </div>

            {/* Authenticated HTTPS scanning via server env var */}
            <div className="mt-4 border-t border-slate-200 pt-4 space-y-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
                <Lock className="h-3.5 w-3.5 text-slate-500" />
                <span>Authenticated HTTPS Scanning (Server Env)</span>
              </div>
              <label className="flex items-start gap-2.5 text-xs text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={safety.useServerAuth}
                  onChange={(e) =>
                    setSafety((s) => ({ ...s, useServerAuth: e.target.checked }))
                  }
                  className="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-600"
                />
                <span>
                  Send server <code className="font-mono text-slate-900">SENTINELSCAN_AUTH_HEADER</code> strictly over HTTPS to the target&apos;s own origin (never logged or exported).
                </span>
              </label>
              <div className="text-xs text-slate-500">
                Server credential status:{' '}
                <span className={serverAuthConfigured ? 'text-emerald-700 font-medium' : 'text-slate-600'}>
                  {serverAuthConfigured ? 'Configured in server environment' : 'Not configured in server environment'}
                </span>
              </div>
            </div>

            <div className="mt-5 border-t border-slate-200 pt-4 space-y-3">
              <div className="flex items-start gap-2.5">
                <ShieldCheck className="h-4 w-4 mt-0.5 shrink-0 text-blue-700" />
                <div className="text-xs text-slate-700">
                  <span className="font-semibold text-slate-900">Authorization Confirmation:</span>{' '}
                  Assess only applications you own or have written permission to evaluate.
                </div>
              </div>

              <label className="flex items-start gap-2.5 text-xs text-slate-800 cursor-pointer">
                <input
                  type="checkbox"
                  checked={safety.authorizationConfirmed}
                  onChange={(e) =>
                    setSafety((s) => ({ ...s, authorizationConfirmed: e.target.checked }))
                  }
                  className="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-600"
                />
                <span>
                  I confirm that all configured targets are explicitly authorized for passive security configuration assessment.
                </span>
              </label>

              <div>
                <label
                  htmlFor="auth-note"
                  className="block text-xs font-medium text-slate-700"
                >
                  Authorization Reference / Ticket (logged in report)
                </label>
                <input
                  id="auth-note"
                  type="text"
                  value={safety.authorizationNote}
                  onChange={(e) =>
                    setSafety((s) => ({ ...s, authorizationNote: e.target.value }))
                  }
                  placeholder="e.g., Lab-TrackA-2026 or Change-Ticket-412"
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
                />
              </div>
            </div>

            <div className="mt-6 flex items-center gap-3">
              {isRunning ? (
                <button
                  type="button"
                  onClick={onStop}
                  className="inline-flex flex-1 items-center justify-center gap-2 rounded-lg bg-red-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-red-700 transition-colors whitespace-nowrap"
                >
                  <Square className="h-4 w-4" />
                  Stop Assessment
                </button>
              ) : (
                <button
                  type="button"
                  onClick={onRun}
                  disabled={!safety.authorizationConfirmed || enabledModules.length === 0}
                  className="inline-flex flex-1 items-center justify-center gap-2 rounded-lg bg-blue-700 px-4 py-2.5 text-sm font-medium text-white hover:bg-blue-800 disabled:bg-slate-300 disabled:cursor-not-allowed transition-colors whitespace-nowrap"
                >
                  <Play className="h-4 w-4" />
                  {mode === 'lab' ? 'Run Simulated Dry-Run' : 'Run Live Assessment'}
                </button>
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
};

import React, { useMemo, useState } from 'react';
import { ExternalLink, Search, Download, AlertTriangle } from 'lucide-react';
import { Finding, ScanReport, Severity } from '../types/scanner';

interface FindingsViewProps {
  report: ScanReport | null;
  onGoToRunner: () => void;
  onExportHtml: (report: ScanReport) => void;
  onExportJson: (report: ScanReport) => void;
}

const SEVERITY_TEXT_CLASS: Record<Severity, string> = {
  High: 'text-red-700 font-semibold',
  Medium: 'text-amber-700 font-semibold',
  Low: 'text-blue-700 font-medium',
  Info: 'text-slate-600 font-medium',
};

const STATUS_LABEL: Record<string, { label: string; cls: string }> = {
  detected: { label: 'Detected', cls: 'text-amber-700 font-medium' },
  not_detected: { label: 'Not Detected', cls: 'text-emerald-700 font-medium' },
  not_tested: { label: 'Not Tested', cls: 'text-slate-500' },
  inconclusive: { label: 'Inconclusive', cls: 'text-red-700 font-medium' },
};

export const FindingsView: React.FC<FindingsViewProps> = ({
  report,
  onGoToRunner,
  onExportHtml,
  onExportJson,
}) => {
  const [severityFilter, setSeverityFilter] = useState<'ALL' | Severity>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [highlightedReqId, setHighlightedReqId] = useState<string | null>(null);
  const [activeSubTab, setActiveSubTab] = useState<'findings' | 'coverage' | 'owasp' | 'recon'>('findings');

  const counts = useMemo(() => {
    const list = report?.findings ?? [];
    return {
      High: list.filter((f) => f.severity === 'High').length,
      Medium: list.filter((f) => f.severity === 'Medium').length,
      Low: list.filter((f) => f.severity === 'Low').length,
      Info: list.filter((f) => f.severity === 'Info').length,
    };
  }, [report]);

  const owaspSummary = useMemo(() => {
    if (!report) return [];
    const map = new Map<string, { category: string; count: number; maxSeverity: Severity }>();
    const rank: Record<Severity, number> = { High: 4, Medium: 3, Low: 2, Info: 1 };
    for (const f of report.findings) {
      const prev = map.get(f.owaspCategory);
      if (!prev) {
        map.set(f.owaspCategory, { category: f.owaspCategory, count: 1, maxSeverity: f.severity });
      } else {
        prev.count += 1;
        if (rank[f.severity] > rank[prev.maxSeverity]) {
          prev.maxSeverity = f.severity;
        }
      }
    }
    return Array.from(map.values()).sort((a, b) => b.count - a.count);
  }, [report]);

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    const q = searchQuery.trim().toLowerCase();
    return report.findings.filter((f) => {
      if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.id.toLowerCase().includes(q) ||
        f.owaspCategory.toLowerCase().includes(q) ||
        f.module.toLowerCase().includes(q) ||
        f.affectedUrl.toLowerCase().includes(q) ||
        f.evidence.toLowerCase().includes(q)
      );
    });
  }, [report, severityFilter, searchQuery]);

  const activeFinding: Finding | null = useMemo(() => {
    if (filteredFindings.length === 0) return null;
    return filteredFindings.find((f) => f.id === selectedFindingId) ?? filteredFindings[0];
  }, [filteredFindings, selectedFindingId]);

  const jumpToRequest = (reqId: string) => {
    setHighlightedReqId(reqId);
    setActiveSubTab('recon');
  };

  if (!report) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-12 text-center">
        <h2 className="text-lg font-semibold text-slate-900">No Assessment Results Loaded</h2>
        <p className="mt-2 max-w-md mx-auto text-sm text-slate-600">
          Run a simulated dry-run or an authorized live HTTP/TLS check to populate findings, module coverage, and redacted evidence.
        </p>
        <button
          type="button"
          onClick={onGoToRunner}
          className="mt-5 inline-flex items-center rounded-lg bg-blue-700 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800 transition-colors"
        >
          Configure First Assessment
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {report.isSimulated && (
        <div className="flex items-start gap-3 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-900">
          <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0 text-amber-700" />
          <div>
            <span className="font-semibold">
              {report.simulationLabel ?? 'SIMULATED DRY-RUN — NOT A LIVE NETWORK SCAN'}:
            </span>{' '}
            These results were produced deterministically from built-in training fixtures with zero outbound network requests.
          </div>
        </div>
      )}

      {/* Header row */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between border-b border-slate-200 pb-5">
        <div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
            <span className="font-mono">{report.scanId}</span>
            <span aria-hidden="true">·</span>
            <span>Mode: {report.isSimulated ? 'SIMULATED DRY-RUN' : report.mode.toUpperCase()}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{report.durationMs} ms</span>
            <span aria-hidden="true">·</span>
            <span>{new Date(report.completedAt).toLocaleString()}</span>
          </div>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-900">
            Assessment Findings & Evidence
          </h1>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => onExportJson(report)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <Download className="h-3.5 w-3.5" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={() => onExportHtml(report)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-blue-700 px-3 py-2 text-xs font-medium text-white hover:bg-blue-800 whitespace-nowrap shrink-0"
          >
            <Download className="h-3.5 w-3.5" />
            Export HTML
          </button>
        </div>
      </div>

      {/* 4-Column KPI strip */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-4">
          <div className="text-xs font-medium text-slate-500">High Severity</div>
          <div className="mt-1 text-2xl font-semibold text-red-700 tabular-nums font-mono">
            {counts.High}
          </div>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4">
          <div className="text-xs font-medium text-slate-500">Medium Severity</div>
          <div className="mt-1 text-2xl font-semibold text-amber-700 tabular-nums font-mono">
            {counts.Medium}
          </div>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4">
          <div className="text-xs font-medium text-slate-500">Low Severity</div>
          <div className="mt-1 text-2xl font-semibold text-blue-700 tabular-nums font-mono">
            {counts.Low}
          </div>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4">
          <div className="text-xs font-medium text-slate-500">Informational</div>
          <div className="mt-1 text-2xl font-semibold text-slate-700 tabular-nums font-mono">
            {counts.Info}
          </div>
        </div>
      </div>

      {/* Sub-view segmented tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex flex-wrap items-center rounded-lg border border-slate-200 bg-slate-100 p-1">
          <button
            type="button"
            onClick={() => setActiveSubTab('findings')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              activeSubTab === 'findings'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Findings ({report.findings.length})
          </button>
          <button
            type="button"
            onClick={() => setActiveSubTab('coverage')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              activeSubTab === 'coverage'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Module Coverage ({report.modulesExecuted.length})
          </button>
          <button
            type="button"
            onClick={() => setActiveSubTab('owasp')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              activeSubTab === 'owasp'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            OWASP Mapping ({owaspSummary.length})
          </button>
          <button
            type="button"
            onClick={() => setActiveSubTab('recon')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              activeSubTab === 'recon'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Target Recon & Trace ({report.traceLog.length})
          </button>
        </div>

        {report.notes.length > 0 && (
          <div className="text-xs text-slate-600">{report.notes[0]}</div>
        )}
      </div>

      {activeSubTab === 'findings' && (
        <div className="space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="inline-flex flex-wrap items-center gap-1 rounded-lg border border-slate-200 bg-white p-1">
              {(['ALL', 'High', 'Medium', 'Low', 'Info'] as const).map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    severityFilter === sev
                      ? 'bg-slate-900 text-white'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {sev === 'ALL' ? 'All Severities' : sev}
                </button>
              ))}
            </div>

            <div className="relative w-full sm:w-72">
              <Search className="h-3.5 w-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by hash ID, OWASP, URL, or evidence..."
                className="w-full rounded-lg border border-slate-300 bg-white pl-8 pr-3 py-1.5 text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
              />
            </div>
          </div>

          {filteredFindings.length === 0 ? (
            <div className="rounded-xl border border-slate-200 bg-white p-8 text-center text-sm text-slate-600">
              {report.findings.length === 0
                ? 'No misconfigurations were detected across the enabled passive modules.'
                : 'No findings match the current filter criteria.'}
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
              <div className="lg:col-span-5 rounded-xl border border-slate-200 bg-white divide-y divide-slate-100 overflow-hidden">
                {filteredFindings.map((f) => {
                  const selected = activeFinding?.id === f.id;
                  return (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setSelectedFindingId(f.id)}
                      className={`w-full text-left px-4 py-3.5 transition-colors ${
                        selected ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-mono text-slate-500">
                          {f.id} · {f.module}
                        </span>
                        <span className={SEVERITY_TEXT_CLASS[f.severity]}>
                          {f.severity}
                        </span>
                      </div>
                      <div className="mt-1 text-sm font-medium text-slate-900 line-clamp-2">
                        {f.title}
                      </div>
                      <div className="mt-1 text-xs text-slate-500 truncate">
                        {f.owaspCategory}
                      </div>
                      <div className="mt-0.5 font-mono text-xs text-slate-500 truncate">
                        {f.affectedUrl}
                      </div>
                    </button>
                  );
                })}
              </div>

              {activeFinding && (
                <div className="lg:col-span-7 rounded-xl border border-slate-200 bg-white p-6 space-y-5">
                  <div className="border-b border-slate-200 pb-4">
                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                      <span className={SEVERITY_TEXT_CLASS[activeFinding.severity]}>
                        {activeFinding.severity} Severity
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono">{activeFinding.id}</span>
                      <span aria-hidden="true">·</span>
                      <span>Status: {activeFinding.status}</span>
                      <span aria-hidden="true">·</span>
                      <span>Confidence: {activeFinding.confidence}</span>
                      <span aria-hidden="true">·</span>
                      <span>{activeFinding.owaspCategory}</span>
                    </div>
                    <h2 className="mt-2 text-lg font-semibold text-slate-900">
                      {activeFinding.title}
                    </h2>
                    <div className="mt-1 font-mono text-xs text-slate-600 break-all">
                      {activeFinding.affectedUrl}
                    </div>
                  </div>

                  <div>
                    <h3 className="text-xs font-semibold text-slate-900">Description</h3>
                    <p className="mt-1 text-sm text-slate-700 leading-relaxed">
                      {activeFinding.description}
                    </p>
                  </div>

                  <div>
                    <h3 className="text-xs font-semibold text-slate-900">Recorded Evidence</h3>
                    <pre className="mt-1.5 overflow-x-auto rounded-lg bg-slate-900 px-4 py-3 font-mono text-xs text-slate-100 whitespace-pre-wrap break-all">
                      {activeFinding.evidence}
                    </pre>
                  </div>

                  <div>
                    <h3 className="text-xs font-semibold text-slate-900">Linked Request Trace</h3>
                    <div className="mt-1.5 flex flex-wrap gap-2">
                      {activeFinding.traceRequestIds.length === 0 ? (
                        <span className="text-xs text-slate-500">No trace request ID attached.</span>
                      ) : (
                        activeFinding.traceRequestIds.map((reqId) => (
                          <button
                            key={reqId}
                            type="button"
                            onClick={() => jumpToRequest(reqId)}
                            className="rounded border border-slate-300 bg-slate-50 px-2.5 py-1 font-mono text-xs text-blue-700 hover:bg-blue-50"
                          >
                            Inspect {reqId}
                          </button>
                        ))
                      )}
                    </div>
                  </div>

                  <div>
                    <h3 className="text-xs font-semibold text-slate-900">Security Impact</h3>
                    <p className="mt-1 text-sm text-slate-700 leading-relaxed">
                      {activeFinding.impact}
                    </p>
                  </div>

                  <div>
                    <h3 className="text-xs font-semibold text-slate-900">Remediation Guidance</h3>
                    <p className="mt-1 text-sm text-slate-700 leading-relaxed">
                      {activeFinding.remediation}
                    </p>
                  </div>

                  {activeFinding.references.length > 0 && (
                    <div className="border-t border-slate-200 pt-4">
                      <h3 className="text-xs font-semibold text-slate-900">References</h3>
                      <div className="mt-2 flex flex-wrap gap-4">
                        {activeFinding.references.map((ref) => (
                          <a
                            key={ref.url}
                            href={ref.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:underline"
                          >
                            {ref.label}
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {activeSubTab === 'coverage' && (
        <div className="space-y-6">
          <div className="rounded-xl border border-slate-200 bg-white overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-slate-600">
                <tr>
                  <th className="px-4 py-3 font-semibold">Module</th>
                  <th className="px-4 py-3 font-semibold">Outcome</th>
                  <th className="px-4 py-3 font-semibold text-right">Findings</th>
                  <th className="px-4 py-3 font-semibold">Observation</th>
                  <th className="px-4 py-3 font-semibold">Known Scope / Limitation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {report.modulesExecuted.map((m) => {
                  const st = STATUS_LABEL[m.status] ?? { label: m.status, cls: 'text-slate-700' };
                  return (
                    <tr key={m.module} className="hover:bg-slate-50/70">
                      <td className="px-4 py-3 font-medium text-slate-900 whitespace-nowrap">
                        {m.label}
                      </td>
                      <td className={`px-4 py-3 whitespace-nowrap ${st.cls}`}>{st.label}</td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-900">
                        {m.findingsCount}
                      </td>
                      <td className="px-4 py-3 text-slate-700">{m.summary}</td>
                      <td className="px-4 py-3 text-slate-500">{m.limitation}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {report.limitations?.length > 0 && (
            <div className="rounded-xl border border-slate-200 bg-white p-6">
              <h2 className="text-sm font-semibold text-slate-900">
                Assessment Limitations &amp; Scope Boundaries
              </h2>
              <ul className="mt-3 list-disc pl-5 space-y-1.5 text-xs text-slate-600 leading-relaxed">
                {report.limitations.map((lim, i) => (
                  <li key={i}>{lim}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {activeSubTab === 'owasp' && (
        <div className="rounded-xl border border-slate-200 bg-white overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-slate-600">
              <tr>
                <th className="px-4 py-3 font-semibold">OWASP Top 10 / API Top 10 Category</th>
                <th className="px-4 py-3 font-semibold">Highest Severity</th>
                <th className="px-4 py-3 font-semibold text-right">Findings</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {owaspSummary.length === 0 ? (
                <tr>
                  <td colSpan={3} className="px-4 py-6 text-center text-slate-500">
                    No findings mapped to OWASP categories in this assessment.
                  </td>
                </tr>
              ) : (
                owaspSummary.map((row) => (
                  <tr key={row.category} className="hover:bg-slate-50/70">
                    <td className="px-4 py-3 font-medium text-slate-900">{row.category}</td>
                    <td className={`px-4 py-3 ${SEVERITY_TEXT_CLASS[row.maxSeverity]}`}>
                      {row.maxSeverity}
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-900">
                      {row.count}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}

      {activeSubTab === 'recon' && (
        <div className="space-y-6">
          {report.targetSummaries.map((t) => (
            <div
              key={t.normalizedUrl}
              className="rounded-xl border border-slate-200 bg-white p-6 space-y-5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3">
                <div>
                  <div className="font-mono text-sm font-semibold text-slate-900">
                    {t.normalizedUrl}
                  </div>
                  <div className="mt-0.5 text-xs text-slate-500">
                    HTTP {t.statusCode ?? 'N/A'} · Title: {t.title ?? 'None'} · Server:{' '}
                    {t.serverHeader ?? 'Suppressed'}
                    {t.authWallDetected ? ' · Auth Boundary Encountered' : ''}
                  </div>
                </div>
                {t.tls && (
                  <div className="text-xs text-slate-600 font-mono">
                    {t.tls.protocol} · {t.tls.cipher ?? 'cipher unknown'} ·{' '}
                    {typeof t.tls.daysRemaining === 'number'
                      ? `${t.tls.daysRemaining}d cert validity`
                      : 'expiry unknown'}
                  </div>
                )}
              </div>

              {t.tls?.acceptedProtocols && t.tls.acceptedProtocols.length > 0 && (
                <div>
                  <h3 className="text-xs font-semibold text-slate-900 mb-2">
                    TLS Protocol Acceptance Probe
                  </h3>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs font-mono">
                    {t.tls.acceptedProtocols.map((p) => (
                      <div key={p.version} className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
                        <div className="font-semibold text-slate-900">{p.version}</div>
                        <div className={p.accepted === true ? ((p.version === 'TLSv1' || p.version === 'TLSv1.1') ? 'text-red-700' : 'text-emerald-700') : p.accepted === false ? 'text-slate-600' : 'text-amber-700'}>
                          {p.accepted === true ? 'Accepted' : p.accepted === false ? 'Rejected' : 'Inconclusive'}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {t.redirectChain.length > 0 && (
                <div>
                  <h3 className="text-xs font-semibold text-slate-900 mb-2">
                    Redirect Chain Inspection
                  </h3>
                  <div className="space-y-1.5 text-xs font-mono">
                    {t.redirectChain.map((hop, idx) => (
                      <div key={idx} className="text-slate-700">
                        [{hop.status}] {hop.from} → {hop.to}{' '}
                        {hop.blocked ? (
                          <span className="text-red-700 font-sans font-medium">
                            (Blocked: {hop.reason})
                          </span>
                        ) : (
                          <span className="text-emerald-700 font-sans">(In-scope)</span>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {t.cookies.length > 0 && (
                <div>
                  <h3 className="text-xs font-semibold text-slate-900 mb-2">
                    Audited Cookies (Live Values Never Stored)
                  </h3>
                  <div className="overflow-x-auto border border-slate-200 rounded-lg">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                        <tr>
                          <th className="px-3 py-2 font-semibold">Name</th>
                          <th className="px-3 py-2 font-semibold">Category</th>
                          <th className="px-3 py-2 font-semibold">Value</th>
                          <th className="px-3 py-2 font-semibold">Secure</th>
                          <th className="px-3 py-2 font-semibold">HttpOnly</th>
                          <th className="px-3 py-2 font-semibold">SameSite</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 font-mono">
                        {t.cookies.map((c, idx) => (
                          <tr key={`${c.name}-${idx}`}>
                            <td className="px-3 py-2 text-slate-900">{c.name}</td>
                            <td className="px-3 py-2 font-sans text-slate-600">{c.category}</td>
                            <td className="px-3 py-2 text-slate-400">{c.valueRedacted}</td>
                            <td className={`px-3 py-2 ${c.secure ? 'text-emerald-700' : 'text-red-700'}`}>
                              {String(c.secure)}
                            </td>
                            <td className={`px-3 py-2 ${c.httpOnly ? 'text-emerald-700' : 'text-amber-700'}`}>
                              {String(c.httpOnly)}
                            </td>
                            <td className="px-3 py-2 text-slate-700">{c.sameSite ?? 'unset'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          ))}

          <div className="rounded-xl border border-slate-200 bg-white overflow-x-auto">
            <div className="px-4 py-3 border-b border-slate-200 text-xs font-semibold text-slate-900">
              HTTP &amp; TLS Request Trace Log
            </div>
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th className="px-4 py-2.5 font-semibold">Req ID</th>
                  <th className="px-4 py-2.5 font-semibold">Method</th>
                  <th className="px-4 py-2.5 font-semibold">URL</th>
                  <th className="px-4 py-2.5 font-semibold text-right">Status</th>
                  <th className="px-4 py-2.5 font-semibold text-right">Latency</th>
                  <th className="px-4 py-2.5 font-semibold text-right">Size</th>
                  <th className="px-4 py-2.5 font-semibold">Note</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-mono">
                {report.traceLog.map((row) => {
                  const isHighlighted = highlightedReqId === row.requestId;
                  return (
                    <tr
                      key={row.requestId}
                      className={isHighlighted ? 'bg-blue-50' : 'hover:bg-slate-50/70'}
                    >
                      <td className="px-4 py-2.5 font-semibold text-blue-700 whitespace-nowrap">
                        {row.requestId}
                      </td>
                      <td className="px-4 py-2.5 text-slate-900">{row.method}</td>
                      <td className="px-4 py-2.5 text-slate-700 break-all">{row.url}</td>
                      <td className="px-4 py-2.5 text-right tabular-nums text-slate-800">
                        {row.status ?? 'ERR'}
                      </td>
                      <td className="px-4 py-2.5 text-right tabular-nums text-slate-600">
                        {row.latencyMs} ms
                      </td>
                      <td className="px-4 py-2.5 text-right tabular-nums text-slate-600">
                        {row.responseBytes} B
                      </td>
                      <td className="px-4 py-2.5 font-sans text-slate-600">
                        {row.note}
                        {row.authHeaderSent ? ' · Auth header applied (redacted)' : ''}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};

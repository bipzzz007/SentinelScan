import React, { useMemo, useState } from 'react';
import { Download, Eye, Trash2, GitCompare } from 'lucide-react';
import { ScanReport } from '../types/scanner';

interface ReportsHistoryViewProps {
  history: ScanReport[];
  activeReportId: string | null;
  onSelectReport: (report: ScanReport) => void;
  onDeleteReport: (scanId: string) => void;
  onExportJson: (report: ScanReport) => void;
  onExportHtml: (report: ScanReport) => void;
  onExportMarkdown: (report: ScanReport) => void;
}

export const ReportsHistoryView: React.FC<ReportsHistoryViewProps> = ({
  history,
  activeReportId,
  onSelectReport,
  onDeleteReport,
  onExportJson,
  onExportHtml,
  onExportMarkdown,
}) => {
  const [beforeId, setBeforeId] = useState<string>(() => history[1]?.scanId ?? history[0]?.scanId ?? '');
  const [afterId, setAfterId] = useState<string>(() => history[0]?.scanId ?? '');

  const diff = useMemo(() => {
    const before = history.find((h) => h.scanId === beforeId);
    const after = history.find((h) => h.scanId === afterId);
    if (!before || !after) return null;

    const beforeMap = new Map(before.findings.map((f) => [f.id, f]));
    const afterMap = new Map(after.findings.map((f) => [f.id, f]));

    const resolved = before.findings.filter((f) => !afterMap.has(f.id));
    const introduced = after.findings.filter((f) => !beforeMap.has(f.id));
    const persisting = after.findings.filter((f) => beforeMap.has(f.id));

    return { before, after, resolved, introduced, persisting };
  }, [history, beforeId, afterId]);

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-200 pb-5">
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
          Saved Scan History, Diff &amp; Exports
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Compare before/after assessments using stable hash-based finding IDs and export JSON, HTML, or Markdown deliverables.
        </p>
      </div>

      {/* Before / After Comparison using stable hash IDs */}
      {history.length >= 2 && (
        <section className="rounded-xl border border-slate-200 bg-white p-6 space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-2">
              <GitCompare className="h-4 w-4 text-blue-700" />
              <h2 className="text-base font-semibold text-slate-900">
                Before / After Assessment Comparison
              </h2>
            </div>

            <div className="flex flex-wrap items-center gap-3 text-xs">
              <label className="flex items-center gap-1.5 text-slate-600">
                Before:
                <select
                  value={beforeId}
                  onChange={(e) => setBeforeId(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900"
                >
                  {history.map((h) => (
                    <option key={h.scanId} value={h.scanId}>
                      {h.scanId} ({h.findings.length})
                    </option>
                  ))}
                </select>
              </label>

              <label className="flex items-center gap-1.5 text-slate-600">
                After:
                <select
                  value={afterId}
                  onChange={(e) => setAfterId(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900"
                >
                  {history.map((h) => (
                    <option key={h.scanId} value={h.scanId}>
                      {h.scanId} ({h.findings.length})
                    </option>
                  ))}
                </select>
              </label>
            </div>
          </div>

          {diff && (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
                <div className="text-xs font-medium text-emerald-700">
                  Resolved / Fixed ({diff.resolved.length})
                </div>
                <ul className="mt-2 space-y-1 text-xs text-slate-700">
                  {diff.resolved.length === 0 ? (
                    <li className="text-slate-500">None</li>
                  ) : (
                    diff.resolved.slice(0, 5).map((f) => (
                      <li key={f.id} className="truncate">
                        <span className="font-mono text-slate-500">{f.id}</span> · {f.title}
                      </li>
                    ))
                  )}
                </ul>
              </div>

              <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
                <div className="text-xs font-medium text-red-700">
                  New / Introduced ({diff.introduced.length})
                </div>
                <ul className="mt-2 space-y-1 text-xs text-slate-700">
                  {diff.introduced.length === 0 ? (
                    <li className="text-slate-500">None</li>
                  ) : (
                    diff.introduced.slice(0, 5).map((f) => (
                      <li key={f.id} className="truncate">
                        <span className="font-mono text-slate-500">{f.id}</span> · {f.title}
                      </li>
                    ))
                  )}
                </ul>
              </div>

              <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
                <div className="text-xs font-medium text-slate-700">
                  Persisting ({diff.persisting.length})
                </div>
                <ul className="mt-2 space-y-1 text-xs text-slate-700">
                  {diff.persisting.length === 0 ? (
                    <li className="text-slate-500">None</li>
                  ) : (
                    diff.persisting.slice(0, 5).map((f) => (
                      <li key={f.id} className="truncate">
                        <span className="font-mono text-slate-500">{f.id}</span> · {f.title}
                      </li>
                    ))
                  )}
                </ul>
              </div>
            </div>
          )}
        </section>
      )}

      {history.length === 0 ? (
        <div className="rounded-xl border border-slate-200 bg-white p-10 text-center text-sm text-slate-600">
          No assessment runs saved yet. Execute a simulated dry-run, live assessment, or offline artifact analysis to store a report here.
        </div>
      ) : (
        <div className="rounded-xl border border-slate-200 bg-white overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-slate-600">
              <tr>
                <th className="px-4 py-3 font-semibold">Scan ID</th>
                <th className="px-4 py-3 font-semibold">Type</th>
                <th className="px-4 py-3 font-semibold">Target(s)</th>
                <th className="px-4 py-3 font-semibold">Completed</th>
                <th className="px-4 py-3 font-semibold text-right">Findings</th>
                <th className="px-4 py-3 font-semibold text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {history.map((item) => {
                const isActive = item.scanId === activeReportId;
                return (
                  <tr
                    key={item.scanId}
                    className={isActive ? 'bg-blue-50/50' : 'hover:bg-slate-50/70'}
                  >
                    <td className="px-4 py-3 font-mono font-medium text-slate-900 whitespace-nowrap">
                      {item.scanId}
                    </td>
                    <td className="px-4 py-3 uppercase whitespace-nowrap">
                      <span className={item.isSimulated ? 'text-amber-700 font-medium' : 'text-slate-600'}>
                        {item.isSimulated ? 'SIMULATED DRY-RUN' : item.mode}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-700 max-w-xs truncate">
                      {item.scope.targets.join(', ')}
                    </td>
                    <td className="px-4 py-3 text-slate-600 tabular-nums whitespace-nowrap">
                      {new Date(item.completedAt).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums font-semibold text-slate-900">
                      {item.findings.length}
                    </td>
                    <td className="px-4 py-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onSelectReport(item)}
                          className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                        >
                          <Eye className="h-3 w-3" />
                          Inspect
                        </button>
                        <button
                          type="button"
                          onClick={() => onExportJson(item)}
                          className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                        >
                          <Download className="h-3 w-3" />
                          JSON
                        </button>
                        <button
                          type="button"
                          onClick={() => onExportHtml(item)}
                          className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                        >
                          <Download className="h-3 w-3" />
                          HTML
                        </button>
                        <button
                          type="button"
                          onClick={() => onExportMarkdown(item)}
                          className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                        >
                          <Download className="h-3 w-3" />
                          MD
                        </button>
                        <button
                          type="button"
                          aria-label={`Delete ${item.scanId}`}
                          onClick={() => onDeleteReport(item.scanId)}
                          className="inline-flex items-center rounded border border-slate-200 p-1 text-slate-500 hover:border-red-200 hover:text-red-700"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  BookOpen,
  FileCode2,
  FileSpreadsheet,
  Menu,
  Shield,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { ArchitectureTestView } from './components/ArchitectureTestView';
import { AssessmentRunner } from './components/AssessmentRunner';
import { FindingsView } from './components/FindingsView';
import { PassiveAnalyzerView } from './components/PassiveAnalyzerView';
import { ReportsHistoryView } from './components/ReportsHistoryView';
import { LAB_PROFILES, runSimulatedLabScan } from './engine/labs';
import {
  exportReportAsHtml,
  exportReportAsJson,
  exportReportAsMarkdown,
} from './engine/reporting';
import { parseTargetListInput } from './engine/scope';
import { ModuleId, SafetyConfig, ScanReport, ScopeConfig } from './types/scanner';

type NavTab = 'runner' | 'findings' | 'passive' | 'reports' | 'architecture';

const STORAGE_KEY = 'sentinelscan_reports_v1_1';

const NAV_ITEMS: { id: NavTab; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'runner', label: 'Assessment Runner', icon: SlidersHorizontal },
  { id: 'findings', label: 'Findings & Evidence', icon: Activity },
  { id: 'passive', label: 'Offline & OpenAPI', icon: FileCode2 },
  { id: 'reports', label: 'Reports & History', icon: FileSpreadsheet },
  { id: 'architecture', label: 'Architecture & Tests', icon: BookOpen },
];

const DEFAULT_SAFETY: SafetyConfig = {
  rateLimitMs: 500,
  timeoutMs: 5000,
  maxResponseBytes: 262144,
  maxRedirects: 3,
  userAgent: 'SentinelScan-Assessment/1.1 (+educational-safe-audit)',
  authorizationConfirmed: true,
  authorizationNote: 'Authorized Lab Track A Evaluation',
  useServerAuth: false,
};

const ALL_MODULES: ModuleId[] = ['recon', 'tls', 'headers', 'cookies', 'cors', 'exposure', 'api'];

function triggerDownload(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function loadInitialHistory(): ScanReport[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed) && parsed.length > 0) {
        return parsed as ScanReport[];
      }
    }
  } catch {
    // ignore corrupted localStorage
  }
  const juiceShop = runSimulatedLabScan(
    LAB_PROFILES[0],
    {
      targets: [LAB_PROFILES[0].targetUrl],
      extraPaths: ['/api/Users'],
      allowlistedHosts: [LAB_PROFILES[0].allowlistedHost],
      allowSubdomains: false,
      blockOutOfScopeRedirects: true,
    },
    DEFAULT_SAFETY,
    ALL_MODULES
  );
  const hardened = runSimulatedLabScan(
    LAB_PROFILES[2],
    {
      targets: [LAB_PROFILES[2].targetUrl],
      extraPaths: [],
      allowlistedHosts: [LAB_PROFILES[2].allowlistedHost],
      allowSubdomains: false,
      blockOutOfScopeRedirects: true,
    },
    DEFAULT_SAFETY,
    ALL_MODULES
  );
  return [hardened, juiceShop];
}

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('runner');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [mode, setMode] = useState<'lab' | 'live'>('lab');
  const [selectedLabId, setSelectedLabId] = useState<string>(LAB_PROFILES[0].id);
  const [targetsInput, setTargetsInput] = useState<string>('https://example.com');
  const [extraPathsInput, setExtraPathsInput] = useState<string>('/api/health');
  const [allowlistInput, setAllowlistInput] = useState<string>('example.com');
  const [allowSubdomains, setAllowSubdomains] = useState<boolean>(false);
  const [blockOutOfScopeRedirects, setBlockOutOfScopeRedirects] = useState<boolean>(true);
  const [safety, setSafety] = useState<SafetyConfig>(DEFAULT_SAFETY);
  const [serverAuthConfigured, setServerAuthConfigured] = useState<boolean>(false);
  const [enabledModules, setEnabledModules] = useState<ModuleId[]>(ALL_MODULES);
  const [openApiSpec, setOpenApiSpec] = useState<string>('');

  const [history, setHistory] = useState<ScanReport[]>(loadInitialHistory);
  const [activeReport, setActiveReport] = useState<ScanReport | null>(() => history[1] ?? history[0] ?? null);

  const [isRunning, setIsRunning] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    fetch('/api/health')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (data && typeof data.authConfigured === 'boolean') {
          setServerAuthConfigured(data.authConfigured);
        }
      })
      .catch(() => {
        // ignore offline check failure
      });
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(history.slice(0, 20)));
    } catch {
      // ignore storage quota issues
    }
  }, [history]);

  const recordReport = (report: ScanReport) => {
    setActiveReport(report);
    setHistory((prev) => [report, ...prev].slice(0, 20));
    setActiveTab('findings');
  };

  const handleRunAssessment = async () => {
    setErrorMsg(null);

    if (!safety.authorizationConfirmed) {
      setErrorMsg('Please confirm explicit assessment authorization before running.');
      return;
    }

    if (mode === 'lab') {
      const lab = LAB_PROFILES.find((l) => l.id === selectedLabId) ?? LAB_PROFILES[0];
      const report = runSimulatedLabScan(
        lab,
        {
          targets: [lab.targetUrl],
          extraPaths: lab.extraPages.map((p) => p.path),
          allowlistedHosts: [lab.allowlistedHost],
          allowSubdomains: false,
          blockOutOfScopeRedirects: true,
        },
        safety,
        enabledModules,
        openApiSpec
      );
      recordReport(report);
      return;
    }

    const targets = parseTargetListInput(targetsInput);
    const extraPaths = parseTargetListInput(extraPathsInput).filter((p) => p.startsWith('/'));
    const allowlistedHosts = parseTargetListInput(allowlistInput);
    if (targets.length === 0) {
      setErrorMsg('Enter at least one valid target URL.');
      return;
    }
    if (allowlistedHosts.length === 0) {
      setErrorMsg('Specify at least one allowlisted host in the scope boundary.');
      return;
    }

    const scope: ScopeConfig = {
      targets,
      extraPaths,
      allowlistedHosts,
      allowSubdomains,
      blockOutOfScopeRedirects,
    };

    const controller = new AbortController();
    abortRef.current = controller;
    setIsRunning(true);

    try {
      const res = await fetch('/api/assess', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          mode: 'live',
          scope,
          safety,
          enabledModules: ['scope', ...enabledModules],
          openApiSpec,
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || 'Assessment request failed.');
        return;
      }

      recordReport(data as ScanReport);
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        setErrorMsg('Assessment stopped by operator.');
      } else {
        setErrorMsg(err instanceof Error ? err.message : 'Unable to reach assessment engine.');
      }
    } finally {
      setIsRunning(false);
      abortRef.current = null;
    }
  };

  const handleStopAssessment = () => {
    abortRef.current?.abort();
  };

  const handleDeleteReport = (scanId: string) => {
    setHistory((prev) => {
      const next = prev.filter((r) => r.scanId !== scanId);
      if (activeReport?.scanId === scanId) {
        setActiveReport(next[0] ?? null);
      }
      return next;
    });
  };

  const handleExportJson = (report: ScanReport) => {
    triggerDownload(`${report.scanId}.json`, exportReportAsJson(report), 'application/json');
  };

  const handleExportHtml = (report: ScanReport) => {
    triggerDownload(`${report.scanId}.html`, exportReportAsHtml(report), 'text/html');
  };

  const handleExportMarkdown = (report: ScanReport) => {
    triggerDownload(`${report.scanId}.md`, exportReportAsMarkdown(report), 'text/markdown');
  };

  const activeNavMeta = NAV_ITEMS.find((n) => n.id === activeTab) ?? NAV_ITEMS[0];

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex">
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 border-r border-slate-200 bg-white">
        <div className="flex h-16 items-center gap-2.5 border-b border-slate-200 px-6">
          <Shield className="h-5 w-5 text-blue-700 shrink-0" />
          <span className="text-base font-bold tracking-tight text-slate-900 whitespace-nowrap">
            SentinelScan
          </span>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-5" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-50 text-blue-800'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-blue-700' : 'text-slate-400'}`} />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-200 p-4 text-xs text-slate-500 space-y-1">
          <div className="font-medium text-slate-700">Assessment Policy</div>
          <div>Passive &amp; configuration checks only. Scope-locked, origin-bound auth, and rate-limited.</div>
        </div>
      </aside>

      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div
            className="fixed inset-0 bg-slate-900/40"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="fixed inset-y-0 left-0 z-50 w-64 bg-white border-r border-slate-200 flex flex-col">
            <div className="flex h-16 items-center justify-between border-b border-slate-200 px-5">
              <div className="flex items-center gap-2">
                <Shield className="h-5 w-5 text-blue-700" />
                <span className="text-base font-bold text-slate-900">SentinelScan</span>
              </div>
              <button
                type="button"
                aria-label="Close navigation"
                onClick={() => setMobileMenuOpen(false)}
                className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="flex-1 space-y-1 px-3 py-4">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveTab(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-blue-50 text-blue-800'
                        : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      <div className="flex-1 lg:pl-64 flex flex-col min-w-0">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-slate-200 bg-white px-4 sm:px-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Open navigation"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden rounded-lg p-2 text-slate-600 hover:bg-slate-100"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm text-slate-500 truncate">
              <span className="font-medium text-slate-900 whitespace-nowrap">SentinelScan</span>
              <span aria-hidden="true">/</span>
              <span className="truncate">{activeNavMeta.label}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {activeReport && activeTab !== 'runner' && (
              <button
                type="button"
                onClick={() => handleExportHtml(activeReport)}
                className="rounded-lg bg-blue-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0"
              >
                Download HTML Report
              </button>
            )}
            {activeTab === 'runner' && (
              <button
                type="button"
                onClick={() => setActiveTab('findings')}
                className="rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
              >
                View Latest Findings
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 px-4 py-6 sm:px-8 sm:py-8 max-w-7xl w-full mx-auto">
          {activeTab === 'runner' && (
            <AssessmentRunner
              mode={mode}
              setMode={setMode}
              selectedLabId={selectedLabId}
              setSelectedLabId={setSelectedLabId}
              targetsInput={targetsInput}
              setTargetsInput={setTargetsInput}
              extraPathsInput={extraPathsInput}
              setExtraPathsInput={setExtraPathsInput}
              allowlistInput={allowlistInput}
              setAllowlistInput={setAllowlistInput}
              allowSubdomains={allowSubdomains}
              setAllowSubdomains={setAllowSubdomains}
              blockOutOfScopeRedirects={blockOutOfScopeRedirects}
              setBlockOutOfScopeRedirects={setBlockOutOfScopeRedirects}
              safety={safety}
              setSafety={setSafety}
              serverAuthConfigured={serverAuthConfigured}
              enabledModules={enabledModules}
              setEnabledModules={setEnabledModules}
              openApiSpec={openApiSpec}
              setOpenApiSpec={setOpenApiSpec}
              isRunning={isRunning}
              errorMsg={errorMsg}
              onRun={handleRunAssessment}
              onStop={handleStopAssessment}
            />
          )}

          {activeTab === 'findings' && (
            <FindingsView
              report={activeReport}
              onGoToRunner={() => setActiveTab('runner')}
              onExportHtml={handleExportHtml}
              onExportJson={handleExportJson}
            />
          )}

          {activeTab === 'passive' && (
            <PassiveAnalyzerView onReportGenerated={recordReport} />
          )}

          {activeTab === 'reports' && (
            <ReportsHistoryView
              history={history}
              activeReportId={activeReport?.scanId ?? null}
              onSelectReport={(rep) => {
                setActiveReport(rep);
                setActiveTab('findings');
              }}
              onDeleteReport={handleDeleteReport}
              onExportJson={handleExportJson}
              onExportHtml={handleExportHtml}
              onExportMarkdown={handleExportMarkdown}
            />
          )}

          {activeTab === 'architecture' && <ArchitectureTestView />}
        </main>
      </div>
    </div>
  );
}

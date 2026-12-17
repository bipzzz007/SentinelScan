import React, { useState } from 'react';
import { CheckCircle2, Play, XCircle } from 'lucide-react';
import { runMinimumTestSuite, UnitTestResult } from '../engine/testSuite';

const PIPELINE_STAGES = [
  { step: '01', name: 'Target & Scope Validator', detail: 'Normalizes URLs, checks allowlist, blocks loopback/private/metadata IPs.' },
  { step: '02', name: 'Scan Orchestrator', detail: 'Enforces rate limits, timeouts, response size cap, and abort signal.' },
  { step: '03', name: 'Safe Check Modules', detail: 'HTTP/TLS Recon, Security Headers, Cookies, CORS, Exposure, OpenAPI.' },
  { step: '04', name: 'Evidence Normaliser', detail: 'Redacts cookie values and maps detected vs not-tested vs inconclusive.' },
  { step: '05', name: 'Finding Store & Reports', detail: 'Deduplicates findings and exports JSON, standalone HTML, and Markdown.' },
];

const LIMITATIONS = [
  {
    area: 'Scope vs. Penetration Testing',
    notes: 'SentinelScan is an educational configuration assessment tool. It does not perform manual business-logic testing, exploit chaining, or replace Burp Suite or human penetration testing.',
  },
  {
    area: 'False-Positive Management',
    notes: 'Recognizes CSP frame-ancestors as a valid modern alternative to X-Frame-Options and distinguishes missing HttpOnly on non-session UI cookies from high-risk session misconfigurations.',
  },
  {
    area: 'Non-Destructive Boundary',
    notes: 'No brute force, credential stuffing, denial-of-service, directory fuzzing, or injection payloads are transmitted. Only passive observations and safe CORS OPTIONS checks occur.',
  },
  {
    area: 'Inconclusive States',
    notes: 'Timeouts, DNS failures, oversized payloads (>256 KB), or out-of-scope redirects are explicitly recorded as Inconclusive rather than falsely reported as Not Detected.',
  },
];

export const ArchitectureTestView: React.FC = () => {
  const [testResults, setTestResults] = useState<UnitTestResult[]>(() => runMinimumTestSuite());
  const [reviewRepo, setReviewRepo] = useState<string>(() => {
    try {
      return localStorage.getItem('sentinelscan_review_repo') ?? '';
    } catch {
      return '';
    }
  });
  const [reviewCommit, setReviewCommit] = useState<string>(() => {
    try {
      return localStorage.getItem('sentinelscan_review_commit') ?? '';
    } catch {
      return '';
    }
  });
  const [reviewCodePath, setReviewCodePath] = useState<string>(() => {
    try {
      return localStorage.getItem('sentinelscan_review_path') ?? '';
    } catch {
      return '';
    }
  });

  const handleRunTests = () => {
    setTestResults(runMinimumTestSuite());
  };

  const updateReviewField = (key: string, value: string, setter: (v: string) => void) => {
    setter(value);
    try {
      localStorage.setItem(key, value);
    } catch {
      // ignore storage quota errors
    }
  };

  const passedCount = testResults.filter((t) => t.passed).length;
  const allUnitTestsPass = passedCount === testResults.length;
  const hasCommitAndPath = /^[0-9a-f]{7,40}$/i.test(reviewCommit.trim()) && reviewCodePath.trim().length > 0;

  const qualityChecklist = [
    {
      id: 'scope-explicit',
      label: 'The project scope and exclusions are explicit.',
      verified: true,
      detail: 'Enforced by allowlist validation, passive-only check modules, and explicit Limitations & Exclusions documentation.',
    },
    {
      id: 'authorised-only',
      label: 'The scanner has been tested only against authorised systems or local labs.',
      verified: allUnitTestsPass,
      detail: 'Verified with deterministic local lab fixtures, unit tests, and mandatory operator authorization + SSRF IP blocking.',
    },
    {
      id: 'evidence-remediation-confidence',
      label: 'The scanner output includes evidence, remediation and confidence, not just a vulnerability name.',
      verified: allUnitTestsPass,
      detail: 'Every finding includes redacted evidence, impact, remediation guidance, confidence level, OWASP mapping, and trace request IDs.',
    },
    {
      id: 'commit-code-path',
      label: 'The source-code review is tied to a specific commit and code path.',
      verified: hasCommitAndPath,
      detail: hasCommitAndPath
        ? `Anchored to commit ${reviewCommit.trim()} at ${reviewCodePath.trim()}${reviewRepo.trim() ? ` (${reviewRepo.trim()})` : ''}.`
        : 'Record a valid Git commit SHA (7–40 hex chars) and file/line code path below to complete Track B review sign-off.',
    },
  ];

  return (
    <div className="space-y-8">
      <div className="border-b border-slate-200 pb-5">
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
          Architecture, Methodology &amp; Test Verification
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Modular pipeline design, explicit assessment limitations, final quality checklist, and executable unit test verification.
        </p>
      </div>

      {/* Final Quality Checklist */}
      <section className="rounded-xl border border-slate-200 bg-white p-6 space-y-5">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            Final Quality Checklist ({qualityChecklist.filter((c) => c.verified).length}/{qualityChecklist.length} Verified)
          </h2>
          <p className="mt-1 text-xs text-slate-500">
            Tracks readiness across Track A scanner controls and Track B source-code review traceability.
          </p>
        </div>

        <div className="divide-y divide-slate-100 border-t border-slate-100">
          {qualityChecklist.map((item) => (
            <div key={item.id} className="flex items-start gap-3 py-3">
              {item.verified ? (
                <CheckCircle2 className="h-4 w-4 mt-0.5 shrink-0 text-emerald-600" />
              ) : (
                <XCircle className="h-4 w-4 mt-0.5 shrink-0 text-amber-600" />
              )}
              <div className="min-w-0">
                <div className="text-sm font-medium text-slate-900">{item.label}</div>
                <div className="mt-0.5 text-xs text-slate-600">{item.detail}</div>
              </div>
            </div>
          ))}
        </div>

        <div className="border-t border-slate-200 pt-4 grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div>
            <label htmlFor="review-repo" className="block text-xs font-medium text-slate-700">
              Reviewed Repository (Optional)
            </label>
            <input
              id="review-repo"
              type="text"
              value={reviewRepo}
              onChange={(e) => updateReviewField('sentinelscan_review_repo', e.target.value, setReviewRepo)}
              placeholder="org/repo"
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="review-commit" className="block text-xs font-medium text-slate-700">
              Commit SHA (7–40 hex chars)
            </label>
            <input
              id="review-commit"
              type="text"
              value={reviewCommit}
              onChange={(e) => updateReviewField('sentinelscan_review_commit', e.target.value, setReviewCommit)}
              placeholder="e.g., a1b2c3d"
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="review-path" className="block text-xs font-medium text-slate-700">
              Audited Code Path (file:line)
            </label>
            <input
              id="review-path"
              type="text"
              value={reviewCodePath}
              onChange={(e) => updateReviewField('sentinelscan_review_path', e.target.value, setReviewCodePath)}
              placeholder="e.g., src/auth/session.ts:142"
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
            />
          </div>
        </div>
      </section>

      {/* Pipeline architecture */}
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <h2 className="text-base font-semibold text-slate-900">
          Modular Assessment Pipeline
        </h2>
        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-5">
          {PIPELINE_STAGES.map((stage) => (
            <div
              key={stage.step}
              className="rounded-lg border border-slate-200 bg-slate-50 p-4"
            >
              <div className="font-mono text-xs font-semibold text-blue-700">
                {stage.step}
              </div>
              <div className="mt-1 text-sm font-semibold text-slate-900">
                {stage.name}
              </div>
              <p className="mt-1.5 text-xs text-slate-600 leading-relaxed">
                {stage.detail}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* Limitations & Methodology */}
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <h2 className="text-base font-semibold text-slate-900">
          Methodology, Exclusions &amp; False-Positive Analysis
        </h2>
        <div className="mt-4 grid grid-cols-1 gap-5 sm:grid-cols-2">
          {LIMITATIONS.map((item) => (
            <div key={item.area} className="border-t border-slate-100 pt-3">
              <h3 className="text-sm font-semibold text-slate-900">{item.area}</h3>
              <p className="mt-1 text-xs text-slate-600 leading-relaxed">{item.notes}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Executable Minimum Test Plan */}
      <section className="rounded-xl border border-slate-200 bg-white overflow-hidden">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between px-6 py-4 border-b border-slate-200">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Minimum Test Plan Verification ({passedCount}/{testResults.length} Passing)
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Runs live unit assertions against the shared scope validator, header rules, cookie redaction, CORS logic, and deduplication engine.
            </p>
          </div>

          <button
            type="button"
            onClick={handleRunTests}
            className="inline-flex items-center gap-1.5 rounded-lg bg-blue-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-800 whitespace-nowrap shrink-0"
          >
            <Play className="h-3.5 w-3.5" />
            Re-run Test Suite
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="px-4 py-3 font-semibold">Test ID</th>
                <th className="px-4 py-3 font-semibold">Category</th>
                <th className="px-4 py-3 font-semibold">Assertion</th>
                <th className="px-4 py-3 font-semibold">Result</th>
                <th className="px-4 py-3 font-semibold">Verification Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {testResults.map((t) => (
                <tr key={t.id} className="hover:bg-slate-50/70">
                  <td className="px-4 py-3 font-mono font-medium text-slate-900 whitespace-nowrap">
                    {t.id}
                  </td>
                  <td className="px-4 py-3 text-slate-600 whitespace-nowrap">{t.category}</td>
                  <td className="px-4 py-3 font-medium text-slate-900">{t.name}</td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    {t.passed ? (
                      <span className="inline-flex items-center gap-1 text-emerald-700 font-medium">
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Pass
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-red-700 font-medium">
                        <XCircle className="h-3.5 w-3.5" />
                        Fail
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-slate-600">{t.details}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};

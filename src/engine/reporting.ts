import { ScanReport } from '../types/scanner';

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeHref(url: string): string {
  try {
    const parsed = new URL(url);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return escapeHtml(parsed.toString());
    }
  } catch {
    // ignore invalid URL
  }
  return '#';
}

export function exportReportAsJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

export function exportReportAsMarkdown(report: ScanReport): string {
  const lines: string[] = [];
  lines.push(`# ${report.toolName} Security Assessment Report`);
  if (report.isSimulated) {
    lines.push('');
    lines.push(`> **NOTICE:** ${report.simulationLabel ?? 'SIMULATED DRY-RUN — NOT A LIVE NETWORK SCAN'}`);
  }
  lines.push('');
  lines.push(`- **Scan ID:** ${report.scanId}`);
  lines.push(`- **Tool Version:** ${report.toolVersion}`);
  lines.push(`- **Assessment Mode:** ${report.mode.toUpperCase()}${report.isSimulated ? ' (SIMULATED)' : ''}`);
  lines.push(`- **Started:** ${report.startedAt}`);
  lines.push(`- **Completed:** ${report.completedAt} (${report.durationMs} ms)`);
  lines.push(`- **Scope Targets:** ${report.scope.targets.join(', ') || 'N/A'}`);
  lines.push(`- **Allowlisted Hosts:** ${report.scope.allowlistedHosts.join(', ') || 'N/A'}`);
  lines.push(`- **Authorization Note:** ${report.safety.authorizationNote || 'Confirmed by operator'}`);
  lines.push('');
  lines.push('## Module Execution Matrix');
  lines.push('');
  lines.push('| Module | Status | Findings | Summary |');
  lines.push('| --- | --- | ---: | --- |');
  for (const mod of report.modulesExecuted) {
    lines.push(`| ${mod.label} | ${mod.status} | ${mod.findingsCount} | ${mod.summary} |`);
  }
  lines.push('');
  lines.push(`## Findings (${report.findings.length})`);
  lines.push('');

  if (report.findings.length === 0) {
    lines.push('No security misconfigurations were detected within the tested passive modules.');
  } else {
    for (const f of report.findings) {
      lines.push(`### [${f.id}] ${f.title}`);
      lines.push(`- **Severity:** ${f.severity} | **Confidence:** ${f.confidence} | **OWASP:** ${f.owaspCategory} | **Status:** ${f.status}`);
      lines.push(`- **Affected URL / Component:** \`${f.affectedUrl}\``);
      lines.push(`- **Linked Request IDs:** ${f.traceRequestIds.join(', ') || 'None'}`);
      lines.push('');
      lines.push(`**Description:** ${f.description}`);
      lines.push('');
      lines.push(`**Evidence:** \`${f.evidence}\``);
      lines.push('');
      lines.push(`**Impact:** ${f.impact}`);
      lines.push('');
      lines.push(`**Remediation:** ${f.remediation}`);
      lines.push('');
    }
  }

  if (report.limitations?.length) {
    lines.push('## Limitations & Scope Boundaries');
    lines.push('');
    for (const lim of report.limitations) {
      lines.push(`- ${lim}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function exportReportAsHtml(report: ScanReport): string {
  const counts = {
    High: report.findings.filter((f) => f.severity === 'High').length,
    Medium: report.findings.filter((f) => f.severity === 'Medium').length,
    Low: report.findings.filter((f) => f.severity === 'Low').length,
    Info: report.findings.filter((f) => f.severity === 'Info').length,
  };

  const simBanner = report.isSimulated
    ? `<div class="sim-banner">${escapeHtml(report.simulationLabel ?? 'SIMULATED DRY-RUN — NOT A LIVE NETWORK SCAN')}</div>`
    : '';

  const modulesHtml = report.modulesExecuted
    .map(
      (m) => `
      <tr>
        <td>${escapeHtml(m.label)}</td>
        <td><code>${escapeHtml(m.status)}</code></td>
        <td style="text-align:right;font-variant-numeric:tabular-nums">${m.findingsCount}</td>
        <td>${escapeHtml(m.summary)}</td>
      </tr>`
    )
    .join('');

  const findingsHtml =
    report.findings.length === 0
      ? '<p style="color:#475569">No security misconfigurations were detected by the enabled modules.</p>'
      : report.findings
          .map(
            (f) => `
        <article class="finding">
          <div class="finding-head">
            <span class="sev sev-${escapeHtml(f.severity.toLowerCase())}">${escapeHtml(f.severity)}</span>
            <span class="meta">${escapeHtml(f.id)} &middot; ${escapeHtml(f.owaspCategory)} &middot; Confidence: ${escapeHtml(f.confidence)} &middot; Requests: ${escapeHtml(f.traceRequestIds.join(', ') || 'N/A')}</span>
          </div>
          <h3>${escapeHtml(f.title)}</h3>
          <p class="target"><code>${escapeHtml(f.affectedUrl)}</code></p>
          <p><strong>Description:</strong> ${escapeHtml(f.description)}</p>
          <pre class="evidence">${escapeHtml(f.evidence)}</pre>
          <p><strong>Impact:</strong> ${escapeHtml(f.impact)}</p>
          <p><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</p>
          <p class="refs"><strong>References:</strong> ${f.references
            .map((r) => `<a href="${safeHref(r.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(r.label)}</a>`)
            .join(' &middot; ')}</p>
        </article>`
          )
          .join('');

  const traceHtml = report.traceLog
    .map(
      (t) => `
      <tr>
        <td><code>${escapeHtml(t.requestId)}</code></td>
        <td><code>${escapeHtml(t.method)}</code></td>
        <td><code>${escapeHtml(t.url)}</code></td>
        <td style="text-align:right;font-variant-numeric:tabular-nums">${t.status ?? 'ERR'}</td>
        <td style="text-align:right;font-variant-numeric:tabular-nums">${t.latencyMs} ms</td>
        <td style="text-align:right;font-variant-numeric:tabular-nums">${t.responseBytes} B</td>
        <td>${escapeHtml(t.note)}</td>
      </tr>`
    )
    .join('');

  const limitationsHtml = (report.limitations ?? [])
    .map((l) => `<li>${escapeHtml(l)}</li>`)
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(report.toolName)} Report — ${escapeHtml(report.scanId)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px 20px; line-height: 1.55; }
    .container { max-width: 980px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 36px; }
    .sim-banner { background: #fef3c7; border: 1px solid #f59e0b; color: #92400e; font-weight: 700; font-size: 13px; padding: 10px 14px; border-radius: 8px; margin-bottom: 18px; }
    h1 { margin: 0 0 6px; font-size: 24px; }
    h2 { margin: 32px 0 12px; font-size: 17px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }
    h3 { margin: 8px 0 6px; font-size: 16px; }
    .sub { color: #475569; font-size: 13px; margin-bottom: 24px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0; }
    .kpi { border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; background: #f8fafc; }
    .kpi .label { font-size: 12px; color: #475569; }
    .kpi .val { font-size: 22px; font-weight: 700; font-variant-numeric: tabular-nums; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; }
    th, td { border-bottom: 1px solid #e2e8f0; padding: 9px 10px; text-align: left; vertical-align: top; }
    th { background: #f8fafc; font-weight: 600; color: #334155; }
    code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
    .finding { border: 1px solid #e2e8f0; border-radius: 8px; padding: 18px; margin-bottom: 14px; }
    .finding-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; font-size: 12px; flex-wrap: wrap; }
    .meta { color: #475569; }
    .sev { font-weight: 700; }
    .sev-high { color: #dc2626; }
    .sev-medium { color: #d97706; }
    .sev-low { color: #2563eb; }
    .sev-info { color: #475569; }
    .evidence { background: #0f172a; color: #e2e8f0; padding: 10px 12px; border-radius: 6px; overflow-x: auto; white-space: pre-wrap; }
    .refs { font-size: 12px; color: #475569; }
    .refs a { color: #1d4ed8; text-decoration: none; }
    @media print { body { background: #fff; padding: 0; } .container { border: none; padding: 0; } }
  </style>
</head>
<body>
  <main class="container">
    ${simBanner}
    <h1>${escapeHtml(report.toolName)} Security Assessment Report</h1>
    <div class="sub">
      Scan ID: ${escapeHtml(report.scanId)} &middot; Mode: ${escapeHtml(report.mode.toUpperCase())} &middot;
      Tool v${escapeHtml(report.toolVersion)} &middot; Completed: ${escapeHtml(report.completedAt)} (${report.durationMs} ms)
    </div>
    <p><strong>Scope Targets:</strong> ${escapeHtml(report.scope.targets.join(', '))}<br/>
    <strong>Allowlisted Hosts:</strong> ${escapeHtml(report.scope.allowlistedHosts.join(', '))}<br/>
    <strong>Safety Controls:</strong> Rate limit ${report.safety.rateLimitMs} ms, Timeout ${report.safety.timeoutMs} ms, Max response ${Math.round(report.safety.maxResponseBytes / 1024)} KB, Auth: ${report.safety.useServerAuth ? 'Server header enabled (origin-locked HTTPS only)' : 'Unauthenticated'}, Authorization: ${escapeHtml(report.safety.authorizationNote || 'Confirmed')}</p>

    <div class="kpi-grid">
      <div class="kpi"><div class="label">High Severity</div><div class="val" style="color:#dc2626">${counts.High}</div></div>
      <div class="kpi"><div class="label">Medium Severity</div><div class="val" style="color:#d97706">${counts.Medium}</div></div>
      <div class="kpi"><div class="label">Low Severity</div><div class="val" style="color:#2563eb">${counts.Low}</div></div>
      <div class="kpi"><div class="label">Informational</div><div class="val">${counts.Info}</div></div>
    </div>

    <h2>Module Coverage Matrix</h2>
    <table>
      <thead><tr><th>Module</th><th>Status</th><th style="text-align:right">Findings</th><th>Summary</th></tr></thead>
      <tbody>${modulesHtml}</tbody>
    </table>

    <h2>Findings (${report.findings.length})</h2>
    ${findingsHtml}

    <h2>Request Trace Log (${report.traceLog.length})</h2>
    <table>
      <thead><tr><th>Req ID</th><th>Method</th><th>URL</th><th style="text-align:right">Status</th><th style="text-align:right">Latency</th><th style="text-align:right">Bytes</th><th>Note</th></tr></thead>
      <tbody>${traceHtml}</tbody>
    </table>

    <h2>Limitations &amp; Scope Boundaries</h2>
    <ul>${limitationsHtml}</ul>
  </main>
</body>
</html>`;
}

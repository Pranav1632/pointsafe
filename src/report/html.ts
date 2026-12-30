import { sanitizeBlock, sanitizeInline } from "../scan/redact.js";
import type { PointSafeReport } from "./model.js";

function htmlEscape(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/** HTML-escapes an inline value after control-char stripping and secret redaction. */
function esc(value: unknown): string {
  return htmlEscape(sanitizeInline(value));
}

/** HTML-escapes a multi-line block (redacted unified diffs) preserving newlines. */
function escBlock(value: unknown): string {
  return htmlEscape(sanitizeBlock(String(value ?? "")));
}

/**
 * Generates a self-contained single-file HTML report (zero external CDNs, zero build step).
 * All values come strictly from redacted PointSafeReport data.
 */
export function renderHtml(report: PointSafeReport): string {
  const counts = report.scan?.counts ?? { critical: 0, high: 0, medium: 0, low: 0 };
  const statusClass = report.policyPassed ? "pass" : "fail";
  const statusText = report.policyPassed ? "PASS" : "FAIL";

  const findingRows = (report.scan?.findings ?? [])
    .map(
      (f) => `
      <tr>
        <td><code>${esc(f.id)}</code></td>
        <td><span class="badge sev-${esc(f.severity)}">${esc(f.severity)}</span></td>
        <td><code>${esc(f.ruleId)}</code></td>
        <td><span class="tag">${esc(f.source)}</span></td>
        <td class="mono">${esc(f.location)}${f.line !== undefined ? `:${esc(f.line)}` : ""}</td>
        <td class="mono">${esc(f.redactedPreview)}</td>
        <td class="mono muted">${esc(f.fingerprint)}</td>
      </tr>`,
    )
    .join("");

  const diffSection = report.diff
    ? `
    <section class="card">
      <h2>PointDiff — State Changes (${esc(report.diff.summary.totalChanges)})</h2>
      <div class="grid">
        <div class="stat"><div class="label">Files</div><div class="val">+${report.diff.files.added.length} / -${report.diff.files.removed.length} / ~${report.diff.files.modified.length}</div></div>
        <div class="stat"><div class="label">Packages</div><div class="val">+${report.diff.packages.added.length} / -${report.diff.packages.removed.length} / &uarr;${report.diff.packages.upgraded.length}</div></div>
        <div class="stat"><div class="label">Processes</div><div class="val">+${report.diff.processes.added.length} / -${report.diff.processes.removed.length}</div></div>
        <div class="stat"><div class="label">Listening Ports</div><div class="val">+${report.diff.listeningPorts.added.length} / -${report.diff.listeningPorts.removed.length}</div></div>
        <div class="stat"><div class="label">SUID / SGID</div><div class="val">+${report.diff.suid.added.length} / -${report.diff.suid.removed.length}</div></div>
        <div class="stat"><div class="label">Env Keys</div><div class="val">+${report.diff.envKeys.added.length} / -${report.diff.envKeys.removed.length}</div></div>
      </div>
      ${
        report.diff.summary.hasRiskyDrift
          ? `<div class="alert">Risky drift detected: ${esc(report.diff.summary.reasons.join(", "))}</div>`
          : ""
      }
      ${
        report.diff.listeningPorts.added.length > 0
          ? `<h3>Added Listening Ports</h3><ul>${report.diff.listeningPorts.added
              .map((p) => `<li class="mono">${esc(p.protocol)} ${esc(p.address)}:${esc(p.port)}</li>`)
              .join("")}</ul>`
          : ""
      }
      ${
        report.diff.packages.added.length > 0
          ? `<h3>Added Packages</h3><ul>${report.diff.packages.added
              .map((p) => `<li class="mono">${esc(p.manager)}:${esc(p.name)} (${esc(p.version)})</li>`)
              .join("")}</ul>`
          : ""
      }
      ${
        report.diff.processes.added.length > 0
          ? `<h3>Added Live Processes</h3><ul>${report.diff.processes.added
              .map((p) => `<li class="mono">${esc(p.name)} (uid=${esc(p.uid)}): ${esc(p.cmdline)}</li>`)
              .join("")}</ul>`
          : ""
      }
      ${
        report.diff.files.modified.filter((m) => m.unifiedDiff).length > 0
          ? `<h3>Modified Config Diffs (Redacted)</h3>${report.diff.files.modified
              .filter((m) => m.unifiedDiff)
              .map(
                (m) =>
                  `<div class="diff-block"><div class="diff-path">${esc(m.path)}</div><pre>${escBlock(m.unifiedDiff)}</pre></div>`,
              )
              .join("")}`
          : ""
      }
    </section>`
    : "";

  const timingRows = report.timings
    .map(
      (t) => `
      <tr>
        <td>${esc(t.role)}</td>
        <td class="mono">${esc(t.pointId)}</td>
        <td>${esc(t.bootMs)} ms</td>
        <td>${esc(t.collectMs)} ms</td>
        <td>${t.airGap.egressConfiguredFalse ? '<span class="badge pass">egress: false</span>' : '<span class="badge fail">OPEN</span>'}</td>
        <td>${esc(t.airGap.dnsBlocked ?? "unknown")}</td>
        <td>${t.cleanup.machineRemoved ? "removed" : "LEAKED"} (${esc(t.cleanup.disksRemoved)} disks)</td>
      </tr>`,
    )
    .join("");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>PointSafe Report — ${esc(report.targetPointId)}</title>
  <style>
    :root { --bg:#0b0c0f; --panel:#14161b; --line:#272a33; --ink:#f2f3f5; --muted:#9aa0ad; --pass:#22c55e; --fail:#ef4444; --warn:#f59e0b; --accent:#60a5fa; }
    * { box-sizing: border-box; }
    body { margin:0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:var(--bg); color:var(--ink); line-height:1.5; }
    main { max-width: 1180px; margin: 0 auto; padding: 28px 20px 60px; }
    header { display:flex; justify-content:space-between; align-items:flex-start; gap:16px; border-bottom:1px solid var(--line); padding-bottom:18px; margin-bottom:22px; flex-wrap:wrap; }
    h1 { margin:0 0 6px; font-size:24px; letter-spacing:-0.02em; }
    h2 { margin:0 0 14px; font-size:17px; }
    h3 { margin:18px 0 8px; font-size:14px; color:var(--muted); text-transform:uppercase; letter-spacing:0.06em; }
    .meta { color:var(--muted); font-size:13px; }
    .mono, code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12.5px; }
    .card { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:18px 20px; margin-bottom:18px; overflow-x:auto; }
    .grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap:10px; margin-bottom:14px; }
    .stat { border:1px solid var(--line); border-radius:8px; padding:10px 12px; background:#0f1116; }
    .stat .label { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:0.06em; }
    .stat .val { font-size:18px; font-weight:600; margin-top:4px; }
    .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; text-transform:uppercase; letter-spacing:0.05em; }
    .badge.pass { background:rgba(34,197,94,.16); color:#86efac; border:1px solid rgba(34,197,94,.4); }
    .badge.fail { background:rgba(239,68,68,.16); color:#fca5a5; border:1px solid rgba(239,68,68,.4); }
    .sev-critical { background:rgba(239,68,68,.22); color:#fca5a5; }
    .sev-high { background:rgba(249,115,22,.22); color:#fdba74; }
    .sev-medium { background:rgba(245,158,11,.2); color:#fde68a; }
    .sev-low { background:rgba(96,165,250,.2); color:#bfdbfe; }
    .tag { font-size:11px; padding:2px 6px; border:1px solid var(--line); border-radius:6px; color:var(--accent); }
    .alert { background:rgba(239,68,68,.12); border:1px solid rgba(239,68,68,.4); border-radius:8px; padding:10px 12px; margin:12px 0; color:#fecaca; font-size:13px; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th, td { text-align:left; padding:9px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
    th { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:0.06em; }
    .diff-block { border:1px solid var(--line); border-radius:8px; overflow:hidden; margin-top:10px; }
    .diff-path { background:#0f1116; padding:6px 12px; font-family:ui-monospace, monospace; font-size:12px; border-bottom:1px solid var(--line); }
    pre { margin:0; padding:12px; overflow-x:auto; background:#0b0c10; }
    .muted { color:var(--muted); }
    footer { color:var(--muted); font-size:12px; margin-top:20px; border-top:1px solid var(--line); padding-top:12px; }
  </style>
</head>
<body>
<main>
  <header>
    <div>
      <h1>PointSafe Report</h1>
      <div class="meta">
        Target: <code>${esc(report.targetPointId)}</code>
        ${report.baselinePointId ? ` &middot; Baseline: <code>${esc(report.baselinePointId)}</code>` : ""}
        &middot; Mode: <code>${esc(report.mode)}</code>
        &middot; Wall: <code>${esc(report.totalWallMs)} ms</code>
      </div>
    </div>
    <div>
      <span class="badge ${statusClass}" style="font-size:13px;padding:5px 12px;">${statusText}</span>
      <span class="badge sev-${esc(report.riskLevel === "none" ? "low" : report.riskLevel)}" style="font-size:13px;padding:5px 12px;margin-left:6px;">Risk: ${esc(report.riskLevel)}</span>
    </div>
  </header>

  ${
    report.policyFailures.length > 0
      ? `<div class="alert"><strong>Policy Failures:</strong> ${esc(report.policyFailures.join(" · "))}</div>`
      : ""
  }

  ${
    report.scan
      ? `<section class="card">
          <h2>PointScan — Secret &amp; Sensitive Artifact Exposure (${report.scan.findings.length})</h2>
          <div class="grid">
            <div class="stat"><div class="label">Critical</div><div class="val">${counts.critical}</div></div>
            <div class="stat"><div class="label">High</div><div class="val">${counts.high}</div></div>
            <div class="stat"><div class="label">Medium</div><div class="val">${counts.medium}</div></div>
            <div class="stat"><div class="label">Low</div><div class="val">${counts.low}</div></div>
            <div class="stat"><div class="label">Candidates Scanned</div><div class="val">${report.scan.totalScannedCandidates}</div></div>
          </div>
          ${
            findingRows
              ? `<table><thead><tr><th>ID</th><th>Severity</th><th>Rule</th><th>Source</th><th>Location</th><th>Redacted Preview</th><th>SHA-256</th></tr></thead><tbody>${findingRows}</tbody></table>`
              : `<p class="muted">No exposed secrets or flagged artifacts detected.</p>`
          }
        </section>`
      : ""
  }

  ${diffSection}

  <section class="card">
    <h2>Air-Gap Isolation &amp; Cleanup Telemetry</h2>
    <table>
      <thead><tr><th>Role</th><th>Point</th><th>Boot</th><th>Collect</th><th>Air-Gap</th><th>DNS Blocked</th><th>Cleanup</th></tr></thead>
      <tbody>${timingRows}</tbody>
    </table>
  </section>

  <footer>${esc(report.disclaimer)} &middot; Generated ${esc(report.generatedAt)}</footer>
</main>
</body>
</html>`;
}

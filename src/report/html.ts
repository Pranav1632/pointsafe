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

/** Constrains values placed into CSS class suffixes to safe known tokens. */
function safeSeverityToken(value: unknown): string {
  const token = String(value ?? "").toLowerCase();
  if (token === "critical" || token === "high" || token === "medium" || token === "low") return token;
  return "low";
}

function safeSourceToken(value: unknown): string {
  const token = String(value ?? "").toLowerCase();
  if (
    token === "file" ||
    token === "proc-environ" ||
    token === "proc-cmdline" ||
    token === "proc-mem" ||
    token === "artifact"
  ) {
    return token;
  }
  return "other";
}

function copyControl(targetId: string, ariaLabel: string): string {
  return `<span class="copy"><button type="button" class="copy-button" command="--copy" commandfor="${esc(targetId)}" aria-label="${esc(ariaLabel)}"><svg class="copy-icon" width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true"><rect x="5" y="5" width="9" height="9" rx="1.5" stroke="currentColor" stroke-width="1.5"/><path d="M3 11V3.5A1.5 1.5 0 0 1 4.5 2H11" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg><svg class="check-icon" width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="m3.5 8.5 3 3 6-7" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg></button><span class="tip" role="status"></span></span>`;
}

/**
 * Generates a self-contained single-file interactive HTML report (zero external CDNs, zero build step).
 * All rendered values come strictly from redacted PointSafeReport data, and the inline UI script
 * contains zero interpolated report data (operating solely on escaped DOM elements).
 */
export function renderHtml(report: PointSafeReport): string {
  const counts = report.scan?.counts ?? { critical: 0, high: 0, medium: 0, low: 0 };
  const statusClass = report.policyPassed ? "pass" : "fail";
  const statusText = report.policyPassed ? "PASS" : "FAIL";
  const findings = report.scan?.findings ?? [];
  const diff = report.diff;
  const riskClass = report.riskLevel === "none" ? "low" : safeSeverityToken(report.riskLevel);

  const sourceCounts = new Map<string, number>();
  for (const f of findings) {
    const src = safeSourceToken(f.source);
    sourceCounts.set(src, (sourceCounts.get(src) ?? 0) + 1);
  }
  const sourceOptions = [
    ["all", `All sources (${findings.length})`],
    ...[...sourceCounts.entries()].map(([src, count]) => [src, `${src} (${count})`]),
  ]
    .map(([val, label]) => `<option value="${esc(val)}">${esc(label)}</option>`)
    .join("");

  const findingRows = findings
    .map((f, idx) => {
      const sev = safeSeverityToken(f.severity);
      const src = safeSourceToken(f.source);
      const locId = `ps-loc-${idx}`;
      const fpId = `ps-fp-${idx}`;
      const lineSuffix = f.line !== undefined ? `:${esc(f.line)}` : "";
      const searchBlob = `${f.id} ${f.severity} ${f.ruleId} ${f.source} ${f.location}${f.line !== undefined ? `:${f.line}` : ""} ${f.redactedPreview} ${f.fingerprint} ${f.title} ${f.description}`;
      return `
      <tr class="finding-row" data-severity="${esc(sev)}" data-source="${esc(src)}" data-search="${esc(searchBlob.toLowerCase())}">
        <th scope="row"><code>${esc(f.id)}</code></th>
        <td><span class="badge sev-${sev}">${esc(f.severity)}</span></td>
        <td><code>${esc(f.ruleId)}</code><div class="sub">${esc(f.title)}</div></td>
        <td><span class="tag src-${src}">${esc(f.source)}</span></td>
        <td class="mono"><div class="copyable"><span id="${locId}">${esc(f.location)}${lineSuffix}</span>${copyControl(locId, `Copy location for ${f.id}`)}</div></td>
        <td class="mono">${esc(f.redactedPreview)}</td>
        <td class="mono muted"><div class="copyable"><span id="${fpId}">${esc(f.fingerprint)}</span>${copyControl(fpId, `Copy fingerprint for ${f.id}`)}</div></td>
      </tr>`;
    })
    .join("");

  const topFindingsRows = findings
    .slice(0, 5)
    .map((f) => {
      const sev = safeSeverityToken(f.severity);
      const src = safeSourceToken(f.source);
      return `
      <tr>
        <th scope="row"><code>${esc(f.id)}</code></th>
        <td><span class="badge sev-${sev}">${esc(f.severity)}</span></td>
        <td><span class="tag src-${src}">${esc(f.source)}</span></td>
        <td class="mono">${esc(f.location)}${f.line !== undefined ? `:${esc(f.line)}` : ""}</td>
        <td class="mono">${esc(f.redactedPreview)}</td>
      </tr>`;
    })
    .join("");

  const diffItems = diff
    ? {
        ports: diff.listeningPorts.added.map(
          (p) => `<li class="mono diff-item" data-search="${esc(`${p.protocol} ${p.address}:${p.port}`.toLowerCase())}"><span class="badge sev-high">new</span> ${esc(p.protocol)} ${esc(p.address)}:${esc(p.port)}</li>`,
        ),
        suid: diff.suid.added.map(
          (s) => `<li class="mono diff-item" data-search="${esc(s.toLowerCase())}"><span class="badge sev-high">suid</span> ${esc(s)}</li>`,
        ),
        cron: diff.cron.added.map(
          (c) => `<li class="mono diff-item" data-search="${esc(c.toLowerCase())}"><span class="badge sev-medium">cron</span> ${esc(c)}</li>`,
        ),
        pkgs: diff.packages.added.map(
          (p) => `<li class="mono diff-item" data-search="${esc(`${p.manager}:${p.name} ${p.version}`.toLowerCase())}">${esc(p.manager)}:${esc(p.name)} (${esc(p.version)})</li>`,
        ),
        procs: diff.processes.added.map(
          (p) => `<li class="mono diff-item" data-search="${esc(`${p.name} uid=${p.uid} ${p.cmdline}`.toLowerCase())}">${esc(p.name)} (uid=${esc(p.uid)}): ${esc(p.cmdline)}</li>`,
        ),
        envKeys: diff.envKeys.added.map(
          (k) => `<li class="mono diff-item" data-search="${esc(k.toLowerCase())}">+ ${esc(k)}</li>`,
        ),
        diffs: diff.files.modified
          .filter((m) => m.unifiedDiff)
          .map(
            (m, i) =>
              `<details class="diff-block diff-item" open data-search="${esc(`${m.path} ${m.unifiedDiff}`.toLowerCase())}"><summary class="diff-path"><span>${esc(m.path)}</span><span class="muted">${esc(m.beforeSize)}B &rarr; ${esc(m.afterSize)}B</span></summary><div class="copyable"><pre tabindex="0" id="ps-diff-${i}">${escBlock(m.unifiedDiff)}</pre>${copyControl(`ps-diff-${i}`, `Copy diff for ${m.path}`)}</div></details>`,
          ),
      }
    : undefined;

  const timingRows = report.timings
    .map(
      (t) => `
      <tr>
        <th scope="row">${esc(t.role)}</th>
        <td class="mono">${esc(t.pointId)}</td>
        <td>${esc(t.bootMs)} ms</td>
        <td>${esc(t.collectMs)} ms</td>
        <td>${t.airGap.egressConfiguredFalse ? '<span class="badge pass">egress: false</span>' : '<span class="badge fail">OPEN</span>'}</td>
        <td>${esc(t.airGap.dnsBlocked ?? "unknown")}</td>
        <td>${esc(t.airGap.outboundBlocked ?? "unknown")}</td>
        <td>${t.cleanup.machineRemoved ? '<span class="badge pass">removed</span>' : '<span class="badge fail">LEAKED</span>'} (${esc(t.cleanup.disksRemoved)} removed, ${esc(t.cleanup.disksLeft.length)} left)${t.cleanup.error ? `<div class="sub err-text">${esc(t.cleanup.error)}</div>` : ""}</td>
      </tr>`,
    )
    .join("");

  const totalBar = Math.max(1, findings.length);
  const seg = (count: number, cls: string, label: string) =>
    count > 0
      ? `<div class="bar-seg ${cls}" style="width:${((count / totalBar) * 100).toFixed(2)}%" title="${esc(`${label}: ${count}`)}"></div>`
      : "";

  const liveCount = findings.filter(
    (f) => f.source === "proc-environ" || f.source === "proc-mem" || f.source === "proc-cmdline",
  ).length;
  const memCount = findings.filter((f) => f.source === "proc-mem").length;

  const overviewPanel = `
    <div role="tabpanel" id="panel-overview" aria-labelledby="tab-overview" tabindex="0">
      <div class="panel-body">
        <div class="grid">
          <div class="stat"><div class="label">Critical</div><div class="val sev-text-critical">${counts.critical}</div></div>
          <div class="stat"><div class="label">High</div><div class="val sev-text-high">${counts.high}</div></div>
          <div class="stat"><div class="label">Medium</div><div class="val sev-text-medium">${counts.medium}</div></div>
          <div class="stat"><div class="label">Low</div><div class="val sev-text-low">${counts.low}</div></div>
          <div class="stat"><div class="label">Live RAM/Env Hits</div><div class="val">${liveCount}</div></div>
          ${diff ? `<div class="stat"><div class="label">Diff Changes</div><div class="val">${esc(diff.summary.totalChanges)}</div></div>` : ""}
        </div>
        ${
          findings.length > 0
            ? `<div class="sev-bar" aria-label="Severity distribution">${seg(counts.critical, "seg-critical", "Critical")}${seg(counts.high, "seg-high", "High")}${seg(counts.medium, "seg-medium", "Medium")}${seg(counts.low, "seg-low", "Low")}</div>`
            : ""
        }
        ${
          report.scan
            ? `<section class="card">
                <div class="card-head">
                  <h2>Highest-Severity Exposure Preview</h2>
                  <span class="muted">${report.scan.totalScannedCandidates} candidate(s) scanned${memCount > 0 ? ` &middot; ${memCount} heap/RAM-only finding(s)` : ""}</span>
                </div>
                ${
                  topFindingsRows
                    ? `<div tabindex="0" role="region" aria-label="Top findings" class="table-wrapper"><table class="findings-mini"><thead><tr><th>ID</th><th>Severity</th><th>Source</th><th>Location</th><th>Redacted Preview</th></tr></thead><tbody>${topFindingsRows}</tbody></table></div>`
                    : `<p class="muted">No exposed secrets or flagged artifacts detected.</p>`
                }
              </section>`
            : ""
        }
        ${
          diff && diff.summary.hasRiskyDrift
            ? `<section class="card"><h2>Risky State Drift</h2><div class="alert">${esc(diff.summary.reasons.join(" · "))}</div></section>`
            : ""
        }
        ${
          report.warnings.length > 0
            ? `<section class="card"><h2>Warnings</h2><ul>${report.warnings.map((w) => `<li>${esc(w)}</li>`).join("")}</ul></section>`
            : ""
        }
      </div>
    </div>`;

  const secretsPanel = report.scan
    ? `
    <div role="tabpanel" id="panel-secrets" aria-labelledby="tab-secrets" hidden="until-found">
      <div class="panel-body">
        <section class="card">
          <div class="card-head">
            <h2>PointScan &mdash; Secret &amp; Artifact Findings (<span id="ps-visible-count">${findings.length}</span> / ${findings.length})</h2>
            <span class="muted">${report.scan.totalScannedCandidates} candidates scanned</span>
          </div>
          ${
            findings.length > 0
              ? `<div class="toolbar">
                  <label class="search-wrap"><span class="sr-only">Search findings</span><input id="ps-finding-search" type="search" placeholder="Search rule, path, process, fingerprint..." autocomplete="off" /></label>
                  <div class="chip-group" role="group" aria-label="Filter by severity">
                    <button type="button" class="chip active" data-sev-filter="all" aria-pressed="true">All</button>
                    <button type="button" class="chip" data-sev-filter="critical" aria-pressed="false">Critical (${counts.critical})</button>
                    <button type="button" class="chip" data-sev-filter="high" aria-pressed="false">High (${counts.high})</button>
                    <button type="button" class="chip" data-sev-filter="medium" aria-pressed="false">Medium (${counts.medium})</button>
                    <button type="button" class="chip" data-sev-filter="low" aria-pressed="false">Low (${counts.low})</button>
                  </div>
                  <label class="select-wrap"><span class="sr-only">Filter by source</span><select id="ps-source-filter">${sourceOptions}</select></label>
                </div>
                <div tabindex="0" role="region" aria-labelledby="ps-findings-cap" class="table-wrapper">
                  <table class="findings-table">
                    <caption id="ps-findings-cap" class="sr-only">Redacted PointScan findings</caption>
                    <thead><tr><th>ID</th><th>Severity</th><th>Rule</th><th>Source</th><th>Location</th><th>Redacted Preview</th><th>SHA-256</th></tr></thead>
                    <tbody id="ps-findings-body">${findingRows}</tbody>
                  </table>
                </div>
                <p id="ps-no-matches" class="muted empty-msg" hidden>No findings match the current search or filters.</p>`
              : `<p class="muted">No exposed secrets or flagged artifacts detected.</p>`
          }
        </section>
      </div>
    </div>`
    : "";

  const diffPanel = diff && diffItems
    ? `
    <div role="tabpanel" id="panel-diff" aria-labelledby="tab-diff" hidden="until-found">
      <div class="panel-body">
        <section class="card">
          <div class="card-head">
            <h2>PointDiff &mdash; State Changes (${esc(diff.summary.totalChanges)})</h2>
            <label class="search-wrap"><span class="sr-only">Filter diff items</span><input id="ps-diff-search" type="search" placeholder="Filter ports, files, processes, env..." autocomplete="off" /></label>
          </div>
          <div class="grid">
            <div class="stat"><div class="label">Files</div><div class="val">+${diff.files.added.length} / -${diff.files.removed.length} / ~${diff.files.modified.length}</div></div>
            <div class="stat"><div class="label">Packages</div><div class="val">+${diff.packages.added.length} / -${diff.packages.removed.length} / &uarr;${diff.packages.upgraded.length}</div></div>
            <div class="stat"><div class="label">Processes</div><div class="val">+${diff.processes.added.length} / -${diff.processes.removed.length}</div></div>
            <div class="stat"><div class="label">Listening Ports</div><div class="val">+${diff.listeningPorts.added.length} / -${diff.listeningPorts.removed.length}</div></div>
            <div class="stat"><div class="label">SUID / SGID</div><div class="val">+${diff.suid.added.length} / -${diff.suid.removed.length}</div></div>
            <div class="stat"><div class="label">Cron / Env Keys</div><div class="val">+${diff.cron.added.length} / +${diff.envKeys.added.length}</div></div>
          </div>
          ${diff.summary.hasRiskyDrift ? `<div class="alert">Risky drift detected: ${esc(diff.summary.reasons.join(", "))}</div>` : ""}
          ${diffItems.ports.length > 0 ? `<div class="diff-group"><h3>Added Listening Ports</h3><ul>${diffItems.ports.join("")}</ul></div>` : ""}
          ${diffItems.suid.length > 0 ? `<div class="diff-group"><h3>Added SUID / SGID Binaries</h3><ul>${diffItems.suid.join("")}</ul></div>` : ""}
          ${diffItems.cron.length > 0 ? `<div class="diff-group"><h3>Added Cron Files</h3><ul>${diffItems.cron.join("")}</ul></div>` : ""}
          ${diffItems.pkgs.length > 0 ? `<div class="diff-group"><h3>Added Packages</h3><ul>${diffItems.pkgs.join("")}</ul></div>` : ""}
          ${diffItems.procs.length > 0 ? `<div class="diff-group"><h3>Added Live Processes</h3><ul>${diffItems.procs.join("")}</ul></div>` : ""}
          ${diffItems.envKeys.length > 0 ? `<div class="diff-group"><h3>Added Environment Keys</h3><ul class="pill-list">${diffItems.envKeys.join("")}</ul></div>` : ""}
          ${diffItems.diffs.length > 0 ? `<div class="diff-group"><h3>Modified Config Diffs (Redacted)</h3>${diffItems.diffs.join("")}</div>` : ""}
        </section>
      </div>
    </div>`
    : "";

  const telemetryPanel = `
    <div role="tabpanel" id="panel-telemetry" aria-labelledby="tab-telemetry" hidden="until-found">
      <div class="panel-body">
        <section class="card">
          <h2>Air-Gap Isolation &amp; Cleanup Telemetry</h2>
          <div tabindex="0" role="region" aria-labelledby="ps-telemetry-cap" class="table-wrapper">
            <table class="telemetry-table">
              <caption id="ps-telemetry-cap" class="sr-only">Per-clone air-gap and cleanup results</caption>
              <thead><tr><th>Role</th><th>Point</th><th>Boot</th><th>Collect</th><th>Air-Gap</th><th>DNS Blocked</th><th>Outbound Blocked</th><th>Cleanup</th></tr></thead>
              <tbody>${timingRows}</tbody>
            </table>
          </div>
        </section>
      </div>
    </div>`;

  const tabButtons = [
    `<button type="button" role="tab" id="tab-overview" aria-selected="true" focusgroupstart>Overview</button>`,
    report.scan
      ? `<button type="button" role="tab" id="tab-secrets" aria-selected="false">Secrets <span class="tab-count">${findings.length}</span></button>`
      : "",
    diff
      ? `<button type="button" role="tab" id="tab-diff" aria-selected="false">Diff <span class="tab-count">${esc(diff.summary.totalChanges)}</span></button>`
      : "",
    `<button type="button" role="tab" id="tab-telemetry" aria-selected="false">Air-Gap &amp; Cleanup</button>`,
  ]
    .filter(Boolean)
    .join("");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="dark" />
  <title>PointSafe Report &mdash; ${esc(report.targetPointId)}</title>
  <style>
    :root {
      --bg:#090b10; --panel:#11151d; --panel-2:#0d1017; --line:#242b38; --ink:#eef2f7; --muted:#97a2b5;
      --pass:#22c55e; --fail:#ef4444; --warn:#f59e0b; --high:#f97316; --accent:#60a5fa; --purple:#c084fc;
      color-scheme: dark;
    }
    * { box-sizing: border-box; }
    body { margin:0; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background:var(--bg); color:var(--ink); line-height:1.5; }
    .sr-only { position:absolute; inline-size:1px; block-size:1px; padding:0; margin:-1px; overflow:hidden; clip-path:inset(50%); white-space:nowrap; border:0; }
    main { max-inline-size: 1240px; margin-inline: auto; padding: 28px 20px 64px; }
    header { display:flex; justify-content:space-between; align-items:flex-start; gap:16px; border-block-end:1px solid var(--line); padding-block-end:18px; margin-block-end:16px; flex-wrap:wrap; }
    h1 { margin:0 0 6px; font-size:24px; letter-spacing:-0.02em; display:flex; align-items:center; gap:10px; }
    h1::before { content:""; display:inline-block; inline-size:10px; block-size:10px; border-radius:3px; background:var(--accent); }
    h2 { margin:0 0 12px; font-size:16px; }
    h3 { margin:18px 0 8px; font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:0.06em; }
    .meta { color:var(--muted); font-size:13px; overflow-wrap:anywhere; }
    .badges { display:flex; gap:8px; flex-wrap:wrap; }
    .mono, code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12.5px; }
    .sub { color:var(--muted); font-size:11.5px; margin-block-start:2px; }
    .err-text { color:#fca5a5; }
    .card { background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:18px 20px; margin-block-end:16px; }
    .card-head { display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; margin-block-end:12px; }
    .card-head h2 { margin:0; }
    .grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap:10px; margin-block-end:14px; }
    .stat { border:1px solid var(--line); border-radius:10px; padding:12px 14px; background:var(--panel-2); }
    .stat .label { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:0.06em; }
    .stat .val { font-size:20px; font-weight:700; margin-block-start:4px; font-variant-numeric: tabular-nums; }
    .sev-text-critical { color:#fca5a5; } .sev-text-high { color:#fdba74; } .sev-text-medium { color:#fde68a; } .sev-text-low { color:#bfdbfe; }
    .sev-bar { display:flex; block-size:8px; border-radius:999px; overflow:hidden; background:var(--panel-2); border:1px solid var(--line); margin-block-end:16px; }
    .bar-seg { block-size:100%; }
    .seg-critical { background:var(--fail); } .seg-high { background:var(--high); } .seg-medium { background:var(--warn); } .seg-low { background:var(--accent); }
    .badge { display:inline-block; padding:2px 9px; border-radius:999px; font-size:11px; font-weight:700; text-transform:uppercase; letter-spacing:0.04em; white-space:nowrap; }
    .badge-lg { font-size:12.5px; padding:5px 12px; }
    .badge.pass { background:rgba(34,197,94,.16); color:#86efac; border:1px solid rgba(34,197,94,.4); }
    .badge.fail { background:rgba(239,68,68,.16); color:#fca5a5; border:1px solid rgba(239,68,68,.4); }
    .sev-critical { background:rgba(239,68,68,.2); color:#fca5a5; border:1px solid rgba(239,68,68,.35); }
    .sev-high { background:rgba(249,115,22,.2); color:#fdba74; border:1px solid rgba(249,115,22,.35); }
    .sev-medium { background:rgba(245,158,11,.18); color:#fde68a; border:1px solid rgba(245,158,11,.35); }
    .sev-low { background:rgba(96,165,250,.18); color:#bfdbfe; border:1px solid rgba(96,165,250,.35); }
    .tag { font-size:11px; padding:2px 7px; border:1px solid var(--line); border-radius:6px; color:var(--accent); white-space:nowrap; }
    .src-proc-mem { color:var(--purple); border-color:rgba(192,132,252,.4); background:rgba(192,132,252,.1); }
    .src-proc-environ { color:#fdba74; border-color:rgba(249,115,22,.35); background:rgba(249,115,22,.08); }
    .alert { background:rgba(239,68,68,.12); border:1px solid rgba(239,68,68,.4); border-radius:10px; padding:10px 14px; margin-block:12px; color:#fecaca; font-size:13px; }
    .tablist { display:flex; gap:4px; overflow-x:auto; border-block-end:1px solid var(--line); margin-block-end:16px; scroll-snap-type:inline proximity; scrollbar-width:none; }
    .tablist::-webkit-scrollbar { display:none; }
    .tablist [role="tab"] { position:relative; flex:none; scroll-snap-align:start; background:none; border:0; color:var(--muted); font:inherit; font-size:13.5px; font-weight:600; padding:10px 14px 12px; cursor:pointer; display:inline-flex; align-items:center; gap:7px; white-space:nowrap; }
    .tablist [role="tab"]:hover { color:var(--ink); }
    .tablist [role="tab"]:focus-visible { outline:2px solid var(--accent); outline-offset:-2px; border-radius:6px; }
    .tablist [role="tab"][aria-selected="true"] { color:var(--ink); }
    .tablist [role="tab"][aria-selected="true"]::after { content:""; position:absolute; inset:auto 0 0; border-block-end:3px solid var(--accent); }
    .tab-count { font-size:11px; padding:1px 6px; border-radius:999px; background:var(--panel); border:1px solid var(--line); color:var(--muted); font-variant-numeric: tabular-nums; }
    .panels { display:grid; }
    .panels > [role="tabpanel"] { grid-area: 1 / 1; }
    .panel-body { min-inline-size: 0; }
    .toolbar { display:flex; gap:10px; align-items:center; flex-wrap:wrap; margin-block-end:14px; }
    .search-wrap input, .select-wrap select { background:var(--panel-2); border:1px solid var(--line); color:var(--ink); border-radius:8px; padding:7px 11px; font:inherit; font-size:13px; }
    .search-wrap input { min-inline-size: min(280px, 100%); }
    .search-wrap input:focus-visible, .select-wrap select:focus-visible { outline:2px solid var(--accent); outline-offset:1px; }
    .chip-group { display:flex; gap:6px; flex-wrap:wrap; }
    .chip { background:var(--panel-2); border:1px solid var(--line); color:var(--muted); border-radius:999px; padding:5px 11px; font:inherit; font-size:12px; font-weight:600; cursor:pointer; }
    .chip:hover { color:var(--ink); }
    .chip.active { background:rgba(96,165,250,.18); border-color:var(--accent); color:#dbeafe; }
    .chip:focus-visible { outline:2px solid var(--accent); outline-offset:1px; }
    .table-wrapper { overflow:auto; max-inline-size:100%; max-block-size:min(620px, 75vh); container-type:inline-size; border-radius:8px; }
    table { width:100%; border-collapse:separate; border-spacing:0; font-size:13px; }
    thead { position:sticky; inset-block-start:0; z-index:2; background:var(--panel); }
    th, td { text-align:left; padding:10px 10px; border-block-end:1px solid var(--line); vertical-align:top; }
    thead th { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:0.06em; }
    tbody th { font-weight:600; background:var(--panel); position:sticky; inset-inline-start:0; z-index:1; }
    tbody tr[hidden] { display:none; }
    .findings-table { --l1:"ID"; --l2:"Severity"; --l3:"Rule"; --l4:"Source"; --l5:"Location"; --l6:"Redacted Preview"; --l7:"SHA-256"; }
    .findings-mini { --l1:"ID"; --l2:"Severity"; --l3:"Source"; --l4:"Location"; --l5:"Redacted Preview"; }
    .telemetry-table { --l1:"Role"; --l2:"Point"; --l3:"Boot"; --l4:"Collect"; --l5:"Air-Gap"; --l6:"DNS"; --l7:"Outbound"; --l8:"Cleanup"; }
    @container (width < 680px) {
      table, thead, tbody, tr, th, td { display:block; }
      thead { display:none; }
      tbody tr { margin-block-end:12px; border:1px solid var(--line); border-radius:8px; background:var(--panel-2); overflow:hidden; }
      tbody th { position:sticky; inset-block-start:0; background:#151a24; }
      td::before { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:0.05em; display:block; margin-block-end:2px; }
      .findings-table td:nth-child(2)::before { content: var(--l2); }
      .findings-table td:nth-child(3)::before { content: var(--l3); }
      .findings-table td:nth-child(4)::before { content: var(--l4); }
      .findings-table td:nth-child(5)::before { content: var(--l5); }
      .findings-table td:nth-child(6)::before { content: var(--l6); }
      .findings-table td:nth-child(7)::before { content: var(--l7); }
      .findings-mini td:nth-child(2)::before { content: var(--l2); }
      .findings-mini td:nth-child(3)::before { content: var(--l3); }
      .findings-mini td:nth-child(4)::before { content: var(--l4); }
      .findings-mini td:nth-child(5)::before { content: var(--l5); }
      .telemetry-table td:nth-child(2)::before { content: var(--l2); }
      .telemetry-table td:nth-child(3)::before { content: var(--l3); }
      .telemetry-table td:nth-child(4)::before { content: var(--l4); }
      .telemetry-table td:nth-child(5)::before { content: var(--l5); }
      .telemetry-table td:nth-child(6)::before { content: var(--l6); }
      .telemetry-table td:nth-child(7)::before { content: var(--l7); }
      .telemetry-table td:nth-child(8)::before { content: var(--l8); }
    }
    .copyable { display:flex; align-items:flex-start; gap:6px; justify-content:space-between; }
    .copy { position:relative; display:inline-flex; flex:none; }
    .copy-button { display:inline-flex; align-items:center; justify-content:center; min-inline-size:24px; min-block-size:24px; padding:3px; border-radius:6px; border:1px solid var(--line); background:rgba(17,21,29,.92); color:var(--muted); cursor:pointer; }
    .copy-button:hover, .copy-button:focus-visible { color:var(--ink); border-color:var(--accent); }
    .copy-button:focus-visible { outline:2px solid var(--accent); outline-offset:1px; }
    .copy-button .check-icon { display:none; color:var(--pass); }
    .copy-button[data-copied] .copy-icon { display:none; }
    .copy-button[data-copied] .check-icon { display:block; }
    .copy-button[data-failed] { border-color:var(--fail); color:#fca5a5; }
    .tip { position:absolute; inset-block-end:calc(100% + 4px); inset-inline-end:0; background:#1f2937; color:var(--ink); border:1px solid var(--line); border-radius:6px; padding:2px 7px; font-size:11px; white-space:nowrap; pointer-events:none; opacity:0; transition:opacity .15s; z-index:5; }
    .copy-button[data-copied] + .tip, .copy-button[data-failed] + .tip { opacity:1; }
    @media (hover: hover) {
      td .copy-button { opacity:0; transition:opacity .15s; }
      td:hover .copy-button, td:focus-within .copy-button, td .copy-button:focus-visible, td .copy-button[data-copied], td .copy-button[data-failed] { opacity:1; }
    }
    .diff-block { border:1px solid var(--line); border-radius:10px; overflow:hidden; margin-block-start:10px; background:var(--panel-2); }
    .diff-block .copy { position:absolute; inset-block-start:8px; inset-inline-end:8px; }
    .diff-block .copyable { position:relative; display:block; }
    .diff-path { background:#141923; padding:8px 12px; font-family:ui-monospace, monospace; font-size:12px; border-block-end:1px solid var(--line); cursor:pointer; display:flex; justify-content:space-between; gap:12px; list-style:none; }
    .diff-path::-webkit-details-marker { display:none; }
    pre { margin:0; padding:12px 44px 12px 12px; overflow-x:auto; background:#090b10; line-height:1.45; }
    .pill-list { list-style:none; padding:0; display:flex; gap:6px; flex-wrap:wrap; }
    .pill-list li { border:1px solid var(--line); background:var(--panel-2); border-radius:6px; padding:2px 8px; }
    .empty-msg { padding:14px 4px 2px; }
    .muted { color:var(--muted); }
    footer { color:var(--muted); font-size:12px; margin-block-start:20px; border-block-start:1px solid var(--line); padding-block-start:12px; }
    @media (prefers-reduced-motion: reduce) { .tip, td .copy-button { transition:none; } }
    @media print { .tablist, .toolbar, .copy { display:none !important; } .panels > [role="tabpanel"] { display:block !important; grid-area:auto; } }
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
    <div class="badges">
      <span class="badge badge-lg ${statusClass}">${statusText}</span>
      <span class="badge badge-lg sev-${riskClass}">Risk: ${esc(report.riskLevel)}</span>
    </div>
  </header>

  ${
    report.policyFailures.length > 0
      ? `<div class="alert"><strong>Policy Failures:</strong> ${esc(report.policyFailures.join(" · "))}</div>`
      : ""
  }

  <div class="tablist" focusgroup="tablist nomemory" role="tablist" aria-label="Report sections">${tabButtons}</div>
  <div class="panels">
    ${overviewPanel}
    ${secretsPanel}
    ${diffPanel}
    ${telemetryPanel}
  </div>

  <footer>${esc(report.disclaimer)} &middot; Generated ${esc(report.generatedAt)}</footer>
</main>
<script data-pointsafe-ui="1">
(() => {
  const tablist = document.querySelector('[role="tablist"]');
  const tabs = tablist ? [...tablist.querySelectorAll('[role="tab"]')] : [];
  const panels = [...document.querySelectorAll('[role="tabpanel"]')];

  function activateTab(selected, moveFocus) {
    for (const tab of tabs) {
      const isSelected = tab === selected;
      tab.setAttribute('aria-selected', String(isSelected));
      tab.toggleAttribute('focusgroupstart', isSelected);
      if (!('focusGroup' in HTMLElement.prototype)) {
        tab.tabIndex = isSelected ? 0 : -1;
      }
    }
    for (const panel of panels) {
      const matches = panel.getAttribute('aria-labelledby') === selected.id;
      if (matches) {
        panel.removeAttribute('hidden');
        panel.tabIndex = 0;
      } else {
        panel.hidden = 'until-found';
        panel.removeAttribute('tabindex');
      }
    }
    if (selected.scrollIntoView) {
      selected.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
    if (moveFocus) selected.focus();
  }

  if (tabs.length > 0) {
    const initial = tabs.find((t) => t.getAttribute('aria-selected') === 'true') || tabs[0];
    if (!('focusGroup' in HTMLElement.prototype)) {
      tabs.forEach((t) => { t.tabIndex = t === initial ? 0 : -1; });
      tablist.addEventListener('keydown', (e) => {
        const idx = tabs.indexOf(document.activeElement);
        if (idx < 0) return;
        let next = -1;
        if (e.key === 'ArrowRight') next = (idx + 1) % tabs.length;
        else if (e.key === 'ArrowLeft') next = (idx - 1 + tabs.length) % tabs.length;
        else if (e.key === 'Home') next = 0;
        else if (e.key === 'End') next = tabs.length - 1;
        if (next >= 0) {
          e.preventDefault();
          activateTab(tabs[next], true);
        }
      });
    }
    tabs.forEach((tab) => {
      tab.addEventListener('click', () => activateTab(tab, false));
    });
    panels.forEach((panel) => {
      panel.addEventListener('beforematch', () => {
        const tab = tabs.find((t) => t.id === panel.getAttribute('aria-labelledby'));
        if (tab) activateTab(tab, false);
      });
    });
  }

  // Finding filters & live search
  const searchInput = document.getElementById('ps-finding-search');
  const sourceSelect = document.getElementById('ps-source-filter');
  const sevButtons = [...document.querySelectorAll('[data-sev-filter]')];
  const findingRows = [...document.querySelectorAll('.finding-row')];
  const visibleCount = document.getElementById('ps-visible-count');
  const noMatches = document.getElementById('ps-no-matches');
  let activeSev = 'all';

  function applyFindingFilters() {
    const q = (searchInput ? searchInput.value : '').trim().toLowerCase();
    const src = sourceSelect ? sourceSelect.value : 'all';
    let shown = 0;
    for (const row of findingRows) {
      const okSev = activeSev === 'all' || row.dataset.severity === activeSev;
      const okSrc = src === 'all' || row.dataset.source === src;
      const okQ = !q || (row.dataset.search || '').includes(q);
      const show = okSev && okSrc && okQ;
      row.hidden = !show;
      if (show) shown++;
    }
    if (visibleCount) visibleCount.textContent = String(shown);
    if (noMatches) noMatches.hidden = shown > 0 || findingRows.length === 0;
  }

  if (searchInput) searchInput.addEventListener('input', applyFindingFilters);
  if (sourceSelect) sourceSelect.addEventListener('change', applyFindingFilters);
  sevButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      activeSev = btn.dataset.sevFilter || 'all';
      sevButtons.forEach((b) => {
        const on = b === btn;
        b.classList.toggle('active', on);
        b.setAttribute('aria-pressed', String(on));
      });
      applyFindingFilters();
    });
  });

  // Diff search filter
  const diffSearch = document.getElementById('ps-diff-search');
  const diffItems = [...document.querySelectorAll('.diff-item')];
  if (diffSearch) {
    diffSearch.addEventListener('input', () => {
      const q = diffSearch.value.trim().toLowerCase();
      for (const item of diffItems) {
        item.hidden = !!q && !(item.dataset.search || '').includes(q);
      }
    });
  }

  // Copy buttons with Invoker Commands + click fallback + legacy execCommand fallback
  const timers = new WeakMap();
  let lastMessage = '';

  function legacyCopy(text) {
    const previousFocus = document.activeElement;
    const field = document.createElement('textarea');
    field.value = text;
    field.setAttribute('readonly', '');
    field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0';
    document.body.append(field);
    field.select();
    try {
      return document.execCommand('copy');
    } finally {
      field.remove();
      if (previousFocus && previousFocus.focus) previousFocus.focus({ preventScroll: true });
    }
  }

  function reportCopy(button, ok) {
    const tip = button.nextElementSibling;
    if (!tip) return;
    clearTimeout(timers.get(button));
    button.removeAttribute('data-copied');
    button.removeAttribute('data-failed');
    let message = ok ? 'Copied' : 'Copy failed';
    if (message === lastMessage) message += '\\u00A0';
    lastMessage = message;
    tip.textContent = '';
    void button.offsetWidth;
    button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
    requestAnimationFrame(() => { tip.textContent = message; });
    timers.set(button, setTimeout(() => {
      button.removeAttribute('data-copied');
      button.removeAttribute('data-failed');
      tip.textContent = '';
    }, 2000));
  }

  async function copyFrom(button, target) {
    const text = target.innerText ? target.innerText.trim() : (target.textContent || '').trim();
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else if (!legacyCopy(text)) {
        throw new Error('Copy failed');
      }
      reportCopy(button, true);
    } catch {
      reportCopy(button, legacyCopy(text));
    }
  }

  if ('CommandEvent' in window) {
    document.addEventListener('command', (event) => {
      if (event.command === '--copy' && event.source && event.target) {
        copyFrom(event.source, event.target);
      }
    }, true);
  } else {
    document.addEventListener('click', (event) => {
      if (event.defaultPrevented) return;
      const button = event.target.closest('button[command="--copy"]');
      if (!button) return;
      const target = document.getElementById(button.getAttribute('commandfor') || '');
      if (target) copyFrom(button, target);
    });
  }
})();
</script>
</body>
</html>`;
}

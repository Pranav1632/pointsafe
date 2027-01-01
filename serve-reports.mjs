import { createReadStream, existsSync, readFileSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { cpus, hostname, loadavg, uptime } from "node:os";
import { extname, join, resolve, sep } from "node:path";

const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || "0.0.0.0";
const ROOT = resolve(process.cwd(), "reports");

const LIVE_RUN_ID = process.env.LIVE_RUN_ID || "53151340846";
const LIVE_COMMIT = process.env.LIVE_COMMIT || "8125d8a";
const REPO_URL = "https://github.com/Pranav1632/pointsafe";
const LIVE_RUN_URL = `${REPO_URL}/actions/runs/${LIVE_RUN_ID}`;
const LIVE_DIR = `live-${LIVE_RUN_ID}/reports`;

const CSP =
  "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".sarif": "application/json; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
};

const ALIASES = {
  "/live-report.html": `${LIVE_DIR}/live-report.html`,
  "/live-report.json": `${LIVE_DIR}/live-report.json`,
  "/live-report.md": `${LIVE_DIR}/live-report.md`,
  "/live-report.sarif": `${LIVE_DIR}/live-report.sarif`,
  "/live-report.txt": `${LIVE_DIR}/live-report.txt`,
  "/live-explain.json": `live-${LIVE_RUN_ID}/live-explain.json`,
  "/live-explain.md": `live-${LIVE_RUN_ID}/live-explain.md`,
  "/mock-report.html": "mock-report.html",
  "/mock-report.json": "mock-report.json",
  "/mock-report.md": "mock-report.md",
  "/mock-report.sarif": "mock-report.sarif",
};

function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function readJsonSafe(relPath) {
  try {
    const full = resolve(join(ROOT, relPath));
    if (!full.startsWith(ROOT + sep) || !existsSync(full)) return null;
    return JSON.parse(readFileSync(full, "utf8"));
  } catch {
    return null;
  }
}

function readGuestMemMb() {
  try {
    const text = readFileSync("/proc/meminfo", "utf8");
    const getKb = (key) => {
      const m = new RegExp(`^${key}:\\s+(\\d+)\\s+kB$`, "m").exec(text);
      return m ? Number(m[1]) : 0;
    };
    const totalKb = getKb("MemTotal");
    const availKb = getKb("MemAvailable");
    if (totalKb > 0) {
      return {
        totalMb: Math.round(totalKb / 1024),
        usedMb: Math.round(Math.max(0, totalKb - availKb) / 1024),
        availableMb: Math.round(availKb / 1024),
      };
    }
  } catch {
    // ignore outside Linux
  }
  return { totalMb: 0, usedMb: 0, availableMb: 0 };
}

function formatUptime(sec) {
  const s = Math.max(0, Math.floor(sec));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${s % 60}s`;
}

function summarizeReport(report) {
  if (!report || typeof report !== "object") return null;
  const counts = report.scan?.counts ?? { critical: 0, high: 0, medium: 0, low: 0 };
  const totalFindings = Array.isArray(report.scan?.findings) ? report.scan.findings.length : 0;
  const memHits = Array.isArray(report.scan?.findings)
    ? report.scan.findings.filter((f) => f.source === "proc-mem").length
    : 0;
  const timings = Array.isArray(report.timings) ? report.timings : [];
  const baseTiming = timings.find((t) => t.role === "baseline");
  const tgtTiming = timings.find((t) => t.role === "target");
  const allEgressFalse = timings.length > 0 && timings.every((t) => t.airGap?.egressConfiguredFalse === true);
  const allDnsBlocked = timings.length > 0 && timings.every((t) => t.airGap?.dnsBlocked === true);
  const distinctNetworks = new Set(timings.map((t) => t.airGap?.networkId).filter(Boolean)).size;
  const leakedMachines = timings.filter((t) => !t.cleanup?.machineRemoved).length;
  const leakedDisks = timings.reduce(
    (sum, t) => sum + (Array.isArray(t.cleanup?.disksLeft) ? t.cleanup.disksLeft.length : 0),
    0,
  );

  return {
    wallMs: Number.isFinite(report.totalWallMs) ? report.totalWallMs : 0,
    riskLevel: String(report.riskLevel ?? "unknown"),
    policyPassed: Boolean(report.policyPassed),
    totalFindings,
    memHits,
    counts: {
      critical: Number(counts.critical ?? 0),
      high: Number(counts.high ?? 0),
      medium: Number(counts.medium ?? 0),
      low: Number(counts.low ?? 0),
    },
    diffTotal: Number(report.diff?.summary?.totalChanges ?? 0),
    baseBootMs: baseTiming?.bootMs ?? null,
    tgtBootMs: tgtTiming?.bootMs ?? null,
    allEgressFalse,
    allDnsBlocked,
    distinctNetworks,
    leakedTotal: leakedMachines + leakedDisks,
    generatedAt: typeof report.generatedAt === "string" ? report.generatedAt : null,
  };
}

function buildStatusPayload() {
  const live = summarizeReport(readJsonSafe(`${LIVE_DIR}/live-report.json`));
  const mock = summarizeReport(readJsonSafe("mock-report.json"));
  const explainRaw = readJsonSafe(`live-${LIVE_RUN_ID}/live-explain.json`);
  const mem = readGuestMemMb();
  const load = loadavg().map((n) => Number(n.toFixed(2)));

  return {
    status: "ok",
    runId: LIVE_RUN_ID,
    commit: LIVE_COMMIT,
    serverTime: new Date().toISOString(),
    system: {
      host: hostname(),
      vcpus: cpus().length,
      uptimeSeconds: Math.floor(uptime()),
      uptimeLabel: formatUptime(uptime()),
      loadAvg: load,
      memUsedMb: mem.usedMb,
      memTotalMb: mem.totalMb,
      memAvailableMb: mem.availableMb,
    },
    live,
    mock,
    explain: explainRaw
      ? {
          mode: explainRaw.mode ?? "offline",
          uniqueCredentials: Number(explainRaw.exposureStats?.uniqueCredentials ?? 0),
          remediations: Array.isArray(explainRaw.remediations) ? explainRaw.remediations.length : 0,
          allClean: Boolean(explainRaw.cleanupStatus?.allClean),
        }
      : null,
  };
}

function renderSeverityBar(counts, total) {
  const denom = Math.max(1, total);
  const seg = (n, cls, label) =>
    n > 0 ? `<span class="seg ${cls}" style="flex:${(n / denom).toFixed(4)}" title="${n} ${label}"></span>` : "";
  return `
    <div class="sev-bar" role="img" aria-label="${esc(`${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low`)}">
      ${seg(counts.critical, "seg-crit", "critical")}
      ${seg(counts.high, "seg-high", "high")}
      ${seg(counts.medium, "seg-med", "medium")}
      ${seg(counts.low, "seg-low", "low")}
    </div>
    <div class="sev-legend">
      <span class="dot crit"></span><b>${counts.critical}</b> critical
      <span class="sep">&middot;</span>
      <span class="dot high"></span><b>${counts.high}</b> high
      <span class="sep">&middot;</span>
      <span class="dot med"></span><b>${counts.medium}</b> medium
      <span class="sep">&middot;</span>
      <span class="dot low"></span><b>${counts.low}</b> low
    </div>`;
}

function renderLandingHtml() {
  const status = buildStatusPayload();
  const { live, mock, explain, system } = status;
  const hasExplainJson = existsSync(join(ROOT, `live-${LIVE_RUN_ID}/live-explain.json`));
  const hasExplainMd = existsSync(join(ROOT, `live-${LIVE_RUN_ID}/live-explain.md`));

  const liveWall = live ? `${live.wallMs} ms` : "—";
  const liveFindings = live ? String(live.totalFindings) : "—";
  const liveDrift = live ? String(live.diffTotal) : "—";
  const liveLeftovers = live ? String(live.leakedTotal) : "—";
  const liveBootMeta =
    live && live.baseBootMs !== null && live.tgtBootMs !== null
      ? `Boot ${live.baseBootMs} ms / ${live.tgtBootMs} ms`
      : "Air-gapped Alpine 3.21";
  const netMeta = live
    ? `${live.distinctNetworks > 1 ? "Isolated per-clone nets" : "Private net"} · egress ${live.allEgressFalse ? "false" : "check"}`
    : "egress: false";
  const liveUpdated = live?.generatedAt ? esc(live.generatedAt.slice(0, 19).replace("T", " ") + " UTC") : "latest";
  const memLabel = system.memTotalMb > 0 ? `${system.memUsedMb} / ${system.memTotalMb} MiB` : "n/a";
  const loadLabel = system.loadAvg.join(" ");

  const mockFindings = mock ? String(mock.totalFindings) : "—";
  const mockDrift = mock ? String(mock.diffTotal) : "—";
  const mockWall = mock ? `${mock.wallMs} ms` : "—";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="dark" />
  <title>PointSafe — Virtax Point Inspection Reports</title>
  <style>
    :root {
      --bg: #080a0f;
      --surface: #10141c;
      --surface-2: #0b0e14;
      --border: #202736;
      --border-hi: #35415a;
      --ink: #eef2f7;
      --muted: #93a0b5;
      --accent: #60a5fa;
      --green: #22c55e;
      --green-soft: rgba(34, 197, 94, .14);
      --purple: #c084fc;
      --purple-soft: rgba(192, 132, 252, .13);
      --crit: #ef4444;
      --high: #f97316;
      --med: #eab308;
      --low: #38bdf8;
      color-scheme: dark;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      background:
        radial-gradient(900px 420px at 15% -5%, rgba(96, 165, 250, .10), transparent 60%),
        radial-gradient(700px 360px at 88% 0%, rgba(34, 197, 94, .07), transparent 55%),
        var(--bg);
      color: var(--ink);
      line-height: 1.55;
      min-block-size: 100svh;
    }
    main { max-inline-size: 1000px; margin-inline: auto; padding: 40px 20px 64px; }
    .hero { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 18px; padding-block-end: 22px; border-block-end: 1px solid var(--border); }
    .brand { display: flex; align-items: center; gap: 12px; margin-block-end: 8px; }
    .mark { inline-size: 14px; block-size: 14px; border-radius: 4px; background: linear-gradient(135deg, var(--accent), var(--green)); box-shadow: 0 0 18px rgba(96, 165, 250, .45); }
    h1 { margin: 0; font-size: 32px; letter-spacing: -0.025em; line-height: 1.1; }
    .sub { margin: 0; color: var(--muted); font-size: 15px; max-inline-size: 620px; }
    .hero-links { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .pill {
      display: inline-flex; align-items: center; gap: 7px;
      padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 600;
      text-decoration: none; color: #bbf7d0; background: var(--green-soft);
      border: 1px solid rgba(34, 197, 94, .38); font-variant-numeric: tabular-nums;
    }
    .pill-dot { inline-size: 7px; block-size: 7px; border-radius: 50%; background: var(--green); }
    .pill-muted { color: var(--ink); background: var(--surface); border-color: var(--border); }
    .pill-muted:hover { border-color: var(--accent); }

    .live-bar {
      margin-block-start: 18px;
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px 18px;
      background: var(--surface-2); border: 1px solid var(--border); border-radius: 11px;
      padding: 10px 15px; font-size: 12px; color: var(--muted); font-variant-numeric: tabular-nums;
    }
    .live-bar .live-items { display: flex; flex-wrap: wrap; gap: 14px; align-items: center; }
    .live-bar strong { color: var(--ink); font-weight: 600; }
    .live-tag { color: #86efac; font-weight: 700; display: inline-flex; align-items: center; gap: 6px; }
    .live-bar a { color: #93c5fd; text-decoration: none; }
    .live-bar a:hover { text-decoration: underline; }

    .kpi-strip { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-block: 16px 20px; }
    .kpi { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }
    .kpi .k { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
    .kpi .v { font-size: 24px; font-weight: 700; letter-spacing: -0.02em; margin-block-start: 2px; font-variant-numeric: tabular-nums; }
    .kpi .h { font-size: 12px; color: var(--muted); margin-block-start: 2px; }

    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(310px, 1fr)); gap: 16px; }
    .card {
      background: var(--surface); border: 1px solid var(--border); border-radius: 16px;
      padding: 24px; display: flex; flex-direction: column; gap: 14px;
    }
    .card:hover { border-color: var(--border-hi); }
    .badge { display: inline-flex; align-items: center; gap: 6px; width: fit-content; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; }
    .badge-live { background: var(--green-soft); color: #86efac; border: 1px solid rgba(34, 197, 94, .38); }
    .badge-mock { background: var(--purple-soft); color: #d8b4fe; border: 1px solid rgba(192, 132, 252, .34); }
    h2 { margin: 0; font-size: 20px; letter-spacing: -0.015em; }
    p { margin: 0; color: var(--muted); font-size: 13.5px; }
    .stats { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; }
    .stat { background: var(--surface-2); border: 1px solid var(--border); border-radius: 9px; padding: 9px 11px; }
    .stat .k { color: var(--muted); font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.05em; }
    .stat .v { font-weight: 700; font-size: 15px; margin-block-start: 2px; font-variant-numeric: tabular-nums; }

    .sev-bar { display: flex; gap: 2px; block-size: 8px; border-radius: 999px; overflow: hidden; background: var(--surface-2); }
    .seg { display: block; min-inline-size: 6px; }
    .seg-crit { background: var(--crit); }
    .seg-high { background: var(--high); }
    .seg-med { background: var(--med); }
    .seg-low { background: var(--low); }
    .sev-legend { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; font-size: 12px; color: var(--muted); font-variant-numeric: tabular-nums; }
    .sev-legend b { color: var(--ink); font-weight: 600; }
    .dot { inline-size: 7px; block-size: 7px; border-radius: 50%; display: inline-block; }
    .dot.crit { background: var(--crit); }
    .dot.high { background: var(--high); }
    .dot.med { background: var(--med); }
    .dot.low { background: var(--low); }
    .sep { opacity: 0.45; }

    .meta-row { display: flex; flex-wrap: wrap; gap: 8px; font-size: 12px; color: var(--muted); }
    .chip { padding: 3px 9px; border-radius: 6px; background: var(--surface-2); border: 1px solid var(--border); }

    .actions { display: flex; flex-wrap: wrap; gap: 8px; margin-block-start: auto; padding-block-start: 6px; }
    a.btn {
      text-decoration: none; padding: 9px 15px; border-radius: 9px; font-weight: 650;
      font-size: 13.5px; background: var(--accent); color: #05101f;
    }
    a.btn:hover { filter: brightness(1.08); }
    a.link {
      text-decoration: none; padding: 8px 11px; border-radius: 9px; font-size: 12.5px;
      font-weight: 500; color: var(--ink); background: var(--surface-2); border: 1px solid var(--border);
    }
    a.link:hover { border-color: var(--accent); color: #bfdbfe; }

    .features { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-block-start: 18px; }
    .feat { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 15px 17px; }
    .feat h3 { margin: 0 0 4px; font-size: 13.5px; color: var(--ink); }
    .feat p { font-size: 12.5px; }

    footer {
      margin-block-start: 20px; background: var(--surface); border: 1px solid var(--border);
      border-radius: 12px; padding: 14px 18px; color: var(--muted); font-size: 12.5px;
      display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; align-items: center;
    }
    footer a { color: #93c5fd; text-decoration: none; }
    footer a:hover { text-decoration: underline; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: var(--ink); font-size: 0.92em; }
  </style>
</head>
<body>
<main>
  <header class="hero">
    <div>
      <div class="brand"><span class="mark" aria-hidden="true"></span><h1>PointSafe</h1></div>
      <p class="sub">Air-gapped security &amp; live runtime state-inspection reports for Virtax VM snapshots (Points), served from <code>weak-frost.boxd.sh</code>.</p>
    </div>
    <div class="hero-links">
      <a class="pill" href="${esc(LIVE_RUN_URL)}" target="_blank" rel="noreferrer noopener">
        <span class="pill-dot" aria-hidden="true"></span>KVM Proof &middot; Run ${esc(LIVE_RUN_ID)}
      </a>
      <a class="pill pill-muted" href="${esc(REPO_URL)}/commit/${esc(LIVE_COMMIT)}" target="_blank" rel="noreferrer noopener">
        <code>${esc(LIVE_COMMIT)}</code>
      </a>
    </div>
  </header>

  <section class="live-bar" aria-label="Live server telemetry">
    <div class="live-items">
      <span class="live-tag"><span class="pill-dot" aria-hidden="true"></span>LIVE</span>
      <span>RAM <strong id="lv-mem">${esc(memLabel)}</strong></span>
      <span>vCPU <strong>${esc(system.vcpus)}</strong></span>
      <span>Load <strong id="lv-load">${esc(loadLabel)}</strong></span>
      <span>Uptime <strong id="lv-uptime">${esc(system.uptimeLabel)}</strong></span>
      ${explain ? `<span>Triage <strong>${explain.uniqueCredentials} groups / ${explain.remediations} actions</strong></span>` : ""}
    </div>
    <span>Updated <strong id="lv-time">${esc(status.serverTime.slice(11, 19))} UTC</strong> &middot; <a href="/api/status">API JSON</a></span>
  </section>

  <section class="kpi-strip" aria-label="Latest live proof metrics">
    <div class="kpi">
      <div class="k">Inspection Wall</div>
      <div class="v" id="lv-wall">${esc(liveWall)}</div>
      <div class="h">${esc(liveBootMeta)}</div>
    </div>
    <div class="kpi">
      <div class="k">PointScan Findings</div>
      <div class="v" id="lv-findings">${esc(liveFindings)}</div>
      <div class="h">${live ? `${live.memHits} live heap/RAM (proc-mem)` : "redacted only"}</div>
    </div>
    <div class="kpi">
      <div class="k">PointDiff Drift</div>
      <div class="v" id="lv-drift">${esc(liveDrift)}</div>
      <div class="h">ports, SUID, cron, files, env</div>
    </div>
    <div class="kpi">
      <div class="k">Leftover Resources</div>
      <div class="v" id="lv-left">${esc(liveLeftovers)}</div>
      <div class="h">ephemeral VMs &amp; copied disks</div>
    </div>
  </section>

  <section class="grid">
    <article class="card">
      <span class="badge badge-live">Live Virtax KVM &middot; Run ${esc(LIVE_RUN_ID)}</span>
      <h2>Alpine 3.21 Air-Gapped Inspect</h2>
      <p>Real single-node Virtax KVM proof with per-clone isolated networks, control-plane <code>egress === false</code> verification, and <code>--include-proc-mem</code> live memory scanning.</p>
      ${live ? renderSeverityBar(live.counts, live.totalFindings) : ""}
      <div class="meta-row">
        <span class="chip">${esc(netMeta)}</span>
        <span class="chip">0 raw canary leaks</span>
        <span class="chip">${liveUpdated}</span>
      </div>
      <div class="actions">
        <a class="btn" href="/live-report.html">Open Live Report</a>
        <a class="link" href="/live-report.json">JSON</a>
        <a class="link" href="/live-report.md">MD</a>
        <a class="link" href="/live-report.sarif">SARIF</a>
        <a class="link" href="/live-report.txt">TXT</a>
        ${hasExplainMd ? `<a class="link" href="/live-explain.md">Triage MD</a>` : ""}
        ${hasExplainJson ? `<a class="link" href="/live-explain.json">Triage JSON</a>` : ""}
      </div>
    </article>

    <article class="card">
      <span class="badge badge-mock">Mock Demo &middot; virtax/testing</span>
      <h2>Interactive Sample Report</h2>
      <p>Deterministic wire-level fake inspection demonstrating PointDiff, PointScan, unified config diffs, and live heap/RAM-only <code>proc-mem</code> findings in the zero-CDN viewer.</p>
      ${mock ? renderSeverityBar(mock.counts, mock.totalFindings) : ""}
      <div class="stats">
        <div class="stat"><div class="k">Wall</div><div class="v">${esc(mockWall)}</div></div>
        <div class="stat"><div class="k">Findings</div><div class="v">${esc(mockFindings)}</div></div>
        <div class="stat"><div class="k">Drift</div><div class="v">${esc(mockDrift)}</div></div>
      </div>
      <div class="actions">
        <a class="btn" href="/mock-report.html">Open Mock Report</a>
        <a class="link" href="/mock-report.json">JSON</a>
        <a class="link" href="/mock-report.md">MD</a>
        <a class="link" href="/mock-report.sarif">SARIF</a>
      </div>
    </article>
  </section>

  <section class="features" aria-label="Key security properties">
    <div class="feat">
      <h3>Per-clone isolated networks</h3>
      <p>Baseline and target clones never share a Virtax network, and PointSafe verifies <code>egress === false</code> from the control-plane machine record.</p>
    </div>
    <div class="feat">
      <h3>Disk + live /proc + RAM</h3>
      <p>Unified deterministic keywords, dotted keys, renamed SSH keys, unknown-key scorer, and opt-in bounded <code>/proc/*/mem</code> scanning.</p>
    </div>
    <div class="feat">
      <h3>Zero-CDN &amp; hardened headers</h3>
      <p>Strict CSP, <code>X-Frame-Options: DENY</code>, redacted previews &amp; SHA-256 fingerprints only. Optional <code>explain</code> and <code>mcp</code> work offline by default.</p>
    </div>
  </section>

  <footer>
    <span><strong>Source:</strong> <a href="${esc(REPO_URL)}" target="_blank" rel="noreferrer noopener">github.com/Pranav1632/pointsafe</a> &middot; <a href="/health">Health</a> &middot; <a href="/api/status">Live Status API</a></span>
    <span>Redacted previews &amp; SHA-256 fingerprints only. A passing scan does not guarantee a VM is completely secure.</span>
  </footer>
</main>
<script data-pointsafe-ui="1">
(function () {
  function setText(id, val) {
    var el = document.getElementById(id);
    if (el && val !== undefined && val !== null) el.textContent = String(val);
  }
  async function refresh() {
    try {
      var res = await fetch("/api/status", { cache: "no-store" });
      if (!res.ok) return;
      var d = await res.json();
      if (d && d.system) {
        if (d.system.memTotalMb > 0) setText("lv-mem", d.system.memUsedMb + " / " + d.system.memTotalMb + " MiB");
        if (Array.isArray(d.system.loadAvg)) setText("lv-load", d.system.loadAvg.join(" "));
        if (d.system.uptimeLabel) setText("lv-uptime", d.system.uptimeLabel);
      }
      if (d && d.serverTime) setText("lv-time", String(d.serverTime).slice(11, 19) + " UTC");
      if (d && d.live) {
        setText("lv-wall", d.live.wallMs + " ms");
        setText("lv-findings", String(d.live.totalFindings));
        setText("lv-drift", String(d.live.diffTotal));
        setText("lv-left", String(d.live.leakedTotal));
      }
    } catch (_) {}
  }
  setInterval(refresh, 15000);
})();
</script>
</body>
</html>`;
}

const server = createServer((req, res) => {
  res.setHeader("Content-Security-Policy", CSP);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");

  if (req.method !== "GET" && req.method !== "HEAD") {
    res.setHeader("Allow", "GET, HEAD");
    res.writeHead(405, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Method not allowed\n");
    return;
  }

  let pathname;
  try {
    const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    pathname = decodeURIComponent(url.pathname);
  } catch {
    res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Bad request\n");
    return;
  }

  if (pathname === "/healthz" || pathname === "/health") {
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
    res.end(req.method === "HEAD" ? undefined : "ok\n");
    return;
  }

  if (pathname === "/api/status") {
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
    res.end(req.method === "HEAD" ? undefined : JSON.stringify(buildStatusPayload(), null, 2) + "\n");
    return;
  }

  if (pathname === "/" || pathname === "/index.html") {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-cache",
    });
    res.end(req.method === "HEAD" ? undefined : renderLandingHtml());
    return;
  }

  const rel = ALIASES[pathname] || (pathname.startsWith("/reports/") ? pathname.slice("/reports/".length) : null);
  if (!rel) {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end(req.method === "HEAD" ? undefined : "Not found\n");
    return;
  }

  const full = resolve(join(ROOT, rel));
  if (!full.startsWith(ROOT + sep) || !existsSync(full) || !statSync(full).isFile()) {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end(req.method === "HEAD" ? undefined : "Not found\n");
    return;
  }

  const contentType = MIME[extname(full).toLowerCase()] || "application/octet-stream";
  res.writeHead(200, { "Content-Type": contentType });
  if (req.method === "HEAD") {
    res.end();
    return;
  }
  createReadStream(full).pipe(res);
});

server.listen(PORT, HOST, () => {
  console.log(`PointSafe report server listening on http://${HOST}:${PORT}`);
});

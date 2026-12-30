import { sanitizeBlock, sanitizeInline } from "../scan/redact.js";
import type { PointSafeReport } from "./model.js";

/** Inline code span whose fence cannot be broken by backticks in the value. */
function mdCode(value: unknown): string {
  const text = sanitizeInline(value);
  const runs = text.match(/`+/g) ?? [];
  const longest = runs.reduce((max, run) => Math.max(max, run.length), 0);
  const fence = "`".repeat(Math.max(1, longest + 1));
  const pad = text.startsWith("`") || text.endsWith("`") || text === "" ? " " : "";
  return `${fence}${pad}${text}${pad}${fence}`;
}

/** Table cell: code span with pipe escaping so values can never add/break columns. */
function mdCell(value: unknown): string {
  return mdCode(value).replace(/\|/g, "\\|");
}

/** Plain Markdown text with HTML and formatting punctuation neutralized. */
function mdText(value: unknown): string {
  // HTML-escape first so `>` is not turned into `\>` before it becomes `&gt;`.
  return sanitizeInline(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\\/g, "\\\\")
    .replace(/([`*_{}\[\]()#+\-.!|])/g, "\\$1");
}

/** Fenced code block with a fence longer than any backtick run inside the content. */
function fenced(content: string, lang = ""): string {
  const clean = sanitizeBlock(content);
  const runs = clean.match(/`+/g) ?? [];
  const longest = runs.reduce((max, run) => Math.max(max, run.length), 0);
  const fence = "`".repeat(Math.max(3, longest + 1));
  return `${fence}${lang}\n${clean}\n${fence}`;
}

export function renderMarkdown(report: PointSafeReport): string {
  const status = report.policyPassed ? "PASS" : "FAIL";
  const lines: string[] = [
    `# PointSafe Report — ${status}`,
    "",
    `- **Mode:** ${mdCode(report.mode)}`,
    `- **Target Point:** ${mdCode(report.targetPointId)}`,
  ];
  if (report.baselinePointId) lines.push(`- **Baseline Point:** ${mdCode(report.baselinePointId)}`);
  lines.push(`- **Risk Level:** **${mdText(report.riskLevel.toUpperCase())}**`);
  lines.push(`- **Total Wall Time:** ${mdCode(`${report.totalWallMs} ms`)}`);
  lines.push(`- **Generated:** ${mdCode(report.generatedAt)}`);
  lines.push("");

  if (report.policyFailures.length > 0) {
    lines.push("## Policy Failures", "");
    for (const pf of report.policyFailures) lines.push(`- ${mdText(pf)}`);
    lines.push("");
  }

  if (report.scan) {
    const c = report.scan.counts;
    lines.push(
      "## PointScan — Secret & Artifact Assessment",
      "",
      `| Critical | High | Medium | Low | Candidates Scanned |`,
      `| ---: | ---: | ---: | ---: | ---: |`,
      `| ${c.critical} | ${c.high} | ${c.medium} | ${c.low} | ${report.scan.totalScannedCandidates} |`,
      "",
    );
    if (report.scan.findings.length > 0) {
      lines.push(
        "| ID | Severity | Rule | Source | Location | Redacted Preview | Fingerprint |",
        "| --- | --- | --- | --- | --- | --- | --- |",
      );
      for (const f of report.scan.findings) {
        const loc = f.line !== undefined ? `${f.location}:${f.line}` : f.location;
        lines.push(
          `| ${mdCell(f.id)} | **${mdText(f.severity)}** | ${mdCell(f.ruleId)} | ${mdCell(f.source)} | ${mdCell(loc)} | ${mdCell(f.redactedPreview)} | ${mdCell(f.fingerprint)} |`,
        );
      }
      lines.push("");
    }
  }

  if (report.diff) {
    const d = report.diff;
    lines.push(
      "## PointDiff — State Drift Summary",
      "",
      `| Category | Added | Removed | Modified / Upgraded |`,
      `| --- | ---: | ---: | ---: |`,
      `| Files | ${d.files.added.length} | ${d.files.removed.length} | ${d.files.modified.length} |`,
      `| Packages | ${d.packages.added.length} | ${d.packages.removed.length} | ${d.packages.upgraded.length} |`,
      `| Processes | ${d.processes.added.length} | ${d.processes.removed.length} | — |`,
      `| Listening Ports | ${d.listeningPorts.added.length} | ${d.listeningPorts.removed.length} | — |`,
      `| SUID/SGID | ${d.suid.added.length} | ${d.suid.removed.length} | — |`,
      `| Cron Files | ${d.cron.added.length} | ${d.cron.removed.length} | — |`,
      `| Env Keys | ${d.envKeys.added.length} | ${d.envKeys.removed.length} | — |`,
      "",
    );

    if (d.summary.hasRiskyDrift) {
      lines.push(`> **Risky drift:** ${mdText(d.summary.reasons.join(", "))}`, "");
    }
    if (d.listeningPorts.added.length > 0) {
      lines.push("### Added Listening Ports", "");
      for (const p of d.listeningPorts.added) {
        lines.push(`- ${mdCode(`${p.protocol} ${p.address}:${p.port}`)}`);
      }
      lines.push("");
    }
    if (d.packages.added.length > 0) {
      lines.push("### Added Packages", "");
      for (const p of d.packages.added) {
        lines.push(`- ${mdCode(`${p.manager}:${p.name}`)} (${mdCode(p.version)})`);
      }
      lines.push("");
    }
    if (d.processes.added.length > 0) {
      lines.push("### Added Processes", "");
      for (const p of d.processes.added) {
        lines.push(`- ${mdCode(p.name)} (uid=${mdCode(p.uid)}): ${mdCode(p.cmdline)}`);
      }
      lines.push("");
    }
    const withDiffs = d.files.modified.filter((f) => f.unifiedDiff);
    if (withDiffs.length > 0) {
      lines.push("### Modified Config Diffs (Redacted)", "");
      for (const m of withDiffs) {
        lines.push(`#### ${mdCode(m.path)}`, "", fenced(m.unifiedDiff!, "diff"), "");
      }
    }
  }

  lines.push(
    "## Air-Gap & Ephemeral Cleanup",
    "",
    "| Role | Point | Boot (ms) | Collect (ms) | Egress Blocked | Machine Removed | Disks Removed |",
    "| --- | --- | ---: | ---: | --- | --- | ---: |",
  );
  for (const t of report.timings) {
    lines.push(
      `| ${mdCell(t.role)} | ${mdCell(t.pointId)} | ${t.bootMs} | ${t.collectMs} | ${t.airGap.egressConfiguredFalse ? "yes" : "NO"} | ${t.cleanup.machineRemoved ? "yes" : "NO"} | ${t.cleanup.disksRemoved} |`,
    );
  }
  if (report.warnings.length > 0) {
    lines.push("", "### Warnings", "");
    for (const w of report.warnings) lines.push(`- ${mdText(w)}`);
  }
  lines.push("", `> **Assessment Scope:** ${mdText(report.disclaimer)}`);
  return lines.join("\n");
}

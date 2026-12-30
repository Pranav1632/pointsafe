import type { PointSafeReport } from "./model.js";

export function renderMarkdown(report: PointSafeReport): string {
  const status = report.policyPassed ? "PASS" : "FAIL";
  const lines: string[] = [
    `# PointSafe Report — ${status}`,
    "",
    `- **Mode:** \`${report.mode}\``,
    `- **Target Point:** \`${report.targetPointId}\``,
  ];
  if (report.baselinePointId) lines.push(`- **Baseline Point:** \`${report.baselinePointId}\``);
  lines.push(`- **Risk Level:** **${report.riskLevel.toUpperCase()}**`);
  lines.push(`- **Total Wall Time:** \`${report.totalWallMs} ms\``);
  lines.push(`- **Generated:** \`${report.generatedAt}\``);
  lines.push("");

  if (report.policyFailures.length > 0) {
    lines.push("## Policy Failures", "");
    for (const pf of report.policyFailures) lines.push(`- ${pf}`);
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
          `| \`${f.id}\` | **${f.severity}** | \`${f.ruleId}\` | \`${f.source}\` | \`${loc}\` | \`${f.redactedPreview}\` | \`${f.fingerprint}\` |`,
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

    if (d.listeningPorts.added.length > 0) {
      lines.push("### Added Listening Ports", "");
      for (const p of d.listeningPorts.added) lines.push(`- \`${p.protocol} ${p.address}:${p.port}\``);
      lines.push("");
    }
    if (d.packages.added.length > 0) {
      lines.push("### Added Packages", "");
      for (const p of d.packages.added) lines.push(`- \`${p.manager}:${p.name}\` (${p.version})`);
      lines.push("");
    }
    if (d.processes.added.length > 0) {
      lines.push("### Added Processes", "");
      for (const p of d.processes.added) lines.push(`- \`${p.name}\` (uid=${p.uid}): \`${p.cmdline}\``);
      lines.push("");
    }
    const withDiffs = d.files.modified.filter((f) => f.unifiedDiff);
    if (withDiffs.length > 0) {
      lines.push("### Modified Config Diffs (Redacted)", "");
      for (const m of withDiffs) {
        lines.push(`#### \`${m.path}\``, "", "```diff", m.unifiedDiff!, "```", "");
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
      `| ${t.role} | \`${t.pointId}\` | ${t.bootMs} | ${t.collectMs} | ${t.airGap.egressConfiguredFalse ? "yes" : "NO"} | ${t.cleanup.machineRemoved ? "yes" : "NO"} | ${t.cleanup.disksRemoved} |`,
    );
  }
  lines.push("", `> **Assessment Scope:** ${report.disclaimer}`);
  return lines.join("\n");
}

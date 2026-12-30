import type { PointSafeReport } from "./model.js";

export function renderText(report: PointSafeReport): string {
  const lines: string[] = [];
  const status = report.policyPassed ? "PASS" : "FAIL";
  lines.push(`PointSafe ${report.toolVersion} — ${report.mode.toUpperCase()} [${status}]`);
  lines.push(`Target Point : ${report.targetPointId}`);
  if (report.baselinePointId) {
    lines.push(`Baseline     : ${report.baselinePointId}`);
  }
  lines.push(`Risk Level   : ${report.riskLevel.toUpperCase()}`);
  lines.push(`Total Wall   : ${report.totalWallMs} ms`);
  lines.push("");

  if (report.policyFailures.length > 0) {
    lines.push("Policy Failures:");
    for (const pf of report.policyFailures) lines.push(`  ✗ ${pf}`);
    lines.push("");
  }

  if (report.scan) {
    const c = report.scan.counts;
    lines.push(
      `PointScan Findings (${report.scan.findings.length}): critical=${c.critical} high=${c.high} medium=${c.medium} low=${c.low}`,
    );
    if (report.scan.findings.length === 0) {
      lines.push("  (no findings detected)");
    } else {
      for (const f of report.scan.findings) {
        const linePart = f.line !== undefined ? `:${f.line}` : "";
        lines.push(
          `  [${f.severity.toUpperCase()}] ${f.id} ${f.ruleId} — ${f.location}${linePart} (${f.source})`,
        );
        lines.push(`      preview=${f.redactedPreview}  sha256=${f.fingerprint}`);
      }
    }
    lines.push("");
  }

  if (report.diff) {
    const d = report.diff;
    lines.push(`PointDiff Changes (${d.summary.totalChanges}):`);
    if (d.summary.hasRiskyDrift) {
      lines.push(`  Risky drift: ${d.summary.reasons.join(", ")}`);
    }
    lines.push(
      `  Files     : +${d.files.added.length} / -${d.files.removed.length} / ~${d.files.modified.length}`,
    );
    lines.push(
      `  Packages  : +${d.packages.added.length} / -${d.packages.removed.length} / ↑${d.packages.upgraded.length}`,
    );
    lines.push(`  Processes : +${d.processes.added.length} / -${d.processes.removed.length}`);
    lines.push(`  Ports     : +${d.listeningPorts.added.length} / -${d.listeningPorts.removed.length}`);
    lines.push(`  SUID/SGID : +${d.suid.added.length} / -${d.suid.removed.length}`);
    lines.push(`  Env Keys  : +${d.envKeys.added.length} / -${d.envKeys.removed.length}`);
    if (d.authorizedKeysDelta !== 0) {
      lines.push(`  SSH Keys  : delta ${d.authorizedKeysDelta > 0 ? "+" : ""}${d.authorizedKeysDelta}`);
    }

    for (const p of d.listeningPorts.added) {
      lines.push(`  + PORT ${p.protocol} ${p.address}:${p.port}`);
    }
    for (const proc of d.processes.added) {
      lines.push(`  + PROC ${proc.name} (uid=${proc.uid}) ${proc.cmdline}`);
    }
    for (const pkg of d.packages.added) {
      lines.push(`  + PKG  ${pkg.manager}:${pkg.name} ${pkg.version}`);
    }
    for (const s of d.suid.added) {
      lines.push(`  + SUID ${s}`);
    }
    for (const m of d.files.modified) {
      lines.push(`  ~ FILE ${m.path} (${m.beforeSize}B -> ${m.afterSize}B)`);
      if (m.unifiedDiff) {
        for (const dl of m.unifiedDiff.split("\n")) lines.push(`      ${dl}`);
      }
    }
    lines.push("");
  }

  lines.push("Air-Gap & Cleanup:");
  for (const t of report.timings) {
    lines.push(
      `  ${t.role} (${t.pointId}): boot=${t.bootMs}ms collect=${t.collectMs}ms egress=${t.airGap.egressConfiguredFalse ? "blocked" : "OPEN"} dnsBlocked=${t.airGap.dnsBlocked ?? "unknown"} removed=${t.cleanup.machineRemoved} disksRemoved=${t.cleanup.disksRemoved}`,
    );
  }
  if (report.warnings.length > 0) {
    lines.push("");
    lines.push("Warnings:");
    for (const w of report.warnings) lines.push(`  ! ${w}`);
  }
  lines.push("");
  lines.push(`Note: ${report.disclaimer}`);
  return lines.join("\n");
}

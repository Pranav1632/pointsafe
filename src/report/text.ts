import { sanitizeInline, sanitizeLine } from "../scan/redact.js";
import type { PointSafeReport } from "./model.js";

export function renderText(report: PointSafeReport): string {
  const lines: string[] = [];
  const status = report.policyPassed ? "PASS" : "FAIL";
  lines.push(`PointSafe ${sanitizeInline(report.toolVersion)} — ${sanitizeInline(report.mode.toUpperCase())} [${status}]`);
  lines.push(`Target Point : ${sanitizeInline(report.targetPointId)}`);
  if (report.baselinePointId) {
    lines.push(`Baseline     : ${sanitizeInline(report.baselinePointId)}`);
  }
  lines.push(`Risk Level   : ${sanitizeInline(report.riskLevel.toUpperCase())}`);
  lines.push(`Total Wall   : ${report.totalWallMs} ms`);
  lines.push("");

  if (report.policyFailures.length > 0) {
    lines.push("Policy Failures:");
    for (const pf of report.policyFailures) lines.push(`  ✗ ${sanitizeInline(pf)}`);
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
          `  [${sanitizeInline(f.severity.toUpperCase())}] ${sanitizeInline(f.id)} ${sanitizeInline(f.ruleId)} — ${sanitizeInline(f.location)}${linePart} (${sanitizeInline(f.source)})`,
        );
        lines.push(
          `      preview=${sanitizeInline(f.redactedPreview)}  sha256=${sanitizeInline(f.fingerprint)}`,
        );
      }
    }
    lines.push("");
  }

  if (report.diff) {
    const d = report.diff;
    lines.push(`PointDiff Changes (${d.summary.totalChanges}):`);
    if (d.summary.hasRiskyDrift) {
      lines.push(`  Risky drift: ${sanitizeInline(d.summary.reasons.join(", "))}`);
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
      lines.push(`  + PORT ${sanitizeInline(p.protocol)} ${sanitizeInline(p.address)}:${p.port}`);
    }
    for (const proc of d.processes.added) {
      lines.push(
        `  + PROC ${sanitizeInline(proc.name)} (uid=${sanitizeInline(proc.uid)}) ${sanitizeInline(proc.cmdline)}`,
      );
    }
    for (const pkg of d.packages.added) {
      lines.push(`  + PKG  ${sanitizeInline(pkg.manager)}:${sanitizeInline(pkg.name)} ${sanitizeInline(pkg.version)}`);
    }
    for (const s of d.suid.added) {
      lines.push(`  + SUID ${sanitizeInline(s)}`);
    }
    for (const m of d.files.modified) {
      const modePart = m.beforeMode !== m.afterMode ? ` mode ${sanitizeInline(m.beforeMode)}->${sanitizeInline(m.afterMode)}` : "";
      lines.push(`  ~ FILE ${sanitizeInline(m.path)} (${m.beforeSize}B -> ${m.afterSize}B${modePart})`);
      if (m.unifiedDiff) {
        for (const dl of m.unifiedDiff.split("\n")) lines.push(`      ${sanitizeLine(dl)}`);
      }
    }
    lines.push("");
  }

  lines.push("Air-Gap & Cleanup:");
  for (const t of report.timings) {
    lines.push(
      `  ${sanitizeInline(t.role)} (${sanitizeInline(t.pointId)}): boot=${t.bootMs}ms collect=${t.collectMs}ms egress=${t.airGap.egressConfiguredFalse ? "blocked" : "OPEN"} dnsBlocked=${sanitizeInline(t.airGap.dnsBlocked ?? "unknown")} removed=${t.cleanup.machineRemoved} disksRemoved=${t.cleanup.disksRemoved} disksLeft=${t.cleanup.disksLeft.length}`,
    );
  }
  if (report.warnings.length > 0) {
    lines.push("");
    lines.push("Warnings:");
    for (const w of report.warnings) lines.push(`  ! ${sanitizeInline(w)}`);
  }
  lines.push("");
  lines.push(`Note: ${sanitizeInline(report.disclaimer)}`);
  return lines.join("\n");
}

import type { Severity } from "../config.js";
import { meetsSeverity } from "../config.js";
import type { PointDiffResult } from "../diff/engine.js";
import type { PointScanResult } from "../scan/engine.js";
import { sanitizeInline } from "../scan/redact.js";
import type { AirGapCheck, CleanupResult } from "../virtax/runner.js";

export type RiskLevel = "none" | Severity;

export interface PointTiming {
  readonly pointId: string;
  readonly role: "baseline" | "target";
  readonly bootMs: number;
  readonly collectMs: number;
  readonly cleanup: CleanupResult;
  readonly airGap: AirGapCheck;
}

export interface PointSafeReport {
  readonly schemaVersion: "1.0";
  readonly tool: "pointsafe";
  readonly toolVersion: "0.1.0";
  readonly generatedAt: string;
  readonly disclaimer: string;
  readonly mode: "diff" | "scan" | "inspect";
  readonly targetPointId: string;
  readonly baselinePointId?: string;
  readonly riskLevel: RiskLevel;
  readonly policyPassed: boolean;
  readonly policyFailures: readonly string[];
  readonly timings: readonly PointTiming[];
  readonly totalWallMs: number;
  readonly warnings: readonly string[];
  readonly scan?: PointScanResult;
  readonly diff?: PointDiffResult;
}

export function computeRiskLevel(scan?: PointScanResult, diff?: PointDiffResult): RiskLevel {
  if (scan) {
    if (scan.counts.critical > 0) return "critical";
    if (scan.counts.high > 0) return "high";
    if (scan.counts.medium > 0) return "medium";
    if (scan.counts.low > 0) return "low";
  }
  if (diff?.summary.hasRiskyDrift) return "medium";
  return "none";
}

export function evaluatePolicy(options: {
  scan?: PointScanResult;
  diff?: PointDiffResult;
  failOn?: Severity;
  failOnNewPort?: boolean;
  failOnNewSuid?: boolean;
}): { passed: boolean; failures: string[] } {
  const failures: string[] = [];

  if (options.failOn && options.scan) {
    const matching = options.scan.findings.filter((f) => meetsSeverity(f.severity, options.failOn!));
    if (matching.length > 0) {
      failures.push(`${matching.length} finding(s) at or above severity "${options.failOn}"`);
    }
  }

  if (options.failOnNewPort && options.diff && options.diff.listeningPorts.added.length > 0) {
    failures.push(`${options.diff.listeningPorts.added.length} new listening port(s) detected`);
  }

  if (options.failOnNewSuid && options.diff && options.diff.suid.added.length > 0) {
    failures.push(`${options.diff.suid.added.length} new SUID/SGID binary(ies) detected`);
  }

  return { passed: failures.length === 0, failures };
}

function sanitizeTiming(t: PointTiming): PointTiming {
  const cleanup: CleanupResult = {
    machineRemoved: t.cleanup.machineRemoved,
    disksRemoved: t.cleanup.disksRemoved,
    disksLeft: t.cleanup.disksLeft.map((id) => sanitizeInline(id) as (typeof t.cleanup.disksLeft)[number]),
    ...(t.cleanup.error ? { error: sanitizeInline(t.cleanup.error) } : {}),
  };
  const airGap: AirGapCheck = {
    egressConfiguredFalse: t.airGap.egressConfiguredFalse,
    networkId: sanitizeInline(t.airGap.networkId),
    ...(t.airGap.dnsBlocked !== undefined ? { dnsBlocked: t.airGap.dnsBlocked } : {}),
    ...(t.airGap.outboundBlocked !== undefined ? { outboundBlocked: t.airGap.outboundBlocked } : {}),
  };
  return {
    pointId: sanitizeInline(t.pointId),
    role: t.role,
    bootMs: t.bootMs,
    collectMs: t.collectMs,
    cleanup,
    airGap,
  };
}

export function buildReport(input: {
  mode: "diff" | "scan" | "inspect";
  targetPointId: string;
  baselinePointId?: string;
  timings: readonly PointTiming[];
  totalWallMs: number;
  warnings: readonly string[];
  scan?: PointScanResult;
  diff?: PointDiffResult;
  failOn?: Severity;
  failOnNewPort?: boolean;
  failOnNewSuid?: boolean;
}): PointSafeReport {
  const riskLevel = computeRiskLevel(input.scan, input.diff);
  const policy = evaluatePolicy({
    scan: input.scan,
    diff: input.diff,
    failOn: input.failOn,
    failOnNewPort: input.failOnNewPort,
    failOnNewSuid: input.failOnNewSuid,
  });

  return {
    schemaVersion: "1.0",
    tool: "pointsafe",
    toolVersion: "0.1.0",
    generatedAt: new Date().toISOString(),
    disclaimer:
      "PointSafe performs a Point inspection and secret-exposure assessment inside an air-gapped clone. A passing result does not guarantee the VM is completely secure.",
    mode: input.mode,
    targetPointId: sanitizeInline(input.targetPointId),
    ...(input.baselinePointId ? { baselinePointId: sanitizeInline(input.baselinePointId) } : {}),
    riskLevel,
    policyPassed: policy.passed,
    policyFailures: policy.failures.map(sanitizeInline),
    timings: input.timings.map(sanitizeTiming),
    totalWallMs: input.totalWallMs,
    warnings: [...new Set(input.warnings.map(sanitizeInline))],
    ...(input.scan ? { scan: input.scan } : {}),
    ...(input.diff ? { diff: input.diff } : {}),
  };
}

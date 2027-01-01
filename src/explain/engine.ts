import { readFileSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, resolve, sep } from "node:path";
import { SEVERITY_RANK, type Severity } from "../config.js";
import type { PointDiffResult } from "../diff/engine.js";
import { computeRiskLevel, type PointSafeReport, type RiskLevel } from "../report/model.js";
import type { PointScanResult, SecurityFinding } from "../scan/engine.js";
import { sanitizeBlock, sanitizeInline } from "../scan/redact.js";

export type ExplainFormat = "text" | "markdown" | "json";
export type ExplainProvider = "auto" | "openai" | "anthropic" | "ollama";
export type RemediationPriority = "P0" | "P1" | "P2" | "P3";

export interface ExposureGroup {
  readonly fingerprint: string;
  readonly ruleId: string;
  readonly title: string;
  readonly severity: Severity;
  readonly sources: readonly SecurityFinding["source"][];
  readonly locations: readonly string[];
  readonly redactedPreview: string;
  readonly count: number;
}

export interface RemediationItem {
  readonly priority: RemediationPriority;
  readonly title: string;
  readonly category: "secret" | "live-memory" | "artifact" | "drift" | "airgap" | "cleanup" | "config";
  readonly rationale: string;
  readonly affected: readonly string[];
  readonly action: string;
  readonly verification: string;
}

export interface ExplainResult {
  readonly schemaVersion: "1.0";
  readonly mode: "offline" | "llm";
  readonly provider?: "openai" | "anthropic" | "ollama";
  readonly model?: string;
  readonly targetPointId: string;
  readonly baselinePointId?: string;
  readonly reportMode: PointSafeReport["mode"];
  readonly riskLevel: RiskLevel;
  readonly policyPassed: boolean;
  readonly policyFailures: readonly string[];
  readonly summary: string;
  readonly exposureStats: {
    readonly totalFindings: number;
    readonly uniqueCredentials: number;
    readonly critical: number;
    readonly high: number;
    readonly medium: number;
    readonly low: number;
    readonly diskFindings: number;
    readonly liveEnvFindings: number;
    readonly liveCmdlineFindings: number;
    readonly liveMemFindings: number;
    readonly artifactFindings: number;
  };
  readonly airGapStatus: {
    readonly allEgressBlocked: boolean;
    readonly dnsBlockedCount: number;
    readonly dnsOpenCount: number;
    readonly outboundBlockedCount: number;
    readonly outboundOpenCount: number;
  };
  readonly cleanupStatus: {
    readonly allClean: boolean;
    readonly leakedMachines: readonly string[];
    readonly leakedDisks: readonly string[];
    readonly errors: readonly string[];
  };
  readonly exposureGroups: readonly ExposureGroup[];
  readonly remediations: readonly RemediationItem[];
  readonly llmNarrative?: string;
  readonly limitations: readonly string[];
  readonly disclaimer: string;
}

export interface ExplainOptions {
  readonly llm?: boolean;
  readonly provider?: ExplainProvider;
  readonly model?: string;
  readonly baseUrl?: string;
  readonly timeoutMs?: number;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly fetchImpl?: typeof fetch;
  readonly signal?: AbortSignal;
}

const MAX_REPORT_BYTES = 10 * 1024 * 1024;
const VALID_MODES = new Set(["diff", "scan", "inspect"]);
const VALID_RISK_LEVELS = new Set(["none", "low", "medium", "high", "critical"]);
const VALID_SEVERITIES = new Set(["low", "medium", "high", "critical"]);
const VALID_SOURCES = new Set(["file", "proc-environ", "proc-cmdline", "proc-mem", "artifact"]);
const SEVERITY_ORDER: Readonly<Record<Severity, number>> = { critical: 0, high: 1, medium: 2, low: 3 };
const PRIORITY_ORDER: Readonly<Record<RemediationPriority, number>> = { P0: 0, P1: 1, P2: 2, P3: 3 };
const DEFAULT_OPENAI_BASE = "https://api.openai.com/v1";
const DEFAULT_OPENAI_MODEL = "gpt-4o-mini";
const DEFAULT_ANTHROPIC_BASE = "https://api.anthropic.com";
const DEFAULT_ANTHROPIC_MODEL = "claude-3-5-sonnet-latest";

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function asNonNegativeInt(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? Math.max(0, Math.floor(value)) : 0;
}

/**
 * Resolves and validates a report JSON path. When `allowedRoot` is supplied (for example by an
 * MCP server started with `--root`), symlink-resolved containment is enforced so traversal and
 * symlink escapes are rejected before reading.
 */
export function resolveReportPath(filePath: string, allowedRoot?: string): string {
  const trimmed = filePath.trim();
  if (!trimmed || trimmed.includes("\0")) {
    throw new Error("Invalid report path.");
  }
  const abs = allowedRoot && !isAbsolute(trimmed) ? resolve(allowedRoot, trimmed) : resolve(trimmed);
  let realPath: string;
  try {
    realPath = realpathSync(abs);
  } catch {
    throw new Error(`Report file not found: ${sanitizeInline(filePath)}`);
  }
  if (allowedRoot) {
    let realRoot: string;
    try {
      realRoot = realpathSync(resolve(allowedRoot));
    } catch {
      throw new Error(`Allowed report root does not exist: ${sanitizeInline(allowedRoot)}`);
    }
    const norm = (p: string) => (process.platform === "win32" ? p.toLowerCase() : p);
    const nr = norm(realRoot);
    const np = norm(realPath);
    if (np !== nr && !np.startsWith(nr.endsWith(sep) ? nr : nr + sep)) {
      throw new Error(`Report path is outside the allowed root directory: ${sanitizeInline(filePath)}`);
    }
  }
  const st = statSync(realPath);
  if (!st.isFile()) {
    throw new Error(`Report path is not a regular file: ${sanitizeInline(filePath)}`);
  }
  if (st.size > MAX_REPORT_BYTES) {
    throw new Error(`Report file exceeds ${MAX_REPORT_BYTES} byte limit (${st.size} bytes).`);
  }
  return realPath;
}

function sanitizeFinding(raw: unknown, index: number): SecurityFinding | undefined {
  if (!isRecord(raw)) return undefined;
  const sev = typeof raw["severity"] === "string" && VALID_SEVERITIES.has(raw["severity"])
    ? (raw["severity"] as Severity)
    : "medium";
  const src = typeof raw["source"] === "string" && VALID_SOURCES.has(raw["source"])
    ? (raw["source"] as SecurityFinding["source"])
    : "file";
  const line = typeof raw["line"] === "number" && Number.isFinite(raw["line"]) && raw["line"] > 0
    ? Math.floor(raw["line"])
    : undefined;
  const location = sanitizeInline(raw["location"] ?? "unknown") || "unknown";
  const previewRaw = typeof raw["redactedPreview"] === "string" ? raw["redactedPreview"] : "";
  const redactedPreview =
    previewRaw === "-----BEGIN **** PRIVATE KEY-----" ? previewRaw : sanitizeInline(previewRaw);
  return {
    id: sanitizeInline(raw["id"] ?? `PSF-${String(index + 1).padStart(3, "0")}`),
    ruleId: sanitizeInline(raw["ruleId"] ?? "unknown-rule"),
    title: sanitizeInline(raw["title"] ?? "Finding"),
    severity: sev,
    source: src,
    location,
    ...(line !== undefined ? { line } : {}),
    redactedPreview,
    fingerprint: sanitizeInline(raw["fingerprint"] ?? ""),
    description: sanitizeInline(raw["description"] ?? ""),
  };
}

function sanitizeScan(raw: unknown): PointScanResult | undefined {
  if (!isRecord(raw)) return undefined;
  const rawFindings = Array.isArray(raw["findings"]) ? raw["findings"] : [];
  const findings: SecurityFinding[] = [];
  for (let i = 0; i < rawFindings.length; i++) {
    const f = sanitizeFinding(rawFindings[i], i);
    if (f) findings.push(f);
  }
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;
  return {
    pointId: sanitizeInline(raw["pointId"] ?? "unknown"),
    findings,
    counts,
    totalScannedCandidates: asNonNegativeInt(raw["totalScannedCandidates"]),
  };
}

function sanitizeDiff(raw: unknown): PointDiffResult | undefined {
  if (!isRecord(raw)) return undefined;
  const files = isRecord(raw["files"]) ? raw["files"] : {};
  const pkgs = isRecord(raw["packages"]) ? raw["packages"] : {};
  const procs = isRecord(raw["processes"]) ? raw["processes"] : {};
  const ports = isRecord(raw["listeningPorts"]) ? raw["listeningPorts"] : {};
  const suid = isRecord(raw["suid"]) ? raw["suid"] : {};
  const cron = isRecord(raw["cron"]) ? raw["cron"] : {};
  const envKeys = isRecord(raw["envKeys"]) ? raw["envKeys"] : {};
  const summary = isRecord(raw["summary"]) ? raw["summary"] : {};

  const mapFileArray = (arr: unknown) =>
    Array.isArray(arr)
      ? arr.filter(isRecord).map((f) => ({
          // Deliberately strips any textPreview field even if crafted JSON included it.
          path: sanitizeInline(f["path"] ?? ""),
          size: asNonNegativeInt(f["size"]),
          mode: sanitizeInline(f["mode"] ?? "unknown"),
          sha256: sanitizeInline(f["sha256"] ?? "unavailable"),
        }))
      : [];

  const mapModified = (arr: unknown) =>
    Array.isArray(arr)
      ? arr.filter(isRecord).map((m) => ({
          path: sanitizeInline(m["path"] ?? ""),
          beforeSha256: sanitizeInline(m["beforeSha256"] ?? ""),
          afterSha256: sanitizeInline(m["afterSha256"] ?? ""),
          beforeSize: asNonNegativeInt(m["beforeSize"]),
          afterSize: asNonNegativeInt(m["afterSize"]),
          beforeMode: sanitizeInline(m["beforeMode"] ?? ""),
          afterMode: sanitizeInline(m["afterMode"] ?? ""),
          ...(typeof m["unifiedDiff"] === "string"
            ? { unifiedDiff: sanitizeBlock(m["unifiedDiff"]).slice(0, 4000) }
            : {}),
        }))
      : [];

  const mapPkgs = (arr: unknown) =>
    Array.isArray(arr)
      ? arr.filter(isRecord).map((p) => {
          const mgr = p["manager"] === "dpkg" || p["manager"] === "apk" || p["manager"] === "rpm" ? p["manager"] : "apk";
          return {
            manager: mgr as "dpkg" | "apk" | "rpm",
            name: sanitizeInline(p["name"] ?? ""),
            version: sanitizeInline(p["version"] ?? ""),
          };
        })
      : [];

  const mapUpgraded = (arr: unknown) =>
    Array.isArray(arr)
      ? arr.filter(isRecord).map((p) => {
          const mgr = p["manager"] === "dpkg" || p["manager"] === "apk" || p["manager"] === "rpm" ? p["manager"] : "apk";
          return {
            manager: mgr as "dpkg" | "apk" | "rpm",
            name: sanitizeInline(p["name"] ?? ""),
            ...(typeof p["beforeVersion"] === "string" ? { beforeVersion: sanitizeInline(p["beforeVersion"]) } : {}),
            ...(typeof p["afterVersion"] === "string" ? { afterVersion: sanitizeInline(p["afterVersion"]) } : {}),
          };
        })
      : [];

  const mapProcs = (arr: unknown) =>
    Array.isArray(arr)
      ? arr.filter(isRecord).map((p) => ({
          pid: asNonNegativeInt(p["pid"]),
          name: sanitizeInline(p["name"] ?? ""),
          uid: sanitizeInline(p["uid"] ?? "0"),
          rssKb: asNonNegativeInt(p["rssKb"]),
          cmdline: sanitizeInline(p["cmdline"] ?? ""),
          ...(typeof p["exe"] === "string" ? { exe: sanitizeInline(p["exe"]) } : {}),
        }))
      : [];

  const mapPorts = (arr: unknown) =>
    Array.isArray(arr)
      ? arr.filter(isRecord).map((p) => {
          const proto =
            p["protocol"] === "tcp" || p["protocol"] === "tcp6" || p["protocol"] === "udp" || p["protocol"] === "udp6"
              ? p["protocol"]
              : "tcp";
          return {
            protocol: proto as "tcp" | "tcp6" | "udp" | "udp6",
            address: sanitizeInline(p["address"] ?? ""),
            port: asNonNegativeInt(p["port"]),
          };
        })
      : [];

  const strArr = (arr: unknown) => (Array.isArray(arr) ? arr.map(sanitizeInline).filter(Boolean) : []);

  return {
    baselinePointId: sanitizeInline(raw["baselinePointId"] ?? "unknown"),
    targetPointId: sanitizeInline(raw["targetPointId"] ?? "unknown"),
    osChanged: Boolean(raw["osChanged"]),
    kernelChanged: Boolean(raw["kernelChanged"]),
    files: {
      added: mapFileArray(files["added"]),
      removed: mapFileArray(files["removed"]),
      modified: mapModified(files["modified"]),
    },
    packages: {
      added: mapPkgs(pkgs["added"]),
      removed: mapPkgs(pkgs["removed"]),
      upgraded: mapUpgraded(pkgs["upgraded"]),
    },
    processes: {
      added: mapProcs(procs["added"]),
      removed: mapProcs(procs["removed"]),
    },
    listeningPorts: {
      added: mapPorts(ports["added"]),
      removed: mapPorts(ports["removed"]),
    },
    suid: { added: strArr(suid["added"]), removed: strArr(suid["removed"]) },
    cron: { added: strArr(cron["added"]), removed: strArr(cron["removed"]) },
    authorizedKeysDelta:
      typeof raw["authorizedKeysDelta"] === "number" && Number.isFinite(raw["authorizedKeysDelta"])
        ? Math.trunc(raw["authorizedKeysDelta"])
        : 0,
    envKeys: { added: strArr(envKeys["added"]), removed: strArr(envKeys["removed"]) },
    summary: {
      totalChanges: asNonNegativeInt(summary["totalChanges"]),
      hasRiskyDrift: Boolean(summary["hasRiskyDrift"]),
      reasons: strArr(summary["reasons"]),
    },
  };
}

/**
 * Validates and re-sanitizes an untrusted parsed JSON report object (defense-in-depth so even a
 * hand-edited or corrupted report cannot inject raw secrets, control chars, or `textPreview`).
 */
export function validateAndSanitizeReport(raw: unknown): PointSafeReport {
  if (!isRecord(raw)) {
    throw new Error("Report JSON must be an object.");
  }
  const mode = raw["mode"];
  if (typeof mode !== "string" || !VALID_MODES.has(mode)) {
    throw new Error('Invalid report JSON: "mode" must be "diff", "scan", or "inspect".');
  }
  const riskLevel = raw["riskLevel"];
  if (typeof riskLevel !== "string" || !VALID_RISK_LEVELS.has(riskLevel)) {
    throw new Error('Invalid report JSON: "riskLevel" must be none, low, medium, high, or critical.');
  }
  if (typeof raw["policyPassed"] !== "boolean") {
    throw new Error('Invalid report JSON: "policyPassed" must be a boolean.');
  }
  if (typeof raw["targetPointId"] !== "string" || !raw["targetPointId"].trim()) {
    throw new Error('Invalid report JSON: "targetPointId" must be a non-empty string.');
  }
  if (!Array.isArray(raw["timings"])) {
    throw new Error('Invalid report JSON: "timings" must be an array.');
  }

  const timings = raw["timings"].filter(isRecord).map((t) => {
    const ag = isRecord(t["airGap"]) ? t["airGap"] : {};
    const cl = isRecord(t["cleanup"]) ? t["cleanup"] : {};
    return {
      pointId: sanitizeInline(t["pointId"] ?? "unknown"),
      role: (t["role"] === "baseline" ? "baseline" : "target") as "baseline" | "target",
      bootMs: asNonNegativeInt(t["bootMs"]),
      collectMs: asNonNegativeInt(t["collectMs"]),
      airGap: {
        egressConfiguredFalse: Boolean(ag["egressConfiguredFalse"]),
        networkId: sanitizeInline(ag["networkId"] ?? ""),
        ...(typeof ag["dnsBlocked"] === "boolean" ? { dnsBlocked: ag["dnsBlocked"] } : {}),
        ...(typeof ag["outboundBlocked"] === "boolean" ? { outboundBlocked: ag["outboundBlocked"] } : {}),
      },
      cleanup: {
        machineRemoved: Boolean(cl["machineRemoved"]),
        disksRemoved: asNonNegativeInt(cl["disksRemoved"]),
        disksLeft: Array.isArray(cl["disksLeft"])
          ? (cl["disksLeft"].map(sanitizeInline).filter(Boolean) as PointSafeReport["timings"][number]["cleanup"]["disksLeft"])
          : [],
        ...(typeof cl["error"] === "string" && cl["error"].trim() ? { error: sanitizeInline(cl["error"]) } : {}),
      },
    };
  });

  const scan = sanitizeScan(raw["scan"]);
  const diff = sanitizeDiff(raw["diff"]);

  return {
    schemaVersion: "1.0",
    tool: "pointsafe",
    toolVersion: "0.1.0",
    generatedAt: sanitizeInline(raw["generatedAt"] ?? new Date().toISOString()),
    disclaimer:
      sanitizeInline(raw["disclaimer"]) ||
      "PointSafe performs a Point inspection and secret-exposure assessment inside an air-gapped clone. A passing result does not guarantee the VM is completely secure.",
    mode: mode as PointSafeReport["mode"],
    targetPointId: sanitizeInline(raw["targetPointId"]),
    ...(typeof raw["baselinePointId"] === "string" && raw["baselinePointId"].trim()
      ? { baselinePointId: sanitizeInline(raw["baselinePointId"]) }
      : {}),
    riskLevel: riskLevel as RiskLevel,
    policyPassed: raw["policyPassed"],
    policyFailures: Array.isArray(raw["policyFailures"]) ? raw["policyFailures"].map(sanitizeInline).filter(Boolean) : [],
    timings,
    totalWallMs: asNonNegativeInt(raw["totalWallMs"]),
    warnings: Array.isArray(raw["warnings"]) ? raw["warnings"].map(sanitizeInline).filter(Boolean) : [],
    ...(scan ? { scan } : {}),
    ...(diff ? { diff } : {}),
  };
}

export function loadReportFromFile(filePath: string, allowedRoot?: string): PointSafeReport {
  const realPath = resolveReportPath(filePath, allowedRoot);
  const text = readFileSync(realPath, "utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`Invalid JSON in report file: ${sanitizeInline(filePath)}`);
  }
  return validateAndSanitizeReport(parsed);
}

function groupExposures(findings: readonly SecurityFinding[]): ExposureGroup[] {
  const map = new Map<
    string,
    {
      fingerprint: string;
      ruleId: string;
      title: string;
      severity: Severity;
      sources: Set<SecurityFinding["source"]>;
      locations: Set<string>;
      redactedPreview: string;
      count: number;
    }
  >();
  for (const f of findings) {
    const key = f.fingerprint ? `${f.ruleId}|${f.fingerprint}` : `${f.ruleId}|${f.location}|${f.line ?? ""}`;
    const existing = map.get(key);
    const loc = f.line !== undefined ? `${f.location}:${f.line}` : f.location;
    if (existing) {
      existing.sources.add(f.source);
      existing.locations.add(loc);
      existing.count++;
      if (SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[existing.severity]) {
        existing.severity = f.severity;
      }
    } else {
      map.set(key, {
        fingerprint: f.fingerprint,
        ruleId: f.ruleId,
        title: f.title,
        severity: f.severity,
        sources: new Set([f.source]),
        locations: new Set([loc]),
        redactedPreview: f.redactedPreview,
        count: 1,
      });
    }
  }
  return [...map.values()]
    .map((g) => ({
      fingerprint: g.fingerprint,
      ruleId: g.ruleId,
      title: g.title,
      severity: g.severity,
      sources: [...g.sources].sort(),
      locations: [...g.locations].sort(),
      redactedPreview: g.redactedPreview,
      count: g.count,
    }))
    .sort(
      (a, b) =>
        SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
        b.count - a.count ||
        a.ruleId.localeCompare(b.ruleId),
    );
}

function buildRemediations(
  report: PointSafeReport,
  groups: readonly ExposureGroup[],
  airGapStatus: ExplainResult["airGapStatus"],
  cleanupStatus: ExplainResult["cleanupStatus"],
): RemediationItem[] {
  const items: RemediationItem[] = [];

  // Air-gap violations (highest operational urgency)
  if (!airGapStatus.allEgressBlocked || airGapStatus.dnsOpenCount > 0 || airGapStatus.outboundOpenCount > 0) {
    const affected = report.timings
      .filter((t) => !t.airGap.egressConfiguredFalse || t.airGap.dnsBlocked === false || t.airGap.outboundBlocked === false)
      .map((t) => `${t.role} (${t.pointId})`);
    items.push({
      priority: "P0",
      title: "Restore strict air-gap isolation on inspection clones",
      category: "airgap",
      rationale: "At least one inspection clone did not report egress=false or permitted DNS/outbound traffic.",
      affected,
      action: "Inspect the Virtax network rules for the inspection network and ensure every clone net device sets egress: false.",
      verification: "Re-run PointSafe inspect and confirm dnsBlocked=true and outboundBlocked=true on every clone.",
    });
  }

  // Secret & artifact exposure groups
  for (const g of groups) {
    const isLiveMem = g.sources.includes("proc-mem");
    const isLiveEnv = g.sources.includes("proc-environ");
    const isLiveCmd = g.sources.includes("proc-cmdline");
    if (g.ruleId === "private-key-pem" || g.ruleId === "ssh-private-key-file") {
      items.push({
        priority: "P0",
        title: `Revoke and remove ${g.title} (${g.fingerprint.slice(0, 8) || g.ruleId})`,
        category: "artifact",
        rationale: "Private key material embedded in a Point can be extracted by anyone who boots or clones that snapshot.",
        affected: g.locations,
        action: "Remove the key from authorized_keys/trust stores, generate a replacement keypair, delete the key file before capturing, and inject runtime keys only when booting.",
        verification: "Re-capture the golden Point and verify zero private-key-pem / ssh-private-key-file findings.",
      });
    } else if (g.ruleId === "dotenv-file") {
      items.push({
        priority: "P2",
        title: "Remove .env file(s) from the golden Point",
        category: "artifact",
        rationale: "Dotenv files persist credentials inside immutable snapshot layers and often get copied across clones.",
        affected: g.locations,
        action: "Delete `.env` from the image before capture (keep only `.env.example` with placeholders) and inject secrets at boot.",
        verification: "Re-run PointSafe scan and confirm no dotenv-file findings remain.",
      });
    } else if (g.ruleId === "shell-history-file") {
      items.push({
        priority: "P2",
        title: "Clear shell history file(s) before capture",
        category: "artifact",
        rationale: "Interactive shell history frequently captures tokens, passwords, and curl headers from build/debug sessions.",
        affected: g.locations,
        action: "Truncate or remove `.bash_history`, `.zsh_history`, and `.ash_history` prior to capturing the Point.",
        verification: "Re-run PointSafe scan and confirm zero shell-history-file findings.",
      });
    } else if (g.severity === "critical" || g.severity === "high" || isLiveMem || isLiveEnv || isLiveCmd) {
      const priority: RemediationPriority = g.severity === "critical" || isLiveMem ? "P0" : "P1";
      const liveHint = isLiveMem
        ? " Present in live heap/anonymous process memory — invisible to static disk and environ scanners."
        : isLiveEnv
          ? " Present in live `/proc/*/environ` — invisible to static image scanners."
          : isLiveCmd
            ? " Present in process command-line arguments visible to local users and process monitors."
            : "";
      items.push({
        priority,
        title: `Rotate ${g.title} (${g.count} hit${g.count === 1 ? "" : "s"}, sha256=${g.fingerprint || "n/a"})`,
        category: isLiveMem ? "live-memory" : "secret",
        rationale: `Credential preview ${g.redactedPreview} is exposed in ${g.sources.join(", ")}.${liveHint}`,
        affected: g.locations,
        action: isLiveMem || isLiveEnv || isLiveCmd
          ? "Revoke/rotate the credential at its issuer immediately, restart the owning process(es) without baking secrets into memory/env/argv before snapshot capture, and recapture the clean Point."
          : "Revoke/rotate the credential at its issuer, remove it from the file before capture, and inject secrets only at runtime via a secret manager or domain-fenced proxy.",
        verification: `Re-run PointSafe scan with --include-proc-mem and verify fingerprint ${g.fingerprint || g.ruleId} no longer appears.`,
      });
    } else {
      items.push({
        priority: "P2",
        title: `Review and scrub ${g.title} (${g.ruleId})`,
        category: "config",
        rationale: `Redacted value ${g.redactedPreview} matched ${g.ruleId} at ${g.count} location(s).`,
        affected: g.locations,
        action: "Verify whether the value is a real credential. If real, rotate it and replace it with a runtime-injected secret or placeholder.",
        verification: "Re-run PointSafe scan and confirm zero unexpected secret findings.",
      });
    }
  }

  // Risky PointDiff drift
  const diff = report.diff;
  if (diff) {
    if (diff.listeningPorts.added.length > 0) {
      items.push({
        priority: "P1",
        title: `Audit ${diff.listeningPorts.added.length} new listening port(s)`,
        category: "drift",
        rationale: "Unexpected listening sockets expand the Point's attack surface and may indicate rogue or debug services.",
        affected: diff.listeningPorts.added.map((p) => `${p.protocol} ${p.address}:${p.port}`),
        action: "Confirm each listener is intentional and required; remove debug daemons or bind internal services to loopback before capturing.",
        verification: "Re-run PointSafe inspect with --fail-on-new-port and verify the diff passes.",
      });
    }
    if (diff.suid.added.length > 0) {
      items.push({
        priority: "P1",
        title: `Investigate ${diff.suid.added.length} new SUID/SGID binary(ies)`,
        category: "drift",
        rationale: "Added SUID/SGID binaries create privilege-escalation paths inside every clone booted from this Point.",
        affected: [...diff.suid.added],
        action: "Remove unexpected binaries or strip elevated mode bits (`chmod u-s,g-s <path>`) and verify the binary origin.",
        verification: "Re-run PointSafe inspect with --fail-on-new-suid and confirm zero unexpected SUID additions.",
      });
    }
    if (diff.authorizedKeysDelta > 0) {
      items.push({
        priority: "P1",
        title: `Audit +${diff.authorizedKeysDelta} added SSH authorized_keys entry(ies)`,
        category: "drift",
        rationale: "New SSH public keys grant persistent login access across every clone created from this Point.",
        affected: [`authorized_keys delta: +${diff.authorizedKeysDelta}`],
        action: "Verify every added key belongs to an authorized operator or remove stale keys before pinning the golden Point.",
        verification: "Re-run PointSafe diff and confirm authorizedKeysDelta matches the approved baseline.",
      });
    }
    if (diff.cron.added.length > 0) {
      items.push({
        priority: "P1",
        title: `Review ${diff.cron.added.length} new cron file(s)`,
        category: "drift",
        rationale: "New cron jobs introduce persistent scheduled execution inside cloned VMs.",
        affected: [...diff.cron.added],
        action: "Inspect each cron entry for legitimacy and remove unintended persistence jobs before capture.",
        verification: "Re-run PointSafe diff and confirm only approved cron files remain.",
      });
    }
    if (diff.files.modified.length > 0 || diff.packages.added.length > 0 || diff.envKeys.added.length > 0) {
      const affected: string[] = [
        ...diff.files.modified.slice(0, 5).map((f) => `file:${f.path}`),
        ...diff.packages.added.slice(0, 5).map((p) => `pkg:${p.manager}:${p.name}`),
        ...diff.envKeys.added.slice(0, 8).map((k) => `env:${k}`),
      ];
      items.push({
        priority: "P2",
        title: "Verify configuration, package, and environment key drift",
        category: "drift",
        rationale: `Detected ${diff.files.modified.length} modified file(s), ${diff.packages.added.length} added package(s), and ${diff.envKeys.added.length} added env key(s) vs baseline.`,
        affected,
        action: "Review the redacted unified config diffs and confirm added packages/env keys are approved for the golden template.",
        verification: "Promote the target Point as the new baseline only after every change is approved.",
      });
    }
  }

  // Cleanup / collector warnings
  if (!cleanupStatus.allClean) {
    items.push({
      priority: "P3",
      title: "Clean up leftover ephemeral inspection resources",
      category: "cleanup",
      rationale: "One or more temporary clones or copied disks were not confirmed removed (may reflect --keep or a transient control-plane failure).",
      affected: [
        ...cleanupStatus.leakedMachines.map((m) => `machine:${m}`),
        ...cleanupStatus.leakedDisks.map((d) => `disk:${d}`),
      ],
      action: "List resources with `pointsafe/role=ephemeral-clone` or `pointsafe/role=ephemeral-disk` labels and remove leftovers via `vx`.",
      verification: "Confirm `vx machine list` and `vx disk list` show no leftover ephemeral resources.",
    });
  }
  if (report.warnings.length > 0) {
    items.push({
      priority: "P3",
      title: `Review ${report.warnings.length} collector warning(s)`,
      category: "cleanup",
      rationale: report.warnings.join("; "),
      affected: report.warnings.slice(0, 5),
      action: "Ensure collector stdout was not truncated (`PS|DONE|OK`) and re-run with higher timeout if needed.",
      verification: "Confirm the next report emits warnings: [].",
    });
  }

  items.sort((a, b) => PRIORITY_ORDER[a.priority] - PRIORITY_ORDER[b.priority]);
  return items;
}

/** Deterministic, offline security triage over an already-redacted PointSafeReport. */
export function buildOfflineExplain(inputReport: PointSafeReport): ExplainResult {
  const report = validateAndSanitizeReport(inputReport);
  const findings = report.scan?.findings ?? [];
  const groups = groupExposures(findings);

  let diskFindings = 0;
  let liveEnvFindings = 0;
  let liveCmdlineFindings = 0;
  let liveMemFindings = 0;
  let artifactFindings = 0;
  for (const f of findings) {
    if (f.source === "file") diskFindings++;
    else if (f.source === "proc-environ") liveEnvFindings++;
    else if (f.source === "proc-cmdline") liveCmdlineFindings++;
    else if (f.source === "proc-mem") liveMemFindings++;
    else if (f.source === "artifact") artifactFindings++;
  }

  const dnsBlockedCount = report.timings.filter((t) => t.airGap.dnsBlocked === true).length;
  const dnsOpenCount = report.timings.filter((t) => t.airGap.dnsBlocked === false).length;
  const outboundBlockedCount = report.timings.filter((t) => t.airGap.outboundBlocked === true).length;
  const outboundOpenCount = report.timings.filter((t) => t.airGap.outboundBlocked === false).length;
  const airGapStatus = {
    allEgressBlocked: report.timings.every((t) => t.airGap.egressConfiguredFalse),
    dnsBlockedCount,
    dnsOpenCount,
    outboundBlockedCount,
    outboundOpenCount,
  };

  const leakedMachines = report.timings.filter((t) => !t.cleanup.machineRemoved).map((t) => `${t.role}:${t.pointId}`);
  const leakedDisks = report.timings.flatMap((t) => t.cleanup.disksLeft);
  const cleanupErrors = report.timings.map((t) => t.cleanup.error).filter((e): e is string => Boolean(e));
  const cleanupStatus = {
    allClean: leakedMachines.length === 0 && leakedDisks.length === 0,
    leakedMachines,
    leakedDisks,
    errors: cleanupErrors,
  };

  const counts = report.scan?.counts ?? { critical: 0, high: 0, medium: 0, low: 0 };
  const exposureStats = {
    totalFindings: findings.length,
    uniqueCredentials: groups.length,
    critical: counts.critical,
    high: counts.high,
    medium: counts.medium,
    low: counts.low,
    diskFindings,
    liveEnvFindings,
    liveCmdlineFindings,
    liveMemFindings,
    artifactFindings,
  };

  const computedRisk = computeRiskLevel(report.scan, report.diff);
  const rankOf = (r: RiskLevel) => (r === "none" ? 0 : SEVERITY_RANK[r]);
  const riskLevel = rankOf(computedRisk) > rankOf(report.riskLevel) ? computedRisk : report.riskLevel;

  const remediations = buildRemediations(report, groups, airGapStatus, cleanupStatus);
  const liveTotal = liveEnvFindings + liveCmdlineFindings + liveMemFindings;
  const diffChanges = report.diff?.summary.totalChanges ?? 0;
  const statusWord = report.policyPassed ? "PASS" : "FAIL";
  const summaryParts = [
    `Point ${report.targetPointId} (${report.mode}) finished ${statusWord} at risk level ${riskLevel.toUpperCase()}.`,
  ];
  if (report.scan) {
    summaryParts.push(
      `Found ${findings.length} finding(s) across ${groups.length} unique credential/artifact group(s) (${counts.critical} critical, ${counts.high} high, ${liveTotal} live runtime/RAM hit(s)).`,
    );
  }
  if (report.diff) {
    summaryParts.push(
      `Detected ${diffChanges} state drift change(s)${report.diff.summary.hasRiskyDrift ? ` (${report.diff.summary.reasons.join(", ")})` : ""}.`,
    );
  }
  summaryParts.push(
    cleanupStatus.allClean ? "All ephemeral clones and disks were cleaned up." : "Cleanup reported leftover resources.",
  );

  return {
    schemaVersion: "1.0",
    mode: "offline",
    targetPointId: report.targetPointId,
    ...(report.baselinePointId ? { baselinePointId: report.baselinePointId } : {}),
    reportMode: report.mode,
    riskLevel,
    policyPassed: report.policyPassed,
    policyFailures: report.policyFailures,
    summary: sanitizeInline(summaryParts.join(" ")),
    exposureStats,
    airGapStatus,
    cleanupStatus,
    exposureGroups: groups,
    remediations,
    limitations: [
      "Triage is derived strictly from the redacted PointSafe report; raw secret values are never read or transmitted.",
      "Review flagged artifacts and drift in context before deleting production files or rotating shared credentials.",
    ],
    disclaimer: report.disclaimer,
  };
}

/**
 * Builds the strict allowlisted redacted JSON payload permitted to leave the host when `--llm`
 * mode is explicitly enabled. Strips any unexpected fields and runs `redactText` on the serialized
 * string as a final belt-and-suspenders guard.
 */
export function buildRedactedLlmPayload(inputReport: PointSafeReport): string {
  const report = validateAndSanitizeReport(inputReport);
  const minimal = {
    schemaVersion: report.schemaVersion,
    mode: report.mode,
    targetPointId: report.targetPointId,
    baselinePointId: report.baselinePointId,
    riskLevel: report.riskLevel,
    policyPassed: report.policyPassed,
    policyFailures: report.policyFailures,
    totalWallMs: report.totalWallMs,
    warnings: report.warnings,
    timings: report.timings.map((t) => ({
      role: t.role,
      pointId: t.pointId,
      bootMs: t.bootMs,
      collectMs: t.collectMs,
      airGap: t.airGap,
      cleanup: {
        machineRemoved: t.cleanup.machineRemoved,
        disksRemoved: t.cleanup.disksRemoved,
        disksLeftCount: t.cleanup.disksLeft.length,
        ...(t.cleanup.error ? { error: t.cleanup.error } : {}),
      },
    })),
    ...(report.scan
      ? {
          scan: {
            counts: report.scan.counts,
            totalScannedCandidates: report.scan.totalScannedCandidates,
            findings: report.scan.findings.slice(0, 100).map((f) => ({
              id: f.id,
              ruleId: f.ruleId,
              title: f.title,
              severity: f.severity,
              source: f.source,
              location: f.location,
              ...(f.line !== undefined ? { line: f.line } : {}),
              redactedPreview: f.redactedPreview,
              fingerprint: f.fingerprint,
            })),
          },
        }
      : {}),
    ...(report.diff
      ? {
          diff: {
            osChanged: report.diff.osChanged,
            kernelChanged: report.diff.kernelChanged,
            summary: report.diff.summary,
            filesAdded: report.diff.files.added.slice(0, 30).map((f) => ({ path: f.path, mode: f.mode, size: f.size })),
            filesRemovedCount: report.diff.files.removed.length,
            filesModified: report.diff.files.modified.slice(0, 20).map((m) => ({
              path: m.path,
              beforeSize: m.beforeSize,
              afterSize: m.afterSize,
              ...(m.unifiedDiff ? { unifiedDiff: m.unifiedDiff.slice(0, 2000) } : {}),
            })),
            packagesAdded: report.diff.packages.added.slice(0, 30),
            processesAdded: report.diff.processes.added.slice(0, 30).map((p) => ({
              name: p.name,
              uid: p.uid,
              cmdline: p.cmdline,
            })),
            listeningPortsAdded: report.diff.listeningPorts.added.slice(0, 30),
            suidAdded: report.diff.suid.added.slice(0, 30),
            cronAdded: report.diff.cron.added.slice(0, 30),
            authorizedKeysDelta: report.diff.authorizedKeysDelta,
            envKeysAdded: report.diff.envKeys.added.slice(0, 40),
          },
        }
      : {}),
  };
  // Re-sanitize every string leaf via JSON.stringify's replacer (never regex-rewrite raw JSON syntax).
  return JSON.stringify(minimal, (key, value: unknown) => {
    if (typeof value !== "string") return value;
    if (key === "unifiedDiff") return sanitizeBlock(value);
    return sanitizeInline(value);
  });
}

/** Validates an LLM base URL: requires HTTPS (or HTTP loopback for local servers) and rejects credentials. */
export function validateLlmBaseUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`Invalid --base-url "${sanitizeInline(rawUrl)}".`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Refusing --base-url containing embedded credentials.");
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    throw new Error(`Refusing insecure --base-url protocol "${parsed.protocol}". Use https: (or http: on localhost).`);
  }
  return parsed.href.replace(/\/+$/, "");
}

function resolveProvider(
  requested: ExplainProvider,
  env: Readonly<Record<string, string | undefined>>,
): { provider: "openai" | "anthropic" | "ollama"; apiKey: string } {
  const openaiKey = env["OPENAI_API_KEY"]?.trim();
  const anthropicKey = env["ANTHROPIC_API_KEY"]?.trim();
  if (requested === "ollama") {
    return { provider: "ollama", apiKey: env["OLLAMA_API_KEY"]?.trim() ?? "" };
  }
  if (requested === "openai") {
    if (!openaiKey) throw new Error("LLM mode (--provider openai) requires OPENAI_API_KEY. Omit --llm for offline triage.");
    return { provider: "openai", apiKey: openaiKey };
  }
  if (requested === "anthropic") {
    if (!anthropicKey) {
      throw new Error("LLM mode (--provider anthropic) requires ANTHROPIC_API_KEY. Omit --llm for offline triage.");
    }
    return { provider: "anthropic", apiKey: anthropicKey };
  }
  if (openaiKey) return { provider: "openai", apiKey: openaiKey };
  if (anthropicKey) return { provider: "anthropic", apiKey: anthropicKey };
  throw new Error(
    "LLM mode (--llm) requires OPENAI_API_KEY, ANTHROPIC_API_KEY, or --provider ollama. Omit --llm for offline triage.",
  );
}

const SYSTEM_PROMPT = [
  "You are a concise cloud security engineer reviewing a redacted PointSafe report for a Virtax VM snapshot (Point).",
  "Every secret in the payload is already masked with **** previews and SHA-256 fingerprints.",
  "Provide: (1) Risk summary (2 sentences), (2) Top prioritized fixes grouped by unique fingerprint, noting any live /proc/environ or heap/RAM-only proc-mem findings missed by static image scanners, (3) Drift review (ports/SUID/cron/env), (4) Concrete verification steps.",
  "Never claim a passing scan guarantees complete security. Do not invent findings not present in the JSON.",
].join(" ");

function combinedSignal(timeoutMs: number, external?: AbortSignal): AbortSignal {
  const timer = AbortSignal.timeout(timeoutMs);
  if (!external) return timer;
  return AbortSignal.any([external, timer]);
}

function sanitizeHttpError(status: number, body: string, apiKey: string): string {
  if (typeof apiKey === "string" && apiKey.length >= 4) {
    return sanitizeInline(body.replaceAll(apiKey, "[REDACTED]")).slice(0, 300) || `HTTP ${status}`;
  }
  return sanitizeInline(body).slice(0, 300) || `HTTP ${status}`;
}

export async function explainReport(inputReport: PointSafeReport, options: ExplainOptions = {}): Promise<ExplainResult> {
  const base = buildOfflineExplain(inputReport);
  if (!options.llm) return base;

  const env = options.env ?? process.env;
  const fetchFn = options.fetchImpl ?? fetch;
  const { provider, apiKey } = resolveProvider(options.provider ?? "auto", env);
  const timeoutMs = Math.max(1000, Math.min(120_000, options.timeoutMs ?? (provider === "ollama" ? 60_000 : 30_000)));
  const payload = buildRedactedLlmPayload(inputReport);
  const signal = combinedSignal(timeoutMs, options.signal);

  if (provider === "openai" || provider === "ollama") {
    const defaultBase = provider === "ollama" ? "http://127.0.0.1:11434/v1" : DEFAULT_OPENAI_BASE;
    const defaultModel = provider === "ollama" ? "llama3.2" : DEFAULT_OPENAI_MODEL;
    const baseUrl = validateLlmBaseUrl(options.baseUrl ?? defaultBase);
    const model = sanitizeInline(options.model ?? defaultModel) || defaultModel;
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (apiKey) headers["Authorization"] = `Bearer ${apiKey}`;
    const res = await fetchFn(`${baseUrl}/chat/completions`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        model,
        temperature: 0.1,
        max_tokens: provider === "ollama" ? 512 : 1024,
        messages: [
          { role: "system", content: SYSTEM_PROMPT },
          { role: "user", content: `Analyze this redacted PointSafe report JSON:\n\n${payload}` },
        ],
      }),
      signal,
    });
    if (!res.ok) {
      const errBody = await res.text().catch(() => "");
      throw new Error(`${provider} request failed (HTTP ${res.status}): ${sanitizeHttpError(res.status, errBody, apiKey)}`);
    }
    const json = (await res.json()) as unknown;
    const content =
      isRecord(json) &&
      Array.isArray(json["choices"]) &&
      isRecord(json["choices"][0]) &&
      isRecord(json["choices"][0]["message"]) &&
      typeof json["choices"][0]["message"]["content"] === "string"
        ? json["choices"][0]["message"]["content"]
        : "";
    if (!content.trim()) {
      throw new Error(`${provider} response did not contain message content.`);
    }
    const cleaned = apiKey.length >= 4 ? content.replaceAll(apiKey, "[REDACTED]") : content;
    return {
      ...base,
      mode: "llm",
      provider,
      model,
      llmNarrative: sanitizeBlock(cleaned).trim(),
    };
  }

  const baseUrl = validateLlmBaseUrl(options.baseUrl ?? DEFAULT_ANTHROPIC_BASE);
  const messagesUrl = baseUrl.endsWith("/v1") ? `${baseUrl}/messages` : `${baseUrl}/v1/messages`;
  const model = sanitizeInline(options.model ?? DEFAULT_ANTHROPIC_MODEL) || DEFAULT_ANTHROPIC_MODEL;
  const res = await fetchFn(messagesUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-api-key": apiKey,
      "anthropic-version": "2023-06-01",
    },
    body: JSON.stringify({
      model,
      max_tokens: 1024,
      system: SYSTEM_PROMPT,
      messages: [
        { role: "user", content: `Analyze this redacted PointSafe report JSON:\n\n${payload}` },
      ],
    }),
    signal,
  });
  if (!res.ok) {
    const errBody = await res.text().catch(() => "");
    throw new Error(`Anthropic request failed (HTTP ${res.status}): ${sanitizeHttpError(res.status, errBody, apiKey)}`);
  }
  const json = (await res.json()) as unknown;
  const textBlocks =
    isRecord(json) && Array.isArray(json["content"])
      ? json["content"]
          .filter((b): b is Record<string, unknown> => isRecord(b) && b["type"] === "text" && typeof b["text"] === "string")
          .map((b) => String(b["text"]))
      : [];
  const narrative = textBlocks.join("\n").trim();
  if (!narrative) {
    throw new Error("Anthropic response did not contain text content.");
  }
  return {
    ...base,
    mode: "llm",
    provider: "anthropic",
    model,
    llmNarrative: sanitizeBlock(narrative.replaceAll(apiKey, "[REDACTED]")).trim(),
  };
}

function mdText(value: unknown): string {
  return sanitizeInline(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\\/g, "\\\\")
    .replace(/([`*_{}\[\]()#+\-.!|])/g, "\\$1");
}

function mdCode(value: unknown): string {
  const text = sanitizeInline(value);
  const runs = text.match(/`+/g) ?? [];
  const longest = runs.reduce((max, run) => Math.max(max, run.length), 0);
  const fence = "`".repeat(Math.max(1, longest + 1));
  const pad = text.startsWith("`") || text.endsWith("`") || text === "" ? " " : "";
  return `${fence}${pad}${text}${pad}${fence}`;
}

export function renderExplainText(result: ExplainResult): string {
  const lines: string[] = [];
  const modeLabel = result.mode === "llm" ? `LLM (${result.provider ?? "unknown"} / ${result.model ?? "default"})` : "OFFLINE TRIAGE";
  lines.push(`PointSafe Explain — ${modeLabel} [${result.policyPassed ? "PASS" : "FAIL"}]`);
  lines.push(`Target Point : ${sanitizeInline(result.targetPointId)}`);
  if (result.baselinePointId) lines.push(`Baseline     : ${sanitizeInline(result.baselinePointId)}`);
  lines.push(`Risk Level   : ${result.riskLevel.toUpperCase()}`);
  lines.push(`Summary      : ${sanitizeInline(result.summary)}`);
  lines.push("");

  const s = result.exposureStats;
  lines.push(
    `Exposure     : ${s.totalFindings} finding(s), ${s.uniqueCredentials} unique group(s) (file=${s.diskFindings}, env=${s.liveEnvFindings}, cmdline=${s.liveCmdlineFindings}, mem=${s.liveMemFindings}, artifact=${s.artifactFindings})`,
  );
  lines.push(
    `Air-Gap      : egressBlocked=${result.airGapStatus.allEgressBlocked} dnsBlocked=${result.airGapStatus.dnsBlockedCount} dnsOpen=${result.airGapStatus.dnsOpenCount}`,
  );
  lines.push(
    `Cleanup      : allClean=${result.cleanupStatus.allClean} leakedMachines=${result.cleanupStatus.leakedMachines.length} leakedDisks=${result.cleanupStatus.leakedDisks.length}`,
  );
  lines.push("");

  if (result.remediations.length > 0) {
    lines.push(`Prioritized Remediations (${result.remediations.length}):`);
    for (const r of result.remediations) {
      lines.push(`  [${r.priority}] ${sanitizeInline(r.title)}`);
      lines.push(`      Why    : ${sanitizeInline(r.rationale)}`);
      if (r.affected.length > 0) lines.push(`      Where  : ${sanitizeInline(r.affected.join(", "))}`);
      lines.push(`      Action : ${sanitizeInline(r.action)}`);
      lines.push(`      Verify : ${sanitizeInline(r.verification)}`);
    }
    lines.push("");
  }

  if (result.llmNarrative) {
    lines.push("LLM Analysis (redacted input only):");
    for (const line of sanitizeBlock(result.llmNarrative).split("\n")) lines.push(`  ${line}`);
    lines.push("");
  }

  lines.push(`Note: ${sanitizeInline(result.disclaimer)}`);
  return lines.join("\n");
}

export function renderExplainMarkdown(result: ExplainResult): string {
  const modeLabel = result.mode === "llm" ? `llm (${result.provider ?? "unknown"} / ${result.model ?? "default"})` : "offline";
  const lines: string[] = [
    `# PointSafe Triage — ${result.policyPassed ? "PASS" : "FAIL"}`,
    "",
    `- **Target Point:** ${mdCode(result.targetPointId)}`,
  ];
  if (result.baselinePointId) lines.push(`- **Baseline Point:** ${mdCode(result.baselinePointId)}`);
  lines.push(
    `- **Risk Level:** **${mdText(result.riskLevel.toUpperCase())}**`,
    `- **Triage Mode:** ${mdCode(modeLabel)}`,
    `- **Summary:** ${mdText(result.summary)}`,
    "",
  );

  const s = result.exposureStats;
  lines.push(
    "## Exposure Breakdown",
    "",
    "| Total | Unique Groups | Disk | Live Env | Live Cmdline | Live Heap/RAM (`proc-mem`) | Artifacts |",
    "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    `| ${s.totalFindings} | ${s.uniqueCredentials} | ${s.diskFindings} | ${s.liveEnvFindings} | ${s.liveCmdlineFindings} | ${s.liveMemFindings} | ${s.artifactFindings} |`,
    "",
  );

  if (result.remediations.length > 0) {
    lines.push("## Prioritized Remediations", "");
    for (const r of result.remediations) {
      lines.push(`### [${r.priority}] ${mdText(r.title)}`, "");
      lines.push(`- **Why:** ${mdText(r.rationale)}`);
      if (r.affected.length > 0) {
        lines.push(`- **Affected:** ${r.affected.map(mdCode).join(", ")}`);
      }
      lines.push(`- **Action:** ${mdText(r.action)}`);
      lines.push(`- **Verify:** ${mdText(r.verification)}`, "");
    }
  }

  if (result.llmNarrative) {
    const safeNarrative = sanitizeBlock(result.llmNarrative).replaceAll("<", "&lt;").replaceAll(">", "&gt;");
    lines.push("## LLM Analysis (Redacted Input Only)", "", safeNarrative, "");
  }

  lines.push(`> **Assessment Scope:** ${mdText(result.disclaimer)}`);
  return lines.join("\n");
}

export function renderExplainJson(result: ExplainResult): string {
  return JSON.stringify(
    result,
    (key, value: unknown) => {
      if (typeof value !== "string") return value;
      if (key === "llmNarrative") return sanitizeBlock(value);
      return sanitizeInline(value);
    },
    2,
  );
}

export function formatExplain(result: ExplainResult, format: ExplainFormat): string {
  switch (format) {
    case "json":
      return renderExplainJson(result);
    case "markdown":
      return renderExplainMarkdown(result);
    case "text":
    default:
      return renderExplainText(result);
  }
}

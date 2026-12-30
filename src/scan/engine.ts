import type { CollectedState, RawSecretCandidate } from "../collector/types.js";
import type { Severity } from "../config.js";
import { fingerprintSecret, looksLikePlaceholder, maskSecret, shannonEntropy } from "./redact.js";
import { SECRET_RULES, SENSITIVE_ARTIFACT_PATTERNS } from "./rules.js";

export interface SecurityFinding {
  readonly id: string;
  readonly ruleId: string;
  readonly title: string;
  readonly severity: Severity;
  readonly source: "file" | "proc-environ" | "proc-cmdline" | "artifact";
  readonly location: string;
  readonly line?: number;
  readonly redactedPreview: string;
  readonly fingerprint: string;
  readonly description: string;
}

export interface PointScanResult {
  readonly pointId: string;
  readonly findings: readonly SecurityFinding[];
  readonly counts: Readonly<Record<Severity, number>>;
  readonly totalScannedCandidates: number;
}

export function scanPointState(
  state: CollectedState,
  candidates: readonly RawSecretCandidate[],
): PointScanResult {
  const findings: SecurityFinding[] = [];
  const seen = new Set<string>();

  const pushFinding = (f: Omit<SecurityFinding, "id">) => {
    const key = `${f.ruleId}|${f.source}|${f.location}|${f.fingerprint}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({
      id: `PSF-${String(findings.length + 1).padStart(3, "0")}`,
      ...f,
    });
  };

  // 1. Artifact checks (filenames inside the Point).
  for (const file of state.files) {
    for (const artifact of SENSITIVE_ARTIFACT_PATTERNS) {
      if (artifact.match(file.path)) {
        pushFinding({
          ruleId: artifact.id,
          title: artifact.title,
          severity: artifact.severity,
          source: "artifact",
          location: `file:${file.path}`,
          redactedPreview: `(file present, ${file.size} bytes, mode ${file.mode})`,
          fingerprint: fingerprintSecret(`${artifact.id}:${file.path}:${file.sha256}`),
          description: artifact.description,
        });
      }
    }
  }

  // 2. Content checks across disk files, live /proc/*/environ, and /proc/*/cmdline.
  // Run specific rules before generic `env-secret-assignment` to avoid duplicate alerts for the same token.
  const orderedRules = [
    ...SECRET_RULES.filter((r) => r.id !== "env-secret-assignment"),
    ...SECRET_RULES.filter((r) => r.id === "env-secret-assignment"),
  ];
  const matchedFingerprintsAtLoc = new Set<string>();

  for (const cand of candidates) {
    const lines = cand.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i]!;
      if (!lineText) continue;

      for (const rule of orderedRules) {
        const re = new RegExp(rule.pattern.source, rule.pattern.flags);
        let match: RegExpExecArray | null;
        while ((match = re.exec(lineText)) !== null) {
          const rawValue = match[rule.valueGroup ?? 0] ?? match[0] ?? "";
          if (!rawValue) continue;

          // Skip placeholder checks for structural markers like PEM headers.
          if (rule.id !== "private-key-pem") {
            if (looksLikePlaceholder(rawValue)) continue;
            if (rule.minEntropy !== undefined && shannonEntropy(rawValue) < rule.minEntropy) continue;
          }

          const fp = fingerprintSecret(rawValue);
          const locLineKey = `${cand.source}|${cand.location}|${i + 1}|${fp}`;
          if (rule.id === "env-secret-assignment" && matchedFingerprintsAtLoc.has(locLineKey)) {
            if (!re.global) break;
            continue;
          }
          matchedFingerprintsAtLoc.add(locLineKey);

          // Upgrade env/config finding severity if found specifically inside live /proc/*/environ.
          const severity: Severity =
            rule.id === "env-secret-assignment" && cand.source === "proc-environ" ? "high" : rule.severity;

          pushFinding({
            ruleId: rule.id,
            title: rule.title,
            severity,
            source: cand.source,
            location: cand.location,
            ...(cand.source === "file" ? { line: i + 1 } : {}),
            redactedPreview:
              rule.id === "private-key-pem" ? "-----BEGIN **** PRIVATE KEY-----" : maskSecret(rawValue),
            fingerprint: fp,
            description:
              cand.source === "proc-environ"
                ? `${rule.description} (live process memory/environ — missed by static image scanners)`
                : rule.description,
          });

          if (!re.global) break;
        }
      }
    }
  }

  const order: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => order[a.severity] - order[b.severity] || a.location.localeCompare(b.location));

  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;

  return {
    pointId: state.pointId,
    findings,
    counts,
    totalScannedCandidates: candidates.length,
  };
}

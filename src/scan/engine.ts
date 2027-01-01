import type { CollectedState, RawSecretCandidate } from "../collector/types.js";
import type { Severity } from "../config.js";
import {
  fingerprintSecret,
  isLikelyGenericSecret,
  looksLikePlaceholder,
  maskSecret,
  sanitizeInline,
  selectCapture,
  shannonEntropy,
} from "./redact.js";
import { SECRET_RULES, SENSITIVE_ARTIFACT_PATTERNS } from "./rules.js";

export interface SecurityFinding {
  readonly id: string;
  readonly ruleId: string;
  readonly title: string;
  readonly severity: Severity;
  readonly source: "file" | "proc-environ" | "proc-cmdline" | "proc-mem" | "artifact";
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
    const location = sanitizeInline(f.location);
    const redactedPreview =
      f.redactedPreview === "-----BEGIN **** PRIVATE KEY-----"
        ? f.redactedPreview
        : sanitizeInline(f.redactedPreview);
    const key = `${f.ruleId}|${f.source}|${location}|${f.line ?? ""}|${f.fingerprint}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({
      id: `PSF-${String(findings.length + 1).padStart(3, "0")}`,
      ...f,
      location,
      redactedPreview,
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
  // Compile each rule's regex once per scan (never per line), and run specific rules before
  // generic `env-secret-assignment` so one token at one line does not produce duplicate alerts.
  const orderedRules = [
    ...SECRET_RULES.filter((r) => r.id !== "env-secret-assignment"),
    ...SECRET_RULES.filter((r) => r.id === "env-secret-assignment"),
  ].map((rule) => ({
    rule,
    re: new RegExp(rule.pattern.source, rule.pattern.flags.includes("g") ? rule.pattern.flags : `${rule.pattern.flags}g`),
  }));
  const matchedAtLoc = new Set<string>();
  const procPidReported = new Set<string>();

  const extractPid = (location: string): string | undefined => /^proc:pid=(\d+)\(/.exec(location)?.[1];

  // Scan environ/cmdline/file before proc-mem so stack/heap copies of already-reported
  // env/cmdline secrets for the same PID do not create noisy duplicate alerts.
  const orderedCandidates = [
    ...candidates.filter((c) => c.source !== "proc-mem"),
    ...candidates.filter((c) => c.source === "proc-mem"),
  ];

  for (const cand of orderedCandidates) {
    const safeLocation = sanitizeInline(cand.location);
    const procPid = cand.source === "file" ? undefined : extractPid(safeLocation);
    const lines = cand.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i]!;
      if (!lineText) continue;

      for (const { rule, re } of orderedRules) {
        re.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = re.exec(lineText)) !== null) {
          if (match[0].length === 0) {
            re.lastIndex++;
            continue;
          }
          const rawValue = selectCapture(match, rule.valueGroup, rule.valueGroups).value;
          if (!rawValue) continue;

          // Skip placeholder checks for structural markers like PEM headers.
          if (rule.id !== "private-key-pem") {
            if (looksLikePlaceholder(rawValue)) continue;
            if (rule.minEntropy !== undefined && shannonEntropy(rawValue) < rule.minEntropy) continue;
          }

          const fp = fingerprintSecret(rawValue);
          const locLineKey = `${cand.source}|${safeLocation}|${i + 1}|${fp}`;
          if (rule.id === "env-secret-assignment" && matchedAtLoc.has(locLineKey)) continue;
          matchedAtLoc.add(locLineKey);

          if (procPid) {
            // Cross-rule same-PID dedup so heap copies of env/cmdline hits never double-report
            // even if a different rule matched the two copies.
            const pidKey = `${procPid}|${fp}`;
            if (cand.source === "proc-mem" && procPidReported.has(pidKey)) continue;
            procPidReported.add(pidKey);
          }

          // Upgrade env/config finding severity if found inside live /proc/*/environ or /proc/*/mem.
          const severity: Severity =
            rule.id === "env-secret-assignment" && (cand.source === "proc-environ" || cand.source === "proc-mem")
              ? "high"
              : rule.severity;

          const description =
            cand.source === "proc-environ"
              ? `${rule.description} (live process memory/environ — missed by static image scanners)`
              : cand.source === "proc-mem"
                ? `${rule.description} (live process heap/memory — invisible to disk and environ scanners)`
                : rule.description;

          pushFinding({
            ruleId: rule.id,
            title: rule.title,
            severity,
            source: cand.source,
            location: safeLocation,
            ...(cand.source === "file" ? { line: i + 1 } : {}),
            redactedPreview:
              rule.id === "private-key-pem" ? "-----BEGIN **** PRIVATE KEY-----" : maskSecret(rawValue),
            fingerprint: fp,
            description,
          });
        }
      }

      // 3. Deterministic multi-signal fallback for unknown-prefix API keys and opaque secrets
      // in high-signal contexts (env/config files, live /proc sources, or assignments).
      const highSignalSource =
        cand.source === "proc-environ" ||
        cand.source === "proc-cmdline" ||
        cand.source === "proc-mem" ||
        /(?:^|\/)(?:\.env(?:\.|$)|credentials|secrets?)(?:[^/]*)$/i.test(safeLocation);
      const hasAssignment = /[:=]\s*["']?[^\s"']{20,}/.test(lineText);
      if (highSignalSource || hasAssignment) {
        // Exclude `=` inside the token body (allow up to 2 trailing base64 `=` padding chars)
        // so `KEY=VALUE` is split cleanly and never fingerprinted as one combined string.
        const assignValRe = /(?:^|[\s{,;:=])["']?([A-Za-z0-9][A-Za-z0-9_./+@-]{17,253}={0,2})["']?(?=$|[\s},;'"])/g;
        let tokMatch: RegExpExecArray | null;
        while ((tokMatch = assignValRe.exec(lineText)) !== null) {
          const candidate = tokMatch[1]!;
          if (!candidate || candidate.includes("****")) continue;
          // Skip key names themselves (e.g. `SOME_LONG_PREFIX_KEY=...`).
          const afterIdx = tokMatch.index + tokMatch[0].length;
          const nextCh = lineText[afterIdx];
          if (nextCh === "=" || nextCh === ":") continue;
          if (!isLikelyGenericSecret(candidate)) continue;
          // Skip tokens that sit inside a normal non-secret URL or file path.
          if (candidate.includes("/") && !/[+=]/.test(candidate)) continue;
          // Ignore tokens already caught by a specific prefix or assignment rule on this line.
          const fp = fingerprintSecret(candidate);
          const locLineKey = `${cand.source}|${safeLocation}|${i + 1}|${fp}`;
          if (matchedAtLoc.has(locLineKey)) continue;
          matchedAtLoc.add(locLineKey);
          if (procPid) {
            const pidKey = `${procPid}|${fp}`;
            if (cand.source === "proc-mem" && procPidReported.has(pidKey)) continue;
            procPidReported.add(pidKey);
          }
          const severity: Severity =
            cand.source === "proc-environ" || cand.source === "proc-mem" ? "high" : "medium";
          pushFinding({
            ruleId: "unknown-key-token",
            title: "High-Entropy / Unknown-Prefix Key",
            severity,
            source: cand.source,
            location: safeLocation,
            ...(cand.source === "file" ? { line: i + 1 } : {}),
            redactedPreview: maskSecret(candidate),
            fingerprint: fp,
            description:
              "Opaque high-entropy token matching multi-signal secret heuristics (prefix-independent deterministic rule).",
          });
        }
      }
    }
  }

  const order: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort(
    (a, b) =>
      order[a.severity] - order[b.severity] ||
      a.location.localeCompare(b.location) ||
      (a.line ?? 0) - (b.line ?? 0),
  );

  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;

  return {
    pointId: sanitizeInline(state.pointId),
    findings,
    counts,
    totalScannedCandidates: candidates.length,
  };
}

import {
  buildOfflineExplain,
  buildRedactedLlmPayload,
  validateLlmBaseUrl,
  type ExplainProvider,
} from "../explain/engine.js";
import type { PointSafeReport } from "../report/model.js";
import { sanitizeBlock, sanitizeInline } from "../scan/redact.js";
import { runBoxdAgent, type BoxdHarness, type BoxdSpawnFn } from "./boxd.js";
import {
  VALID_TRIAGE_STATUSES,
  type AgentCitation,
  type AgentMessage,
  type AgentStore,
  type FindingTriageStatus,
  type StoredFindingRow,
} from "./store.js";

export type AgentProvider = ExplainProvider | "boxd-codex";

export interface AgentAskOptions {
  readonly question: string;
  readonly sessionId?: string;
  readonly report?: PointSafeReport;
  readonly reportId?: string;
  readonly llm?: boolean;
  readonly provider?: AgentProvider;
  readonly model?: string;
  readonly baseUrl?: string;
  readonly boxdMachine?: string;
  readonly boxdSession?: string;
  readonly boxdHarness?: BoxdHarness;
  readonly boxdSpawnImpl?: BoxdSpawnFn;
  readonly timeoutMs?: number;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly fetchImpl?: typeof fetch;
  readonly signal?: AbortSignal;
}

export interface AgentAnswer {
  readonly sessionId: string;
  readonly reportId?: string;
  readonly intent:
    | "summary"
    | "memory"
    | "remediation"
    | "finding"
    | "drift"
    | "airgap"
    | "history"
    | "triage-update"
    | "follow-up"
    | "general";
  readonly mode: "offline" | "llm";
  readonly provider?: "openai" | "anthropic" | "ollama" | "boxd-codex";
  readonly model?: string;
  readonly boxdSessionId?: string;
  readonly answer: string;
  readonly citations: readonly AgentCitation[];
  readonly turnCount: number;
}

function findingCitation(f: StoredFindingRow): AgentCitation {
  return {
    kind: "finding",
    id: f.id,
    label: `${f.id} (${f.severity} ${f.ruleId})`,
    fingerprint: f.fingerprint,
    location: f.location,
  };
}

function formatFindingLine(f: StoredFindingRow): string {
  const loc = f.line !== undefined ? `${f.location}:${f.line}` : f.location;
  const statusTag = f.status !== "open" ? ` [status=${f.status}${f.note ? `: ${f.note}` : ""}]` : "";
  return `- **${f.id}** [${f.severity.toUpperCase()}] \`${f.ruleId}\` (${f.source}) at \`${loc}\` — preview \`${f.redactedPreview}\`, sha256 \`${f.fingerprint}\`${statusTag}`;
}

function parseTriageCommand(
  question: string,
  findings: readonly StoredFindingRow[],
): { fingerprint: string; targetId: string; targetLabel: string; status: FindingTriageStatus; note: string } | undefined {
  const m = /^(?:mark|set|tag)\s+([A-Za-z0-9_-]{3,64})\s+(?:as\s+)?(open|rotating|accepted|resolved)(?:\s+(?:note[:=]\s*)?(.+))?$/i.exec(
    question.trim(),
  );
  if (!m) return undefined;
  const rawTarget = m[1]!;
  const status = m[2]!.toLowerCase() as FindingTriageStatus;
  if (!VALID_TRIAGE_STATUSES.has(status)) return undefined;
  const note = (m[3] ?? "").trim();

  const byId = findings.find((f) => f.id.toLowerCase() === rawTarget.toLowerCase());
  if (byId) {
    return { fingerprint: byId.fingerprint, targetId: byId.id, targetLabel: `${byId.id} (${byId.fingerprint})`, status, note };
  }
  const byFp = findings.find((f) => f.fingerprint.toLowerCase() === rawTarget.toLowerCase());
  if (byFp) {
    return { fingerprint: byFp.fingerprint, targetId: byFp.id, targetLabel: `${byFp.id} (${byFp.fingerprint})`, status, note };
  }
  if (/^[0-9a-f]{8,64}$/i.test(rawTarget)) {
    const fp = rawTarget.toLowerCase();
    return { fingerprint: fp, targetId: fp, targetLabel: fp, status, note };
  }
  return undefined;
}

function lastReferencedFindings(history: readonly AgentMessage[], findings: readonly StoredFindingRow[]): StoredFindingRow[] {
  for (let i = history.length - 1; i >= 0; i--) {
    const msg = history[i]!;
    if (msg.role !== "assistant" || msg.citations.length === 0) continue;
    const matched: StoredFindingRow[] = [];
    for (const c of msg.citations) {
      if (c.kind !== "finding") continue;
      const found = findings.find((f) => f.id === c.id || (c.fingerprint && f.fingerprint === c.fingerprint));
      if (found && !matched.some((m) => m.id === found.id)) matched.push(found);
    }
    if (matched.length > 0) return matched;
  }
  return [];
}

function answerOffline(
  store: AgentStore,
  question: string,
  reportId: string | undefined,
  report: PointSafeReport | undefined,
  history: readonly AgentMessage[],
): { intent: AgentAnswer["intent"]; answer: string; citations: AgentCitation[] } {
  const q = question.trim();
  const ql = q.toLowerCase();
  const findings = reportId ? store.getReportFindings(reportId) : [];

  // 1. Explicit persistent triage action ("mark PSF-009 as rotating note: ticket-123").
  const triageCmd = parseTriageCommand(q, findings);
  if (triageCmd) {
    const saved = store.setFindingStatus(triageCmd.fingerprint, triageCmd.status, triageCmd.note);
    return {
      intent: "triage-update",
      answer: `Updated persistent triage status for \`${triageCmd.targetLabel}\` to **${saved.status}**${saved.note ? ` (note: ${saved.note})` : ""}. Future scans and explanations in this SQLite store will remember it.`,
      citations: [{ kind: "finding", id: triageCmd.targetId, label: `status=${saved.status}`, fingerprint: saved.fingerprint }],
    };
  }

  // If no report is stored yet, answer cleanly without crashing.
  if (!report || !reportId) {
    const stored = store.listReports(10);
    return {
      intent: "general",
      answer:
        stored.length === 0
          ? "No reports are stored in the SQLite agent DB yet. Ingest one with `pointsafe agent ingest <report.json>` or pass `--report <report.json>`."
          : `Stored reports (${stored.length}):\n${stored.map((r) => `- \`${r.id}\`: ${r.summary}`).join("\n")}\n\nAsk with \`--report <id|path>\` to inspect a specific report.`,
      citations: stored.slice(0, 5).map((r) => ({ kind: "report", id: r.id, label: r.summary })),
    };
  }

  const explain = buildOfflineExplain(report);
  const comparison = store.compareWithPreviousReport(reportId);

  // 2. Pronoun follow-up resolution ("how do I fix it", "where is that", "show its history").
  const isFollowUp = /\b(it|that|this|them|those)\b/i.test(q) && /\b(fix|rotate|where|why|history|status|explain|more|detail|check)\b/i.test(q);
  if (isFollowUp) {
    const prevRefs = lastReferencedFindings(history, findings);
    if (prevRefs.length > 0) {
      const f = prevRefs[0]!;
      const fHist = store.findHistoryByFingerprint(f.fingerprint);
      const fix = explain.remediations.find((r) => r.affected.some((a) => a.includes(f.location) || a.includes(f.fingerprint)));
      const lines = [
        `Following up on **${f.id}** (\`${f.ruleId}\`, sha256 \`${f.fingerprint}\`):`,
        formatFindingLine(f),
        `- **Seen across reports:** ${fHist.length} occurrence(s) in SQLite (${[...new Set(fHist.map((h) => h.reportId))].join(", ")})`,
      ];
      if (fix) {
        lines.push(`- **Priority:** ${fix.priority} — ${fix.title}`);
        lines.push(`- **Action:** ${fix.action}`);
        lines.push(`- **Verify:** ${fix.verification}`);
      }
      return { intent: "follow-up", answer: lines.join("\n"), citations: prevRefs.slice(0, 5).map(findingCitation) };
    }
  }

  // 3. Direct lookup by PSF id, 8-16 hex fingerprint, or specific rule/location token.
  const idMatch = /\b(PSF-\d{3,})\b/i.exec(q);
  const fpMatch = /\b([0-9a-f]{8,16})\b/i.exec(q);
  const directMatches = findings.filter((f) => {
    if (idMatch && f.id.toLowerCase() === idMatch[1]!.toLowerCase()) return true;
    if (fpMatch && f.fingerprint.toLowerCase().startsWith(fpMatch[1]!.toLowerCase())) return true;
    return false;
  });
  if (directMatches.length > 0) {
    const lines = [`Matched ${directMatches.length} finding(s) in \`${reportId}\`:`];
    for (const f of directMatches.slice(0, 10)) {
      const hist = store.findHistoryByFingerprint(f.fingerprint);
      lines.push(formatFindingLine(f));
      lines.push(`  - Cross-scan history: seen in ${new Set(hist.map((h) => h.reportId)).size} stored report(s).`);
    }
    return { intent: "finding", answer: lines.join("\n"), citations: directMatches.slice(0, 10).map(findingCitation) };
  }

  // 4. Cross-scan history / comparison / regression intent.
  if (/\b(history|previous|compare|trend|recurring|resolved|earlier|last scan|regression)\b/i.test(ql)) {
    const reports = store.listReports(10);
    if (!comparison) {
      return {
        intent: "history",
        answer: `Only **${reports.length}** report(s) stored in SQLite right now (\`${reportId}\`). Ingest another scan to compare new, recurring, and resolved credential fingerprints over time.`,
        citations: [{ kind: "report", id: reportId, label: `${report.targetPointId} (${findings.length} findings)` }],
      };
    }
    const lines = [
      `Comparing \`${comparison.currentReportId}\` against previous report \`${comparison.previousReportId}\`:`,
      `- **New fingerprints:** ${comparison.newFingerprints.length}${comparison.newFingerprints.length ? ` (${comparison.newFingerprints.slice(0, 8).join(", ")})` : ""}`,
      `- **Recurring fingerprints:** ${comparison.recurringFingerprints.length}`,
      `- **Resolved fingerprints:** ${comparison.resolvedFingerprints.length}${comparison.resolvedFingerprints.length ? ` (${comparison.resolvedFingerprints.slice(0, 8).join(", ")})` : ""}`,
    ];
    if (comparison.notInspectedLiveFingerprints.length > 0) {
      lines.push(
        `- **Not inspected in \`--offline-disk\` mode (NOT confirmed resolved):** ${comparison.notInspectedLiveFingerprints.length} (${comparison.notInspectedLiveFingerprints.slice(0, 8).join(", ")})`,
      );
    }
    return {
      intent: "history",
      answer: lines.join("\n"),
      citations: [
        { kind: "report", id: comparison.currentReportId, label: "current report" },
        { kind: "report", id: comparison.previousReportId, label: "previous report" },
      ],
    };
  }

  // 5. Live memory / proc-mem / environ intent.
  if (/\b(ram|heap|memory|mem|proc-mem|proc-environ|environ|runtime|awk|static scanner)\b/i.test(ql)) {
    const liveFindings = findings.filter(
      (f) => f.source === "proc-mem" || f.source === "proc-environ" || f.source === "proc-cmdline",
    );
    if (liveFindings.length === 0) {
      return {
        intent: "memory",
        answer: `No live \`proc-environ\`, \`proc-cmdline\`, or \`proc-mem\` findings were recorded in \`${reportId}\`. (Note: \`--offline-disk\` mode skips live \`/proc\` because the untrusted Point is never booted; pass \`--include-proc-mem\` in live-clone mode to inspect heap/stack/anonymous memory.)`,
        citations: [{ kind: "report", id: reportId, label: "no live proc hits" }],
      };
    }
    const memCount = liveFindings.filter((f) => f.source === "proc-mem").length;
    const lines = [
      `Found **${liveFindings.length} live runtime finding(s)** (${memCount} heap/RAM-only \`proc-mem\`) invisible to static disk-only scanners:`,
      ...liveFindings.slice(0, 12).map(formatFindingLine),
      "",
      "Rotate these credentials at their issuer and restart owning processes without baking them into env/argv/memory before capturing a clean Point.",
    ];
    return { intent: "memory", answer: lines.join("\n"), citations: liveFindings.slice(0, 12).map(findingCitation) };
  }

  // 6. Remediation / fix plan intent.
  if (/\b(?:fix(?:es|ed|ing)?|remediat\w*|rotat\w*|solve\w*|patch\w*|mitigat\w*|action\w*|todo|p0|p1|priorit\w*|should i do)\b/i.test(ql)) {
    const activeStatuses = new Map(store.listFindingStatuses().map((s) => [s.fingerprint, s]));
    const lines = [
      `Prioritized remediation plan for \`${report.targetPointId}\` (**${explain.remediations.length}** items):`,
      ...explain.remediations.slice(0, 12).map((r) => {
        const matchedFp = r.affected
          .map((a) => findings.find((f) => a.includes(f.location))?.fingerprint)
          .find((fp) => fp && activeStatuses.has(fp));
        const st = matchedFp ? activeStatuses.get(matchedFp) : undefined;
        const stNote = st && st.status !== "open" ? ` **[saved status: ${st.status}]**` : "";
        return `- **[${r.priority}]** ${r.title}${stNote}\n  - Action: ${r.action}\n  - Verify: ${r.verification}`;
      }),
    ];
    return {
      intent: "remediation",
      answer: lines.join("\n"),
      citations: findings.slice(0, 8).map(findingCitation),
    };
  }

  // 7. Air-gap / isolation / cleanup intent.
  if (/\b(air-?gap|egress|network|isolat|dns|cleanup|leftover|leak|disk|machine)\b/i.test(ql)) {
    const distinctNets = new Set(report.timings.map((t) => t.airGap.networkId).filter(Boolean)).size;
    const lines = [
      `Air-gap & cleanup telemetry for \`${report.targetPointId}\`:`,
      `- **Distinct per-clone networks:** ${distinctNets}`,
      ...report.timings.map(
        (t) =>
          `- **${t.role}** (\`${t.pointId}\`): boot=${t.bootMs}ms, collect=${t.collectMs}ms, \`egress=${t.airGap.egressConfiguredFalse ? "false" : "CHECK"}\`, \`dnsBlocked=${t.airGap.dnsBlocked ?? "unknown"}\`, \`outboundBlocked=${t.airGap.outboundBlocked ?? "unknown"}\`, \`machineRemoved=${t.cleanup.machineRemoved}\`, \`disksRemoved=${t.cleanup.disksRemoved}\`, \`disksLeft=${t.cleanup.disksLeft.length}\``,
      ),
      `- **Overall cleanup:** ${explain.cleanupStatus.allClean ? "ALL CLEAN (0 leftovers)" : "LEFTOVERS DETECTED"}`,
    ];
    return {
      intent: "airgap",
      answer: lines.join("\n"),
      citations: [
        { kind: "airgap", id: reportId, label: `${distinctNets} isolated network(s)` },
        { kind: "cleanup", id: reportId, label: explain.cleanupStatus.allClean ? "clean" : "leftovers" },
      ],
    };
  }

  // 8. Drift / diff intent.
  if (/\b(diff|drift|port|suid|cron|package|process|hosts|mode|666|changed|added|removed)\b/i.test(ql)) {
    const d = report.diff;
    if (!d) {
      return {
        intent: "drift",
        answer: `Report \`${reportId}\` has no PointDiff section (mode=\`${report.mode}\`). Run \`pointsafe inspect <target> --baseline <base>\` or \`pointsafe diff\` to capture state drift.`,
        citations: [{ kind: "report", id: reportId, label: "scan-only report" }],
      };
    }
    const modeChanged = d.files.modified.filter((m) => m.beforeMode !== m.afterMode);
    const lines = [
      `PointDiff drift summary (**${d.summary.totalChanges}** total changes, risky=${d.summary.hasRiskyDrift}):`,
      `- **Files:** +${d.files.added.length} / -${d.files.removed.length} / ~${d.files.modified.length}`,
      `- **Packages:** +${d.packages.added.length} / -${d.packages.removed.length} / upgraded ${d.packages.upgraded.length}`,
      `- **Processes:** +${d.processes.added.length} / -${d.processes.removed.length}`,
      `- **Listening ports added:** ${d.listeningPorts.added.map((p) => `${p.protocol} ${p.address}:${p.port}`).join(", ") || "none"}`,
      `- **SUID/SGID added:** ${d.suid.added.join(", ") || "none"}`,
      `- **Cron added:** ${d.cron.added.join(", ") || "none"}`,
      `- **Permission changes:** ${modeChanged.map((m) => `${m.path} (${m.beforeMode}->${m.afterMode})`).join(", ") || "none"}`,
      `- **SSH authorized_keys delta:** ${d.authorizedKeysDelta}`,
    ];
    return {
      intent: "drift",
      answer: lines.join("\n"),
      citations: [{ kind: "drift", id: reportId, label: `${d.summary.totalChanges} drift changes` }],
    };
  }

  // 9. Keyword search against stored findings in SQLite (e.g. "id_rsa_v2", "acme", "spring", "github").
  const tokens = ql
    .split(/[^a-z0-9_.-]+/)
    .filter((t) => t.length >= 3 && !["the", "and", "for", "what", "show", "list", "are", "this", "that", "from", "with", "about", "tell", "report", "findings", "keys", "key", "secrets", "secret", "all", "any", "did", "find", "have", "has", "can", "you"].includes(t));
  if (tokens.length > 0 && !/\b(summary|summarize|explain|overview|risk|status|hello|hi|help)\b/i.test(ql)) {
    const hits = new Map<string, StoredFindingRow>();
    for (const tok of tokens) {
      for (const f of store.searchFindings(tok, reportId, 20)) hits.set(f.id, f);
    }
    if (hits.size > 0) {
      const list = [...hits.values()];
      return {
        intent: "finding",
        answer: `Found **${list.length}** matching finding(s) in \`${reportId}\`:\n${list.slice(0, 12).map(formatFindingLine).join("\n")}`,
        citations: list.slice(0, 12).map(findingCitation),
      };
    }
  }

  // 10. Default grounded summary/explanation (includes cross-scan memory if available).
  const s = explain.exposureStats;
  const lines = [
    `**PointSafe Agent Summary** — \`${report.targetPointId}\` (${report.policyPassed ? "PASS" : "FAIL"}, risk **${explain.riskLevel.toUpperCase()}**)`,
    `- **Report ID:** \`${reportId}\` · **Wall:** ${report.totalWallMs} ms · **Findings:** ${s.totalFindings} (${s.uniqueCredentials} unique groups: ${s.critical} critical, ${s.high} high, ${s.medium} medium, ${s.low} low)`,
    `- **Live runtime exposure:** ${s.liveEnvFindings} \`proc-environ\`, ${s.liveCmdlineFindings} \`proc-cmdline\`, ${s.liveMemFindings} heap/RAM-only \`proc-mem\``,
    `- **Drift:** ${report.diff?.summary.totalChanges ?? 0} changes${report.diff?.summary.hasRiskyDrift ? ` (${report.diff.summary.reasons.join(", ")})` : ""}`,
    `- **Air-gap & cleanup:** egressBlocked=${explain.airGapStatus.allEgressBlocked}, allClean=${explain.cleanupStatus.allClean}`,
  ];
  if (comparison) {
    const skippedSuffix =
      comparison.notInspectedLiveFingerprints.length > 0
        ? `, ${comparison.notInspectedLiveFingerprints.length} live-only not inspected (--offline-disk)`
        : "";
    lines.push(
      `- **Persistent DB delta vs \`${comparison.previousReportId}\`:** +${comparison.newFingerprints.length} new, ${comparison.recurringFingerprints.length} recurring, ${comparison.resolvedFingerprints.length} resolved${skippedSuffix}`,
    );
  }
  const top = findings.slice(0, 5);
  if (top.length > 0) {
    lines.push("", "**Top findings:**", ...top.map(formatFindingLine));
    const remainingHigh = findings
      .slice(5)
      .filter((f) => f.severity === "critical" || f.severity === "high" || f.source === "proc-mem");
    if (remainingHigh.length > 0) {
      lines.push(
        `- _Additional critical/high/RAM findings not expanded above:_ ${remainingHigh.slice(0, 12).map((f) => `${f.id} (${f.source})`).join(", ")}`,
      );
    }
  }
  lines.push(
    "",
    "_Ask follow-ups like: `which secrets were in RAM?`, `how do I fix it?`, `compare with previous scan`, `show drift`, or `mark PSF-001 as rotating note: ticket-42`._",
  );
  return {
    intent: "summary",
    answer: lines.join("\n"),
    citations: [
      { kind: "report", id: reportId, label: `${report.targetPointId} summary` },
      ...top.map(findingCitation),
    ],
  };
}

async function callAgentLlm(
  question: string,
  report: PointSafeReport,
  history: readonly AgentMessage[],
  offlineDraft: string,
  options: AgentAskOptions,
): Promise<{ provider: "openai" | "anthropic" | "ollama" | "boxd-codex"; model: string; boxdSessionId?: string; text: string }> {
  const env = options.env ?? process.env;
  const fetchFn = options.fetchImpl ?? fetch;
  const requested = options.provider ?? "auto";
  const recentTurns = history
    .slice(-6)
    .map((m) => `${m.role.toUpperCase()}: ${sanitizeBlock(m.content).slice(0, 600)}`)
    .join("\n");

  if (requested === "boxd-codex") {
    const machine = options.boxdMachine?.trim() || env["BOXD_MACHINE"]?.trim() || "";
    if (!machine) {
      throw new Error("Agent LLM mode (--provider boxd-codex) requires --boxd-machine <name> or BOXD_MACHINE.");
    }
    const session = options.boxdSession?.trim() || env["BOXD_SESSION"]?.trim() || undefined;
    const prompt = [
      recentTurns ? `Recent conversation:\n${recentTurns}\n` : "",
      `Target: ${sanitizeInline(report.targetPointId)} (risk=${report.riskLevel}, policyPassed=${report.policyPassed})\n`,
      `Deterministic draft:\n${offlineDraft}\n`,
      `User question: ${sanitizeInline(question)}`,
    ].join("\n");
    const boxdOut = await runBoxdAgent({
      machine,
      harness: options.boxdHarness ?? "codex",
      ...(session ? { session } : {}),
      ...(options.model ? { model: options.model } : {}),
      prompt,
      timeoutMs: options.timeoutMs ?? 90_000,
      maxSteps: 1,
      ...(options.signal ? { signal: options.signal } : {}),
      ...(options.boxdSpawnImpl ? { spawnImpl: options.boxdSpawnImpl } : {}),
    });
    return {
      provider: "boxd-codex",
      model: boxdOut.model,
      ...(boxdOut.sessionId ? { boxdSessionId: boxdOut.sessionId } : {}),
      text: boxdOut.text,
    };
  }

  let provider: "openai" | "anthropic" | "ollama";
  let apiKey = "";
  if (requested === "ollama") {
    provider = "ollama";
    apiKey = env["OLLAMA_API_KEY"]?.trim() ?? "";
  } else if (requested === "openai") {
    apiKey = env["OPENAI_API_KEY"]?.trim() ?? "";
    if (!apiKey) throw new Error("Agent LLM mode (--provider openai) requires OPENAI_API_KEY.");
    provider = "openai";
  } else if (requested === "anthropic") {
    apiKey = env["ANTHROPIC_API_KEY"]?.trim() ?? "";
    if (!apiKey) throw new Error("Agent LLM mode (--provider anthropic) requires ANTHROPIC_API_KEY.");
    provider = "anthropic";
  } else if (env["OPENAI_API_KEY"]?.trim()) {
    provider = "openai";
    apiKey = env["OPENAI_API_KEY"]!.trim();
  } else if (env["ANTHROPIC_API_KEY"]?.trim()) {
    provider = "anthropic";
    apiKey = env["ANTHROPIC_API_KEY"]!.trim();
  } else {
    throw new Error("Agent LLM mode requires OPENAI_API_KEY, ANTHROPIC_API_KEY, or --provider ollama.");
  }

  const timeoutMs = Math.max(1000, Math.min(120_000, options.timeoutMs ?? (provider === "ollama" ? 60_000 : 30_000)));
  const signal = options.signal ? AbortSignal.any([options.signal, AbortSignal.timeout(timeoutMs)]) : AbortSignal.timeout(timeoutMs);
  const redactedContext =
    provider === "ollama"
      ? `Target: ${sanitizeInline(report.targetPointId)} (risk=${report.riskLevel}, policyPassed=${report.policyPassed})`
      : `Redacted report JSON:\n${buildRedactedLlmPayload(report)}`;

  const systemPrompt = [
    "You are PointSafe's persistent security triage agent. Answer strictly from the provided redacted context, conversation history, and deterministic offline draft.",
    "Never invent findings, never claim a passing scan guarantees complete security, and never ask for raw secrets.",
  ].join(" ");
  const userPrompt = [
    recentTurns ? `Recent conversation:\n${recentTurns}\n` : "",
    `${redactedContext}\n`,
    `Deterministic draft:\n${offlineDraft}\n`,
    `User question: ${sanitizeInline(question)}`,
  ].join("\n");

  if (provider === "openai" || provider === "ollama") {
    const defaultBase = provider === "ollama" ? "http://127.0.0.1:11434/v1" : "https://api.openai.com/v1";
    const defaultModel = provider === "ollama" ? "llama3.2" : "gpt-4o-mini";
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
        max_tokens: provider === "ollama" ? 384 : 1024,
        messages: [
          { role: "system", content: systemPrompt },
          { role: "user", content: userPrompt },
        ],
      }),
      signal,
    });
    if (!res.ok) {
      throw new Error(`${provider} request failed (HTTP ${res.status})`);
    }
    const json = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
    const text = json.choices?.[0]?.message?.content?.trim() ?? "";
    if (!text) throw new Error(`${provider} returned empty response content.`);
    const scrubbed = apiKey.length >= 4 ? text.replaceAll(apiKey, "[REDACTED]") : text;
    return { provider, model, text: sanitizeBlock(scrubbed).trim() };
  }

  const baseUrl = validateLlmBaseUrl(options.baseUrl ?? "https://api.anthropic.com");
  const url = baseUrl.endsWith("/v1") ? `${baseUrl}/messages` : `${baseUrl}/v1/messages`;
  const model = sanitizeInline(options.model ?? "claude-sonnet-4-20250514") || "claude-sonnet-4-20250514";
  const res = await fetchFn(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-api-key": apiKey,
      "anthropic-version": "2023-06-01",
    },
    body: JSON.stringify({
      model,
      max_tokens: 1024,
      system: systemPrompt,
      messages: [{ role: "user", content: userPrompt }],
    }),
    signal,
  });
  if (!res.ok) throw new Error(`anthropic request failed (HTTP ${res.status})`);
  const json = (await res.json()) as { content?: Array<{ type?: string; text?: string }> };
  const text = (json.content ?? [])
    .filter((b) => b.type === "text" && typeof b.text === "string")
    .map((b) => String(b.text))
    .join("\n")
    .trim();
  if (!text) throw new Error("anthropic returned empty response content.");
  const scrubbed = apiKey.length >= 4 ? text.replaceAll(apiKey, "[REDACTED]") : text;
  return { provider: "anthropic", model, text: sanitizeBlock(scrubbed).trim() };
}

/**
 * Persistent, contextual PointSafe report agent backed by SQLite (`AgentStore`).
 * Stores every redacted report, cross-scan fingerprint history, persistent triage status,
 * and multi-turn conversation message. Offline deterministic mode is always the default.
 */
export async function askReportAgent(store: AgentStore, options: AgentAskOptions): Promise<AgentAnswer> {
  const question = sanitizeInline(options.question);
  if (!question) throw new Error("Agent question must be non-empty.");

  let reportId: string | undefined;
  let report: PointSafeReport | undefined;
  if (options.report) {
    const ingested = store.ingestReport(options.report);
    reportId = ingested.summary.id;
    report = ingested.report;
  } else if (options.reportId) {
    const loaded = store.getReport(options.reportId);
    if (!loaded) throw new Error(`Report "${sanitizeInline(options.reportId)}" not found in agent SQLite DB.`);
    reportId = loaded.summary.id;
    report = loaded.report;
  } else {
    const existingSession = options.sessionId ? store.getSession(options.sessionId) : undefined;
    if (existingSession?.reportId) {
      const loaded = store.getReport(existingSession.reportId);
      if (loaded) {
        reportId = loaded.summary.id;
        report = loaded.report;
      }
    }
    if (!report) {
      const latest = store.listReports(1)[0];
      if (latest) {
        const loaded = store.getReport(latest.id);
        if (loaded) {
          reportId = loaded.summary.id;
          report = loaded.report;
        }
      }
    }
  }

  const session = store.createSession({
    ...(options.sessionId ? { id: options.sessionId } : {}),
    ...(reportId ? { reportId } : {}),
    title: report ? `Triage ${report.targetPointId}` : "PointSafe Agent Session",
  });
  if (reportId && (options.report || options.reportId) && session.reportId !== reportId) {
    store.setSessionReport(session.id, reportId);
  }
  const history = store.getSessionMessages(session.id, 30);

  store.appendMessage({ sessionId: session.id, role: "user", content: question, mode: "offline" });
  const offline = answerOffline(store, question, reportId, report, history);

  let mode: "offline" | "llm" = "offline";
  let provider: AgentAnswer["provider"];
  let model: string | undefined;
  let boxdSessionId: string | undefined;
  let finalAnswer = offline.answer;

  if (options.llm && report && offline.intent !== "triage-update") {
    const llmOut = await callAgentLlm(question, report, history, offline.answer, options);
    mode = "llm";
    provider = llmOut.provider;
    model = llmOut.model;
    boxdSessionId = llmOut.boxdSessionId;
    finalAnswer = llmOut.text;
  }

  store.appendMessage({
    sessionId: session.id,
    role: "assistant",
    content: finalAnswer,
    citations: offline.citations,
    mode,
  });

  const turnCount = store.getSessionMessages(session.id, 500).length;
  return {
    sessionId: session.id,
    ...(reportId ? { reportId } : {}),
    intent: offline.intent,
    mode,
    ...(provider ? { provider } : {}),
    ...(model ? { model } : {}),
    ...(boxdSessionId ? { boxdSessionId } : {}),
    answer: finalAnswer,
    citations: offline.citations,
    turnCount,
  };
}

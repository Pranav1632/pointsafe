import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { askReportAgent } from "../src/agent/assistant.js";
import { AgentStore } from "../src/agent/store.js";
import { resolveReportPath } from "../src/explain/engine.js";
import type { PointSafeReport } from "../src/report/model.js";

function sampleReport(overrides: {
  targetPointId?: string;
  baselinePointId?: string;
  extraFinding?: boolean;
  includeMem?: boolean;
  dropSsh?: boolean;
  rawInject?: string;
} = {}): PointSafeReport {
  const findings = [
    ...(overrides.dropSsh
      ? []
      : [
          {
            id: "PSF-001",
            ruleId: "ssh-private-key-file",
            title: "SSH Private Key File",
            severity: "critical" as const,
            source: "artifact" as const,
            location: "file:/root/.ssh/id_rsa_v2",
            redactedPreview: "(file present, 411 bytes, mode 600)",
            fingerprint: "1111222233334444",
            description: "Renamed SSH private key.",
          },
        ]),
    ...(overrides.includeMem === false
      ? []
      : [
          {
            id: "PSF-002",
            ruleId: "env-secret-assignment",
            title: "Sensitive Environment/Config Assignment",
            severity: "high" as const,
            source: "proc-mem" as const,
            location: "proc:pid=13(awk)/mem:anon",
            redactedPreview: "Live****...8wT5",
            fingerprint: "84f7c695c4db4f86",
            description: "Heap/RAM-only credential.",
          },
        ]),
    ...(overrides.extraFinding
      ? [
          {
            id: "PSF-003",
            ruleId: "unknown-key-token",
            title: "High-Entropy / Unknown-Prefix Key",
            severity: "medium" as const,
            source: "file" as const,
            location: "file:/app/.env",
            line: 3,
            redactedPreview: "acme****...1zA3",
            fingerprint: "83dbdf905c5a6f95",
            description: overrides.rawInject ?? "Unknown vendor prefix.",
          },
        ]
      : []),
  ];
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;
  return {
    schemaVersion: "1.0",
    tool: "pointsafe",
    toolVersion: "0.1.0",
    generatedAt: "2027-01-01T15:00:00.000Z",
    disclaimer: "PointSafe disclaimer.",
    mode: "inspect",
    targetPointId: overrides.targetPointId ?? "pnt_target_1",
    baselinePointId: overrides.baselinePointId ?? "pnt_base_1",
    riskLevel: counts.critical > 0 ? "critical" : counts.high > 0 ? "high" : "medium",
    policyPassed: false,
    policyFailures: ["High/critical findings detected"],
    timings: [
      {
        pointId: overrides.baselinePointId ?? "pnt_base_1",
        role: "baseline",
        bootMs: 160,
        collectMs: 2500,
        airGap: { egressConfiguredFalse: true, networkId: "net_base_1", dnsBlocked: true, outboundBlocked: true },
        cleanup: { machineRemoved: true, disksRemoved: 1, disksLeft: [] },
      },
      {
        pointId: overrides.targetPointId ?? "pnt_target_1",
        role: "target",
        bootMs: 170,
        collectMs: 2900,
        airGap: { egressConfiguredFalse: true, networkId: "net_tgt_1", dnsBlocked: true, outboundBlocked: true },
        cleanup: { machineRemoved: true, disksRemoved: 1, disksLeft: [] },
      },
    ],
    totalWallMs: 3200,
    warnings: [],
    scan: { pointId: overrides.targetPointId ?? "pnt_target_1", findings, counts, totalScannedCandidates: 42 },
    diff: {
      baselinePointId: overrides.baselinePointId ?? "pnt_base_1",
      targetPointId: overrides.targetPointId ?? "pnt_target_1",
      osChanged: false,
      kernelChanged: false,
      files: {
        added: [],
        removed: [],
        modified: [
          {
            path: "/etc/hosts",
            beforeSha256: "aaa",
            afterSha256: "bbb",
            beforeSize: 65,
            afterSize: 65,
            beforeMode: "644",
            afterMode: "666",
          },
        ],
      },
      packages: { added: [], removed: [], upgraded: [] },
      processes: { added: [], removed: [] },
      listeningPorts: { added: [{ protocol: "tcp6", address: "::", port: 9099 }], removed: [] },
      suid: { added: ["/usr/local/bin/ps-rogue"], removed: [] },
      cron: { added: ["/etc/cron.d/demo"], removed: [] },
      authorizedKeysDelta: 0,
      envKeys: { added: ["RUNTIME_API_KEY"], removed: [] },
      summary: { totalChanges: 5, hasRiskyDrift: true, reasons: ["1 new listening port(s)"] },
    },
  };
}

describe("Persistent SQLite AgentStore", () => {
  it("initializes schema version 1 in WAL mode on disk and persists across close/reopen", () => {
    const dir = mkdtempSync(join(tmpdir(), "ps-agent-"));
    const dbPath = join(dir, "agent.db");
    try {
      const store1 = new AgentStore(dbPath);
      assert.equal(store1.getSchemaVersion(), 1);
      const ing = store1.ingestReport(sampleReport());
      assert.equal(ing.inserted, true);
      const dup = store1.ingestReport(sampleReport());
      assert.equal(dup.inserted, false, "identical report hash must be idempotent");
      assert.equal(dup.summary.id, ing.summary.id);
      store1.setFindingStatus("84f7c695c4db4f86", "rotating", "ticket-SEC-99");
      const ses = store1.createSession({ id: "ses_persist", reportId: ing.summary.id, title: "Incident #99" });
      store1.appendMessage({ sessionId: ses.id, role: "user", content: "What happened?" });
      store1.appendMessage({ sessionId: ses.id, role: "assistant", content: "Summary stored." });
      store1.close();

      const store2 = new AgentStore(dbPath);
      assert.equal(store2.listReports().length, 1);
      assert.equal(store2.getFindingStatus("84f7c695c4db4f86")?.status, "rotating");
      assert.equal(store2.getFindingStatus("84f7c695c4db4f86")?.note, "ticket-SEC-99");
      assert.equal(store2.getSessionMessages("ses_persist").length, 2);
      assert.equal(store2.deleteSession("ses_persist"), true);
      assert.equal(store2.getSessionMessages("ses_persist").length, 0);
      store2.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("scrubs raw injected secrets and strips textPreview before writing to SQLite", () => {
    const store = new AgentStore(":memory:");
    const canary = "ghp_SQLITECANARY7x9K2mP4qR6sT8uV0wY";
    const crafted = sampleReport({ extraFinding: true, rawInject: `leaked ${canary}` }) as unknown as Record<string, unknown>;
    (crafted["diff"] as Record<string, unknown>)["files"] = {
      added: [{ path: "/app/.env", size: 10, mode: "644", sha256: "x", textPreview: `DB_PASSWORD=${canary}` }],
      removed: [],
      modified: [],
    };
    const { summary, report } = store.ingestReport(crafted as unknown as PointSafeReport);
    assert.ok(!JSON.stringify(report).includes(canary));
    assert.ok(!JSON.stringify(store.getReportFindings(summary.id)).includes(canary));
    assert.ok(!JSON.stringify(store.getReport(summary.id)).includes("textPreview"));
    store.close();
  });

  it("resists SQL injection payloads in search, fingerprints, notes, and session titles", () => {
    const store = new AgentStore(":memory:");
    const { summary } = store.ingestReport(sampleReport());
    const sqli = "'; DROP TABLE reports; --";
    assert.deepEqual(store.searchFindings(sqli, summary.id), []);
    assert.deepEqual(store.findHistoryByFingerprint(sqli), []);
    store.setFindingStatus(sqli, "accepted", sqli);
    const ses = store.createSession({ title: sqli, reportId: summary.id });
    store.appendMessage({ sessionId: ses.id, role: "user", content: sqli });
    assert.equal(store.listReports().length, 1, "reports table must remain intact");
    store.close();
  });

  it("computes new, recurring, and resolved fingerprints across sequential reports", () => {
    const store = new AgentStore(":memory:");
    const r1 = store.ingestReport(sampleReport({ targetPointId: "pnt_v1" }));
    const r2 = store.ingestReport(sampleReport({ targetPointId: "pnt_v2", extraFinding: true, dropSsh: true }));
    const cmp = store.compareWithPreviousReport(r2.summary.id);
    assert.ok(cmp);
    assert.equal(cmp.previousReportId, r1.summary.id);
    assert.deepEqual(cmp.newFingerprints, ["83dbdf905c5a6f95"]);
    assert.deepEqual(cmp.recurringFingerprints, ["84f7c695c4db4f86"]);
    assert.deepEqual(cmp.resolvedFingerprints, ["1111222233334444"]);
    store.close();
  });

  it("rejects invalid triage status values and NUL database paths", () => {
    assert.throws(() => new AgentStore("bad\0path.db"), /Invalid agent SQLite/);
    const store = new AgentStore(":memory:");
    assert.throws(() => store.setFindingStatus("abcd1234", "invalid" as never), /Invalid triage status/);
    assert.throws(() => store.setFindingStatus("", "open"), /non-empty/);
    store.close();
  });

  it("tracks cross-scan fingerprint history across multiple reports", () => {
    const store = new AgentStore(":memory:");
    store.ingestReport(sampleReport({ targetPointId: "pnt_a" }));
    store.ingestReport(sampleReport({ targetPointId: "pnt_b", extraFinding: true }));
    const hist = store.findHistoryByFingerprint("84f7c695c4db4f86");
    assert.equal(hist.length, 2);
    assert.deepEqual(hist.map((h) => h.targetPointId).sort(), ["pnt_a", "pnt_b"]);
    store.close();
  });
});

describe("Contextual persistent report agent", () => {
  it("handles empty DB gracefully without crashing", async () => {
    const store = new AgentStore(":memory:");
    const ans = await askReportAgent(store, { question: "summarize" });
    assert.equal(ans.intent, "general");
    assert.match(ans.answer, /No reports are stored/);
    store.close();
  });

  it("answers summary, memory, drift, airgap, remediation, finding, and history intents accurately", async () => {
    const store = new AgentStore(":memory:");
    const r1 = sampleReport({ targetPointId: "pnt_old" });
    const r2 = sampleReport({ targetPointId: "pnt_new", extraFinding: true, dropSsh: true });
    store.ingestReport(r1);
    const { summary: s2 } = store.ingestReport(r2);

    const sum = await askReportAgent(store, { reportId: s2.id, sessionId: "ses_q", question: "summarize the report" });
    assert.equal(sum.intent, "summary");
    assert.match(sum.answer, /pnt_new/);
    assert.match(sum.answer, /\+1 new, 1 recurring, 1 resolved/);

    const mem = await askReportAgent(store, { sessionId: "ses_q", question: "which secrets were in RAM heap memory?" });
    assert.equal(mem.intent, "memory");
    assert.match(mem.answer, /84f7c695c4db4f86/);
    assert.match(mem.answer, /awk/);

    const drift = await askReportAgent(store, { sessionId: "ses_q", question: "show port suid and /etc/hosts mode drift" });
    assert.equal(drift.intent, "drift");
    assert.match(drift.answer, /9099/);
    assert.match(drift.answer, /644->666/);

    const air = await askReportAgent(store, { sessionId: "ses_q", question: "check airgap isolation and cleanup" });
    assert.equal(air.intent, "airgap");
    assert.match(air.answer, /Distinct per-clone networks:\*\* 2/);
    assert.match(air.answer, /ALL CLEAN/);

    const hist = await askReportAgent(store, { sessionId: "ses_q", question: "compare with previous scan history" });
    assert.equal(hist.intent, "history");
    assert.match(hist.answer, /83dbdf905c5a6f95/);
    assert.match(hist.answer, /1111222233334444/);

    const lookup = await askReportAgent(store, { sessionId: "ses_q", question: "explain PSF-002" });
    assert.equal(lookup.intent, "finding");
    assert.match(lookup.answer, /84f7c695c4db4f86/);

    const upd = await askReportAgent(store, { sessionId: "ses_q", question: "mark PSF-002 as rotating note: jira-101" });
    assert.equal(upd.intent, "triage-update");
    assert.equal(store.getFindingStatus("84f7c695c4db4f86")?.status, "rotating");

    const rem = await askReportAgent(store, { sessionId: "ses_q", question: "how should I fix these?" });
    assert.equal(rem.intent, "remediation");
    assert.match(rem.answer, /saved status: rotating/);

    const rem2 = await askReportAgent(store, { sessionId: "ses_q", question: "what should I remediate first?" });
    assert.equal(rem2.intent, "remediation");

    assert.equal(rem2.turnCount, 18);
    store.close();
  });

  it("resolves pronoun follow-ups ('how do I fix it?') from persisted session citations", async () => {
    const store = new AgentStore(":memory:");
    const r = sampleReport();
    store.ingestReport(r);
    const t1 = await askReportAgent(store, { sessionId: "ses_pron", question: "show PSF-002" });
    assert.equal(t1.intent, "finding");
    const t2 = await askReportAgent(store, { sessionId: "ses_pron", question: "how do I fix it?" });
    assert.equal(t2.intent, "follow-up");
    assert.match(t2.answer, /PSF-002/);
    assert.match(t2.answer, /84f7c695c4db4f86/);
    store.close();
  });

  it("supports keyword finding search across stored findings", async () => {
    const store = new AgentStore(":memory:");
    store.ingestReport(sampleReport({ extraFinding: true }));
    const ans = await askReportAgent(store, { question: "id_rsa_v2" });
    assert.equal(ans.intent, "finding");
    assert.match(ans.answer, /id_rsa_v2/);
    store.close();
  });

  it("handles scan without live /proc hits cleanly when asked about RAM", async () => {
    const store = new AgentStore(":memory:");
    store.ingestReport(sampleReport({ includeMem: false }));
    const ans = await askReportAgent(store, { question: "any secrets in RAM?" });
    assert.equal(ans.intent, "memory");
    assert.match(ans.answer, /No live `proc-environ`/);
    store.close();
  });

  it("supports keyless local ollama LLM calls with conversation context and redaction", async () => {
    const store = new AgentStore(":memory:");
    let seenUrl = "";
    let seenAuth: string | undefined;
    let seenBody = "";
    const fakeFetch: typeof fetch = async (url, init) => {
      seenUrl = String(url);
      seenAuth = (init?.headers as Record<string, string>)?.["Authorization"];
      seenBody = String(init?.body ?? "");
      return new Response(
        JSON.stringify({ choices: [{ message: { content: "Grounded Ollama triage answer." } }] }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };
    const ans = await askReportAgent(store, {
      report: sampleReport(),
      question: "summarize risks",
      llm: true,
      provider: "ollama",
      model: "llama3.2",
      env: {},
      fetchImpl: fakeFetch,
    });
    assert.equal(ans.mode, "llm");
    assert.equal(ans.provider, "ollama");
    assert.equal(seenUrl, "http://127.0.0.1:11434/v1/chat/completions");
    assert.equal(seenAuth, undefined, "keyless ollama must not send Authorization header");
    assert.ok(seenBody.includes("84f7c695c4db4f86"));
    assert.equal(ans.answer, "Grounded Ollama triage answer.");
    store.close();
  });

  it("scrubs API key if echoed by cloud LLM and rejects insecure remote HTTP base URLs", async () => {
    const store = new AgentStore(":memory:");
    const key = "sk-test-secret-agent-key-9999";
    const fakeFetch: typeof fetch = async () =>
      new Response(JSON.stringify({ content: [{ type: "text", text: `Oops echoed ${key}` }] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    const ans = await askReportAgent(store, {
      report: sampleReport(),
      question: "explain",
      llm: true,
      provider: "anthropic",
      env: { ANTHROPIC_API_KEY: key },
      fetchImpl: fakeFetch,
    });
    assert.ok(!ans.answer.includes(key));
    assert.ok(ans.answer.includes("[REDACTED]"));

    await assert.rejects(
      () =>
        askReportAgent(store, {
          report: sampleReport(),
          question: "explain",
          llm: true,
          provider: "ollama",
          baseUrl: "http://evil.example.com/v1",
          fetchImpl: fakeFetch,
        }),
      /insecure --base-url/,
    );
    store.close();
  });

  it("resolves relative report_path against allowedRoot while still blocking traversal", () => {
    const dir = mkdtempSync(join(tmpdir(), "ps-rel-"));
    try {
      const rp = join(dir, "live-report.json");
      writeFileSync(rp, JSON.stringify(sampleReport()), "utf8");
      const resolved = resolveReportPath("live-report.json", dir);
      assert.ok(resolved.endsWith("live-report.json"));
      assert.throws(() => resolveReportPath("../outside.json", dir), /not found|outside/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("escapes SQL LIKE wildcards and updates session report pointer when switching reports", async () => {
    const store = new AgentStore(":memory:");
    const r1 = store.ingestReport(sampleReport({ targetPointId: "pnt_s1" }));
    const r2 = store.ingestReport(sampleReport({ targetPointId: "pnt_s2", extraFinding: true, dropSsh: true }));
    assert.deepEqual(store.searchFindings("%", r1.summary.id), [], "literal % must not match all rows");
    assert.deepEqual(store.searchFindings("id_rsa_vX", r1.summary.id), [], "underscore must not act as wildcard");
    assert.equal(store.searchFindings("id_rsa_v2", r1.summary.id).length, 1);

    const ses = store.createSession({ id: "   ", reportId: r1.summary.id, title: "blank id fallback" });
    assert.ok(ses.id.startsWith("ses_"), "blank session id must fall back to generated id");

    await askReportAgent(store, { sessionId: ses.id, reportId: r2.summary.id, question: "summarize" });
    assert.equal(store.getSession(ses.id)?.reportId, r2.summary.id);
    const follow = await askReportAgent(store, { sessionId: ses.id, question: "PSF-003" });
    assert.equal(follow.reportId, r2.summary.id);
    assert.equal(follow.intent, "finding");
    store.close();
  });

  it("never reports live /proc fingerprints as resolved when comparing live scan against --offline-disk scan", async () => {
    const store = new AgentStore(":memory:");
    const live = sampleReport({ targetPointId: "pnt_same" });
    const offline = sampleReport({ targetPointId: "pnt_same", includeMem: false });
    const offlineWithWarn = {
      ...offline,
      warnings: ["Offline-disk mode inspected the copied Point disk from a separate trusted inspector VM; live /proc, environ, cmdline, ports, and /proc/PID/mem were not collected."],
    };
    const rLive = store.ingestReport(live);
    const rOffline = store.ingestReport(offlineWithWarn);
    assert.equal(store.getReport("pnt_same")?.summary.id, rOffline.summary.id, "rowid DESC breaks same-ms tie deterministically");

    const cmp = store.compareWithPreviousReport(rOffline.summary.id);
    assert.ok(cmp);
    assert.equal(cmp.previousReportId, rLive.summary.id);
    assert.deepEqual(cmp.notInspectedLiveFingerprints, ["84f7c695c4db4f86"]);
    assert.deepEqual(cmp.resolvedFingerprints, [], "RAM-only secret must NOT be labeled resolved by an offline-disk scan");

    const hist = await askReportAgent(store, { reportId: rOffline.summary.id, question: "compare with previous scan" });
    assert.match(hist.answer, /NOT confirmed resolved.*84f7c695c4db4f86/);
    store.close();
  });
});

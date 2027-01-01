import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import type { PointSafeReport } from "../src/report/model.js";
import {
  buildOfflineExplain,
  buildRedactedLlmPayload,
  explainReport,
  formatExplain,
  loadReportFromFile,
  resolveReportPath,
  validateAndSanitizeReport,
  validateLlmBaseUrl,
} from "../src/explain/engine.js";

const RAW_GH = "ghp_EXPLAINCANARY7x9K2mP4qR6sT8uV0wY";
const RAW_DB = "ExplainDbSecret_4mN7pQ2rS8tU1vW";
const FAKE_OPENAI_KEY = "sk-proj-fake-explain-test-key-0001";
const FAKE_ANTHROPIC_KEY = "sk-ant-fake-explain-test-key-0002";

function sampleReport(overrides: Partial<PointSafeReport> = {}): PointSafeReport {
  return {
    schemaVersion: "1.0",
    tool: "pointsafe",
    toolVersion: "0.1.0",
    generatedAt: "2027-01-01T00:00:00.000Z",
    disclaimer:
      "PointSafe performs a Point inspection and secret-exposure assessment inside an air-gapped clone. A passing result does not guarantee the VM is completely secure.",
    mode: "inspect",
    targetPointId: "pnt_target",
    baselinePointId: "pnt_base",
    riskLevel: "critical",
    policyPassed: false,
    policyFailures: ['7 finding(s) at or above severity "high"', "1 new listening port(s) detected"],
    totalWallMs: 3314,
    warnings: [],
    timings: [
      {
        pointId: "pnt_base",
        role: "baseline",
        bootMs: 194,
        collectMs: 2607,
        airGap: { egressConfiguredFalse: true, networkId: "net_1", dnsBlocked: true, outboundBlocked: true },
        cleanup: { machineRemoved: true, disksRemoved: 1, disksLeft: [] },
      },
      {
        pointId: "pnt_target",
        role: "target",
        bootMs: 187,
        collectMs: 3011,
        airGap: { egressConfiguredFalse: true, networkId: "net_1", dnsBlocked: true, outboundBlocked: true },
        cleanup: { machineRemoved: true, disksRemoved: 1, disksLeft: [] },
      },
    ],
    scan: {
      pointId: "pnt_target",
      totalScannedCandidates: 42,
      counts: { critical: 2, high: 3, medium: 2, low: 0 },
      findings: [
        {
          id: "PSF-001",
          ruleId: "private-key-pem",
          title: "PEM Private Key",
          severity: "critical",
          source: "file",
          location: "file:/root/.ssh/id_ed25519",
          line: 1,
          redactedPreview: "-----BEGIN **** PRIVATE KEY-----",
          fingerprint: "8bcac7908eb95041",
          description: "Private key",
        },
        {
          id: "PSF-002",
          ruleId: "github-pat",
          title: "GitHub Token",
          severity: "critical",
          source: "file",
          location: "file:/app/.env",
          line: 1,
          redactedPreview: "ghp_****...A3bC",
          fingerprint: "531e0f0b00056683",
          description: "GitHub token",
        },
        {
          id: "PSF-003",
          ruleId: "env-secret-assignment",
          title: "Sensitive Environment/Config Assignment",
          severity: "high",
          source: "proc-environ",
          location: "proc:pid=10(sh)/environ:RUNTIME_API_KEY",
          redactedPreview: "Live****...8wT5",
          fingerprint: "aa3ca580a95eab29",
          description: "Live env secret",
        },
        {
          id: "PSF-004",
          ruleId: "env-secret-assignment",
          title: "Sensitive Environment/Config Assignment",
          severity: "high",
          source: "proc-environ",
          location: "proc:pid=14(nc)/environ:RUNTIME_API_KEY",
          redactedPreview: "Live****...8wT5",
          fingerprint: "aa3ca580a95eab29",
          description: "Live env secret",
        },
        {
          id: "PSF-005",
          ruleId: "env-secret-assignment",
          title: "Sensitive Environment/Config Assignment",
          severity: "high",
          source: "proc-mem",
          location: "proc:pid=12(awk)/mem:anon",
          redactedPreview: "Live****...8wT5",
          fingerprint: "84f7c695c4db4f86",
          description: "Live heap secret",
        },
        {
          id: "PSF-006",
          ruleId: "dotenv-file",
          title: "Dotenv File Present",
          severity: "medium",
          source: "artifact",
          location: "file:/app/.env",
          redactedPreview: "(file present, 91 bytes, mode 644)",
          fingerprint: "2b4291719ba1ddde",
          description: "Dotenv present",
        },
        {
          id: "PSF-007",
          ruleId: "env-secret-assignment",
          title: "Sensitive Environment/Config Assignment",
          severity: "medium",
          source: "file",
          location: "file:/etc/app.conf",
          line: 3,
          redactedPreview: "Live****...U1vW",
          fingerprint: "02887df3cb98bb29",
          description: "Config secret",
        },
      ],
    },
    diff: {
      baselinePointId: "pnt_base",
      targetPointId: "pnt_target",
      osChanged: false,
      kernelChanged: false,
      files: {
        added: [{ path: "/app/.env", size: 91, mode: "644", sha256: "abc" }],
        removed: [],
        modified: [
          {
            path: "/etc/app.conf",
            beforeSha256: "1",
            afterSha256: "2",
            beforeSize: 26,
            afterSize: 66,
            beforeMode: "644",
            afterMode: "644",
            unifiedDiff: "--- a/etc/app.conf\n+++ b/etc/app.conf\n@@ -1,2 +1,3 @@\n port=8080\n+DB_PASSWORD=Live****...U1vW",
          },
        ],
      },
      packages: { added: [], removed: [], upgraded: [] },
      processes: {
        added: [{ pid: 14, name: "nc", uid: "0", rssKb: 1000, cmdline: "nc -l -p 9099" }],
        removed: [],
      },
      listeningPorts: { added: [{ protocol: "tcp6", address: "::", port: 9099 }], removed: [] },
      suid: { added: ["/usr/local/bin/ps-rogue"], removed: [] },
      cron: { added: ["/etc/cron.d/pointsafe-demo"], removed: [] },
      authorizedKeysDelta: 1,
      envKeys: { added: ["RUNTIME_API_KEY"], removed: [] },
      summary: {
        totalChanges: 16,
        hasRiskyDrift: true,
        reasons: ["1 new listening port(s)", "1 new SUID/SGID binary(ies)"],
      },
    },
    ...overrides,
  };
}

describe("pointsafe explain engine", () => {
  it("groups duplicate fingerprints, prioritizes proc-mem/critical/airgap/drift/cleanup, and renders all 3 formats", () => {
    const report = sampleReport({
      warnings: ["Collector output truncated"],
      timings: [
        {
          pointId: "pnt_target",
          role: "target",
          bootMs: 187,
          collectMs: 3011,
          airGap: { egressConfiguredFalse: false, networkId: "net_1", dnsBlocked: false, outboundBlocked: true },
          cleanup: { machineRemoved: false, disksRemoved: 0, disksLeft: ["dsk_left" as never], error: "busy" },
        },
      ],
    });
    const res = buildOfflineExplain(report);

    assert.equal(res.mode, "offline");
    assert.equal(res.exposureStats.totalFindings, 7);
    assert.equal(res.exposureStats.uniqueCredentials, 6, "RUNTIME_API_KEY across sh+nc merges into 1 group");
    assert.equal(res.exposureStats.liveMemFindings, 1);
    assert.equal(res.exposureStats.liveEnvFindings, 2);
    assert.equal(res.airGapStatus.allEgressBlocked, false);
    assert.equal(res.cleanupStatus.allClean, false);

    const envGroup = res.exposureGroups.find((g) => g.fingerprint === "aa3ca580a95eab29");
    assert.ok(envGroup);
    assert.equal(envGroup.count, 2);
    assert.equal(envGroup.locations.length, 2);

    assert.ok(res.remediations.some((r) => r.priority === "P0" && r.category === "airgap"));
    assert.ok(res.remediations.some((r) => r.priority === "P0" && r.category === "live-memory"));
    assert.ok(res.remediations.some((r) => r.priority === "P1" && r.title.includes("listening port")));
    assert.ok(res.remediations.some((r) => r.priority === "P1" && r.title.includes("SUID")));
    assert.ok(res.remediations.some((r) => r.priority === "P1" && r.title.includes("cron")));
    assert.ok(res.remediations.some((r) => r.priority === "P1" && r.title.includes("authorized_keys")));
    assert.ok(res.remediations.some((r) => r.priority === "P2" && r.title.includes(".env")));
    assert.ok(res.remediations.some((r) => r.priority === "P3" && r.category === "cleanup"));

    for (const fmt of ["text", "markdown", "json"] as const) {
      const rendered = formatExplain(res, fmt);
      assert.ok(rendered.includes("P0"));
      assert.ok(!/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(rendered));
      if (fmt === "json") assert.doesNotThrow(() => JSON.parse(rendered));
    }
  });

  it("re-sanitizes crafted reports and strips textPreview before offline triage or LLM export", () => {
    const crafted = {
      ...sampleReport(),
      targetPointId: `pnt_\u001b[31m${RAW_GH}`,
      warnings: [`warn DB_PASSWORD="${RAW_DB}"`],
      diff: {
        ...sampleReport().diff!,
        files: {
          added: [{ path: "/app/.env", size: 91, mode: "644", sha256: "abc", textPreview: RAW_GH }],
          removed: [],
          modified: sampleReport().diff!.files.modified,
        },
      },
    };
    const sanitized = validateAndSanitizeReport(crafted);
    assert.ok(!JSON.stringify(sanitized).includes(RAW_GH));
    assert.ok(!JSON.stringify(sanitized).includes(RAW_DB));
    assert.ok(!JSON.stringify(sanitized).includes("textPreview"));

    const payload = buildRedactedLlmPayload(crafted as PointSafeReport);
    assert.ok(!payload.includes(RAW_GH));
    assert.ok(!payload.includes(RAW_DB));
    assert.ok(!payload.includes("textPreview"));
    assert.doesNotThrow(() => JSON.parse(payload));
  });

  it("validates report file paths, root containment, JSON shape, and LLM base URLs", () => {
    const dir = mkdtempSync(join(tmpdir(), "pointsafe-explain-test-"));
    const outsideDir = mkdtempSync(join(tmpdir(), "pointsafe-explain-out-"));
    try {
      const validFile = join(dir, "report.json");
      const badJson = join(dir, "bad.json");
      const outsideFile = join(outsideDir, "outside.json");
      writeFileSync(validFile, JSON.stringify(sampleReport()), "utf8");
      writeFileSync(badJson, "{ not json", "utf8");
      writeFileSync(outsideFile, JSON.stringify(sampleReport()), "utf8");

      const loaded = loadReportFromFile(validFile, dir);
      assert.equal(loaded.targetPointId, "pnt_target");
      assert.throws(() => resolveReportPath(outsideFile, dir), /outside the allowed root/);
      assert.throws(() => resolveReportPath(dir, dir), /not a regular file/);
      assert.throws(() => resolveReportPath("bad\0path.json"), /Invalid report path/);
      assert.throws(() => loadReportFromFile(badJson, dir), /Invalid JSON/);
      assert.throws(() => validateAndSanitizeReport([]), /must be an object/);
      assert.throws(() => validateAndSanitizeReport({ mode: "nope" }), /mode/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(outsideDir, { recursive: true, force: true });
    }

    assert.equal(validateLlmBaseUrl("https://api.openai.com/v1/"), "https://api.openai.com/v1");
    assert.equal(validateLlmBaseUrl("http://127.0.0.1:11434/v1"), "http://127.0.0.1:11434/v1");
    assert.throws(() => validateLlmBaseUrl("http://example.com/v1"), /insecure/);
    assert.throws(() => validateLlmBaseUrl("https://user:pass@api.openai.com/v1"), /embedded credentials/);
    assert.throws(() => validateLlmBaseUrl("not-a-url"), /Invalid --base-url/);
  });

  it("supports opt-in OpenAI and Anthropic LLM calls with strict redaction and key scrubbing", async () => {
    const crafted = {
      ...sampleReport(),
      warnings: [`DB_PASSWORD="${RAW_DB}" ${RAW_GH}`],
    } as PointSafeReport;

    await assert.rejects(
      () => explainReport(crafted, { llm: true, env: {} }),
      /requires OPENAI_API_KEY, ANTHROPIC_API_KEY, or --provider ollama/,
    );

    // Keyless local Ollama provider must work without an API key or Authorization header.
    let ollamaUrl = "";
    let ollamaAuth: string | null = null;
    const ollamaRes = await explainReport(crafted, {
      llm: true,
      provider: "ollama",
      model: "llama3.2",
      env: {},
      fetchImpl: (async (url: string | URL | Request, init?: RequestInit) => {
        ollamaUrl = String(url);
        ollamaAuth = new Headers(init?.headers).get("authorization");
        return new Response(
          JSON.stringify({ choices: [{ message: { content: "Local Ollama summary." } }] }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }) as typeof fetch,
    });
    assert.equal(ollamaUrl, "http://127.0.0.1:11434/v1/chat/completions");
    assert.equal(ollamaAuth, null);
    assert.equal(ollamaRes.provider, "ollama");
    assert.equal(ollamaRes.llmNarrative, "Local Ollama summary.");

    let capturedUrl = "";
    let capturedBody = "";
    let capturedAuth = "";
    const openaiRes = await explainReport(crafted, {
      llm: true,
      provider: "openai",
      env: { OPENAI_API_KEY: FAKE_OPENAI_KEY },
      fetchImpl: (async (url: string | URL | Request, init?: RequestInit) => {
        capturedUrl = String(url);
        capturedBody = String(init?.body ?? "");
        capturedAuth = new Headers(init?.headers).get("authorization") ?? "";
        return new Response(
          JSON.stringify({
            choices: [{ message: { content: `Rotate key now.\n<script>alert(1)</script> echo=${FAKE_OPENAI_KEY}` } }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }) as typeof fetch,
    });
    assert.equal(capturedUrl, "https://api.openai.com/v1/chat/completions");
    assert.equal(capturedAuth, `Bearer ${FAKE_OPENAI_KEY}`);
    assert.ok(!capturedBody.includes(RAW_GH));
    assert.ok(!capturedBody.includes(RAW_DB));
    assert.equal(openaiRes.mode, "llm");
    assert.equal(openaiRes.provider, "openai");
    assert.ok(!openaiRes.llmNarrative?.includes(FAKE_OPENAI_KEY));
    const md = formatExplain(openaiRes, "markdown");
    assert.ok(!md.includes("<script>"));
    assert.ok(md.includes("&lt;script&gt;"));

    let anthUrl = "";
    let anthKeyHeader = "";
    const anthRes = await explainReport(crafted, {
      llm: true,
      provider: "anthropic",
      baseUrl: "https://proxy.example.com/v1",
      env: { ANTHROPIC_API_KEY: FAKE_ANTHROPIC_KEY },
      fetchImpl: (async (url: string | URL | Request, init?: RequestInit) => {
        anthUrl = String(url);
        anthKeyHeader = new Headers(init?.headers).get("x-api-key") ?? "";
        return new Response(
          JSON.stringify({ content: [{ type: "text", text: "Anthropic triage summary." }] }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }) as typeof fetch,
    });
    assert.equal(anthUrl, "https://proxy.example.com/v1/messages", "must not double /v1");
    assert.equal(anthKeyHeader, FAKE_ANTHROPIC_KEY);
    assert.equal(anthRes.provider, "anthropic");
    assert.equal(anthRes.llmNarrative, "Anthropic triage summary.");

    // HTTP error body echoing API key must scrub the key before throwing.
    await assert.rejects(
      () =>
        explainReport(crafted, {
          llm: true,
          provider: "openai",
          env: { OPENAI_API_KEY: FAKE_OPENAI_KEY },
          fetchImpl: (async () => new Response(`bad key ${FAKE_OPENAI_KEY}`, { status: 401 })) as typeof fetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.ok(!err.message.includes(FAKE_OPENAI_KEY));
        assert.ok(err.message.includes("[REDACTED]"));
        return true;
      },
    );
  });

  it("explains the downloaded live KVM report cleanly when present", () => {
    const livePath = "reports/live-52726206195/reports/live-report.json";
    if (!existsSync(livePath)) return;
    mkdirSync("reports", { recursive: true });
    const loaded = loadReportFromFile(livePath);
    const res = buildOfflineExplain(loaded);
    assert.equal(res.exposureStats.totalFindings, 9);
    assert.equal(res.exposureStats.liveMemFindings, 1);
    assert.equal(res.cleanupStatus.allClean, true);
    assert.equal(res.airGapStatus.allEgressBlocked, true);
    assert.ok(res.remediations.some((r) => r.priority === "P0" && r.category === "live-memory"));
  });
});

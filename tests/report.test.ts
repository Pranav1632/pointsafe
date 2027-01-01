import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { CollectedState } from "../src/collector/types.js";
import { diffPoints } from "../src/diff/engine.js";
import { renderHtml } from "../src/report/html.js";
import { renderJson } from "../src/report/json.js";
import { renderMarkdown } from "../src/report/markdown.js";
import { buildReport, type PointSafeReport } from "../src/report/model.js";
import { renderSarif } from "../src/report/sarif.js";
import { renderText } from "../src/report/text.js";

const RAW_GH = "ghp_REPORTCANARY7x9K2mP4qR6sT8uV0wY1z";
const RAW_PHRASE = "c0rrect horse battery staple 42";
const RAW_PEM_BODY = "MIIEREPORTCANARYBODY1234567890";
const PEM_BLOCK = `-----BEGIN RSA PRIVATE KEY-----\n${RAW_PEM_BODY}\n-----END RSA PRIVATE KEY-----`;
const MALICIOUS = `\u001b[31m<script>alert("x")</script> | \`\`\`\` \` | " onmouseover="alert(1)"`;

function state(overrides: Partial<CollectedState>): CollectedState {
  return {
    pointId: "pnt_base",
    collectedAt: "2026-12-30T00:00:00Z",
    hostname: "svc",
    os: "Alpine 3.21",
    kernel: "6.18",
    arch: "x86_64",
    files: [],
    packages: [],
    processes: [],
    listeningPorts: [],
    suidFiles: [],
    authorizedKeysCount: 0,
    cronFiles: [],
    envKeys: [],
    warnings: [],
    ...overrides,
  };
}

function craftedReport(): PointSafeReport {
  const baseline = state({
    files: [{ path: "/etc/app.conf", size: 2, mode: "644", sha256: "a", textPreview: "a\n" }],
  });
  const target = state({
    pointId: "pnt_target",
    files: [
      {
        path: "/etc/app.conf",
        size: 80,
        mode: "644",
        sha256: "b",
        textPreview: `a\nDB_PASSWORD="${RAW_PHRASE}"\n# ${MALICIOUS}\n\`\`\`\`\n`,
      },
    ],
    processes: [
      {
        pid: 9,
        name: "evil",
        uid: "0",
        rssKb: 10,
        cmdline: `evil --password "${RAW_PHRASE}"`,
      },
    ],
  });
  const diff = diffPoints(baseline, target);

  return {
    schemaVersion: "1.0",
    tool: "pointsafe",
    toolVersion: "0.1.0",
    generatedAt: "2026-12-30T00:00:00.000Z",
    disclaimer: `disclaimer ${MALICIOUS} ${RAW_GH}`,
    mode: "inspect",
    targetPointId: `pnt_${MALICIOUS}`,
    baselinePointId: `pnt_base_${RAW_GH}`,
    riskLevel: "critical",
    policyPassed: false,
    policyFailures: [`failure ${MALICIOUS} ${RAW_GH}`],
    timings: [
      {
        pointId: `pnt_${MALICIOUS}`,
        role: "target",
        bootMs: 12,
        collectMs: 34,
        airGap: {
          egressConfiguredFalse: true,
          networkId: `net|${MALICIOUS}`,
          dnsBlocked: true,
          outboundBlocked: true,
        },
        cleanup: {
          machineRemoved: true,
          disksRemoved: 2,
          disksLeft: [],
          error: `cleanup DB_PASSWORD="${RAW_PHRASE}" ${PEM_BLOCK}`,
        },
      },
    ],
    totalWallMs: 99,
    warnings: [`warn ${RAW_GH} ${MALICIOUS} ${PEM_BLOCK}`],
    scan: {
      pointId: `pnt_${RAW_GH}`,
      totalScannedCandidates: 3,
      counts: { critical: 1, high: 1, medium: 0, low: 0 },
      findings: [
        {
          id: "PSF-001",
          ruleId: `rule-${RAW_GH}`,
          title: `title ${MALICIOUS} ${PEM_BLOCK}`,
          severity: 'critical" onclick="alert(1)' as "critical",
          source: "file",
          location: `file:/etc/a|b ${RAW_GH}`,
          line: 7,
          redactedPreview: `preview DB_PASSWORD="${RAW_PHRASE}" ${RAW_GH} ${PEM_BLOCK}`,
          fingerprint: `fp_${RAW_GH}`,
          description: `desc ${MALICIOUS} ${RAW_GH}`,
        },
        {
          id: "PSF-002",
          ruleId: "proc-rule",
          title: "proc",
          severity: "high",
          source: "proc-environ",
          location: `proc:pid=7(worker)/environ:API_KEY?${RAW_GH}`,
          redactedPreview: `preview ${PEM_BLOCK}`,
          fingerprint: "abcdef0123456789",
          description: `desc ${PEM_BLOCK}`,
        },
      ],
    },
    diff,
  };
}

function sarifLocationReport(): PointSafeReport {
  return {
    ...craftedReport(),
    scan: {
      pointId: "pnt_sarif",
      totalScannedCandidates: 2,
      counts: { critical: 1, high: 1, medium: 0, low: 0 },
      findings: [
        {
          id: "PSF-001",
          ruleId: "file-rule",
          title: "File",
          severity: "critical",
          source: "file",
          location: "file:/etc/a b#c?d%20",
          line: 7,
          redactedPreview: "preview ****",
          fingerprint: "abc123",
          description: "desc",
        },
        {
          id: "PSF-002",
          ruleId: "proc-rule",
          title: "Proc",
          severity: "high",
          source: "proc-environ",
          location: "proc:pid=7(worker)/environ:API_KEY",
          redactedPreview: "preview ****",
          fingerprint: "def456",
          description: "desc",
        },
      ],
    },
  };
}

describe("report renderers", () => {
  it("keeps zero raw secrets/control chars and escapes HTML/Markdown across all 5 formats", () => {
    const report = craftedReport();
    const outputs = {
      text: renderText(report),
      json: renderJson(report),
      markdown: renderMarkdown(report),
      html: renderHtml(report),
      sarif: renderSarif(report),
    };

    for (const [fmt, out] of Object.entries(outputs)) {
      for (const raw of [RAW_GH, RAW_PHRASE, RAW_PEM_BODY]) {
        assert.ok(!out.includes(raw), `${fmt} leaked raw secret material: ${raw}`);
      }
      assert.ok(!/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(out), `${fmt} leaked control chars`);
      assert.ok(out.includes("****"), `${fmt} should show redaction markers`);
    }

    // JSON stays valid and parsed values contain no raw secrets.
    assert.doesNotThrow(() => JSON.parse(outputs.json));
    assert.doesNotThrow(() => JSON.parse(outputs.sarif));

    // HTML must escape tags, quotes and diff blocks, and ship interactive zero-CDN controls.
    assert.ok(!outputs.html.includes("<script>"));
    assert.ok(outputs.html.includes("&lt;script&gt;"));
    assert.ok(!outputs.html.includes('onmouseover="'));
    assert.ok(!outputs.html.includes('<pre>\n+DB_PASSWORD="' + RAW_PHRASE));
    assert.ok(outputs.html.includes('role="tablist"'));
    assert.ok(outputs.html.includes('hidden="until-found"'));
    assert.ok(outputs.html.includes('id="ps-finding-search"'));
    assert.ok(outputs.html.includes('id="ps-source-filter"'));
    assert.ok(outputs.html.includes('data-sev-filter="critical"'));
    assert.ok(outputs.html.includes('command="--copy"'));
    assert.ok(outputs.html.includes('<script data-pointsafe-ui="1">'));

    // Markdown fences must outgrow backtick runs in diff content, pipes in table cells escaped,
    // and plain Markdown text HTML-escaped.
    assert.match(outputs.markdown, /^`{5,}diff$/m);
    assert.ok(outputs.markdown.includes("\\|"));
    assert.ok(outputs.markdown.includes("&lt;script&gt;"));
    assert.ok(!outputs.markdown.includes(RAW_GH));

    // Text marker / labels preserved.
    assert.ok(outputs.text.includes("PointSafe"));
    assert.ok(outputs.text.includes("****"));
  });

  it("emits SARIF 2.1.0 with percent-encoded file URIs and logicalLocations for non-file findings", () => {
    const parsed = JSON.parse(renderSarif(sarifLocationReport())) as {
      version: string;
      runs: {
        tool: { driver: { name: string; version: string; rules: { id: string }[] } };
        results: {
          ruleId: string;
          ruleIndex: number;
          level: string;
          locations: {
            physicalLocation?: {
              artifactLocation: { uri: string };
              region?: { startLine: number };
            };
            logicalLocations?: { name: string; fullyQualifiedName: string; kind: string }[];
          }[];
          partialFingerprints: Record<string, string>;
        }[];
      }[];
    };
    assert.equal(parsed.version, "2.1.0");
    const run = parsed.runs[0]!;
    assert.equal(run.tool.driver.name, "PointSafe");
    assert.equal(run.tool.driver.version, "0.1.0");
    assert.deepEqual(run.tool.driver.rules.map((r) => r.id), ["file-rule", "proc-rule"]);

    const fileRes = run.results[0]!;
    assert.equal(fileRes.ruleId, "file-rule");
    assert.equal(fileRes.ruleIndex, 0);
    assert.equal(fileRes.level, "error");
    assert.equal(fileRes.locations[0]!.physicalLocation?.artifactLocation.uri, "/etc/a%20b%23c%3Fd%2520");
    assert.equal(fileRes.locations[0]!.physicalLocation?.region?.startLine, 7);
    assert.equal(fileRes.partialFingerprints["pointsafeSha256/v1"], "abc123");

    const procRes = run.results[1]!;
    assert.equal(procRes.ruleId, "proc-rule");
    assert.equal(procRes.ruleIndex, 1);
    assert.equal(procRes.level, "error");
    assert.equal(procRes.locations[0]!.physicalLocation, undefined);
    assert.deepEqual(procRes.locations[0]!.logicalLocations, [
      {
        name: "proc:pid=7(worker)/environ:API_KEY",
        fullyQualifiedName: "proc:pid=7(worker)/environ:API_KEY",
        kind: "proc-environ",
      },
    ]);
  });

  it("sanitizes crafted reports in JSON rendering, including manually-injected unifiedDiff", () => {
    const base = craftedReport();
    const rawDiff = `--- a/etc/x\n+++ b/etc/x\n@@ -1,1 +1,1 @@\n-DB_PASSWORD="${RAW_PHRASE}"\n+DB_PASSWORD="${RAW_PHRASE}"\n`;
    const diff = base.diff!;
    const firstModified = diff.files.modified[0]!;
    const crafted: PointSafeReport = {
      ...base,
      diff: {
        ...diff,
        files: {
          ...diff.files,
          added: [{ path: "/app/x", size: 1, mode: "644", sha256: "s", textPreview: RAW_GH }],
          modified: [{ ...firstModified, unifiedDiff: rawDiff }],
        },
      },
    };
    const out = renderJson(crafted);
    assert.ok(!out.includes(RAW_GH));
    assert.ok(!out.includes(RAW_PHRASE));
    assert.ok(out.includes("****"));
    const parsed = JSON.parse(out) as { diff?: { files: { added: { textPreview?: string }[]; modified: { unifiedDiff?: string }[] } } };
    assert.ok(parsed.diff?.files.modified[0]!.unifiedDiff?.includes("DB_PASSWORD=\""));
    assert.ok(!parsed.diff?.files.modified[0]!.unifiedDiff?.includes(RAW_PHRASE));
    assert.ok(parsed.diff?.files.added[0]!.textPreview);
  });

  it("buildReport sanitizes point IDs, warnings, timings, and cleanup errors", () => {
    const built = buildReport({
      mode: "scan",
      targetPointId: `pnt_\u001b[31m${RAW_GH}`,
      timings: [
        {
          pointId: `pnt_\u001b[31m${RAW_GH}`,
          role: "target",
          bootMs: 1,
          collectMs: 2,
          airGap: { egressConfiguredFalse: true, networkId: "net_1" },
          cleanup: {
            machineRemoved: false,
            disksRemoved: 0,
            disksLeft: ["dsk_1" as never],
            error: `cleanup TOKEN="${RAW_GH}" DB_PASSWORD="${RAW_PHRASE}" ${PEM_BLOCK}`,
          },
        },
      ],
      totalWallMs: 3,
      warnings: [`warning DB_PASSWORD="${RAW_PHRASE}" ${PEM_BLOCK}`],
    });
    const json = JSON.stringify(built);
    for (const raw of [RAW_GH, RAW_PHRASE, RAW_PEM_BODY]) {
      assert.ok(!json.includes(raw), `buildReport leaked raw value: ${raw}`);
    }
    assert.ok(!json.includes("\u001b"));
    assert.ok(built.targetPointId.startsWith("pnt_[31m"));
    assert.ok(built.timings[0]!.cleanup.error?.includes("****"));
    assert.ok(built.warnings[0]!.includes("****"));
  });

  it("deduplicates identical warnings emitted across baseline and target clones", () => {
    const built = buildReport({
      mode: "inspect",
      targetPointId: "pnt_t",
      timings: [],
      totalWallMs: 1,
      warnings: ["Offline-disk mode warning", "Offline-disk mode warning", "Second warning"],
    });
    assert.deepEqual(built.warnings, ["Offline-disk mode warning", "Second warning"]);
  });
});

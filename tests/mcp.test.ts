import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { connect } from "virtax";
import { control } from "virtax/testing";
import { handleJsonRpcMessage, MCP_TOOLS, type JsonRpcResponse } from "../src/mcp/server.js";
import type { PointSafeReport } from "../src/report/model.js";

const CANARY_GH = "ghp_MCPTEST7x9K2mP4qR6sT8uV0wY1zA3bC";
const CANARY_RAM = "McpRamHeap_7mQ2xP9vL4nR8wT5";

function b64(text: string): string {
  return Buffer.from(text, "utf8").toString("base64");
}

function makeReport(): PointSafeReport {
  return {
    schemaVersion: "1.0",
    tool: "pointsafe",
    toolVersion: "0.1.0",
    generatedAt: "2027-01-01T00:00:00.000Z",
    disclaimer: "Assessment only.",
    mode: "inspect",
    targetPointId: "pnt_mcp_tgt",
    baselinePointId: "pnt_mcp_base",
    riskLevel: "critical",
    policyPassed: false,
    policyFailures: ["1 critical finding"],
    totalWallMs: 500,
    warnings: [],
    timings: [
      {
        pointId: "pnt_mcp_tgt",
        role: "target",
        bootMs: 50,
        collectMs: 400,
        airGap: { egressConfiguredFalse: true, networkId: "net_1", dnsBlocked: true, outboundBlocked: true },
        cleanup: { machineRemoved: true, disksRemoved: 1, disksLeft: [] },
      },
    ],
    scan: {
      pointId: "pnt_mcp_tgt",
      totalScannedCandidates: 10,
      counts: { critical: 1, high: 1, medium: 1, low: 0 },
      findings: [
        {
          id: "PSF-001",
          ruleId: "github-pat",
          title: "GitHub Token",
          severity: "critical",
          source: "file",
          location: "file:/app/.env",
          line: 1,
          redactedPreview: "ghp_****...A3bC",
          fingerprint: "1111222233334444",
          description: "GitHub token",
        },
        {
          id: "PSF-002",
          ruleId: "env-secret-assignment",
          title: "Sensitive Env",
          severity: "high",
          source: "proc-mem",
          location: "proc:pid=12(awk)/mem:anon",
          redactedPreview: "McpR****...8wT5",
          fingerprint: "5555666677778888",
          description: "Heap secret",
        },
        {
          id: "PSF-003",
          ruleId: "dotenv-file",
          title: "Dotenv File",
          severity: "medium",
          source: "artifact",
          location: "file:/app/.env",
          redactedPreview: "(file present)",
          fingerprint: "9999aaaabbbbcccc",
          description: "Dotenv",
        },
      ],
    },
  };
}

describe("pointsafe MCP server", () => {
  it("handles initialize, ping, notifications, errors, and tools/list", async () => {
    const init = await handleJsonRpcMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2024-11-05" },
    });
    assert.equal(init?.id, 1);
    assert.equal((init?.result as { protocolVersion: string }).protocolVersion, "2024-11-05");
    assert.equal((init?.result as { serverInfo: { name: string } }).serverInfo.name, "pointsafe-mcp-server");

    const note = await handleJsonRpcMessage({ jsonrpc: "2.0", method: "notifications/initialized" });
    assert.equal(note, undefined, "notifications must not emit a response");

    const ping = await handleJsonRpcMessage({ jsonrpc: "2.0", id: "p-1", method: "ping" });
    assert.deepEqual(ping, { jsonrpc: "2.0", id: "p-1", result: {} });

    const list = await handleJsonRpcMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    const tools = (list?.result as { tools: typeof MCP_TOOLS }).tools;
    assert.equal(tools.length, 8);
    assert.deepEqual(
      tools.map((t) => t.name),
      [
        "pointsafe_explain_report",
        "pointsafe_list_findings",
        "pointsafe_scan_point",
        "pointsafe_diff_points",
        "pointsafe_inspect_point",
        "pointsafe_agent_ask",
        "pointsafe_agent_history",
        "pointsafe_agent_mark_finding",
      ],
    );

    const unknownMethod = await handleJsonRpcMessage({ jsonrpc: "2.0", id: 3, method: "nope/missing" });
    assert.equal(unknownMethod?.error?.code, -32601);

    const badParams = await handleJsonRpcMessage({ jsonrpc: "2.0", id: 4, method: "tools/call", params: {} });
    assert.equal(badParams?.error?.code, -32602);
  });

  it("explains and filters findings safely while enforcing allowedRoot and --disable-llm", async () => {
    const root = mkdtempSync(join(tmpdir(), "pointsafe-mcp-root-"));
    const outside = mkdtempSync(join(tmpdir(), "pointsafe-mcp-out-"));
    try {
      const reportFile = join(root, "report.json");
      const outsideFile = join(outside, "outside.json");
      writeFileSync(reportFile, JSON.stringify(makeReport()), "utf8");
      writeFileSync(outsideFile, JSON.stringify(makeReport()), "utf8");

      const explained = await handleJsonRpcMessage(
        {
          jsonrpc: "2.0",
          id: 10,
          method: "tools/call",
          params: {
            name: "pointsafe_explain_report",
            arguments: { report_path: reportFile, response_format: "markdown" },
          },
        },
        { allowedRoot: root, allowLlm: false },
      );
      const expRes = explained?.result as { isError?: boolean; content: { text: string }[]; structuredContent: { exposureStats: { liveMemFindings: number } } };
      assert.equal(expRes.isError, undefined);
      assert.equal(expRes.structuredContent.exposureStats.liveMemFindings, 1);
      assert.ok(expRes.content[0]!.text.includes("PointSafe Triage"));

      // --disable-llm must block llm=true.
      const blockedLlm = await handleJsonRpcMessage(
        {
          jsonrpc: "2.0",
          id: 11,
          method: "tools/call",
          params: { name: "pointsafe_explain_report", arguments: { report_path: reportFile, llm: true } },
        },
        { allowedRoot: root, allowLlm: false },
      );
      assert.equal((blockedLlm?.result as { isError: boolean }).isError, true);

      // Traversal outside allowedRoot must be denied.
      const traversal = await handleJsonRpcMessage(
        {
          jsonrpc: "2.0",
          id: 12,
          method: "tools/call",
          params: { name: "pointsafe_list_findings", arguments: { report_path: outsideFile } },
        },
        { allowedRoot: root },
      );
      assert.equal((traversal?.result as { isError: boolean }).isError, true);

      // Filter by source=proc-mem + pagination.
      const filtered = await handleJsonRpcMessage(
        {
          jsonrpc: "2.0",
          id: 13,
          method: "tools/call",
          params: {
            name: "pointsafe_list_findings",
            arguments: { report_path: reportFile, source: "proc-mem", response_format: "json" },
          },
        },
        { allowedRoot: root },
      );
      const fRes = filtered?.result as { structuredContent: { total_count: number; items: { id: string }[] } };
      assert.equal(fRes.structuredContent.total_count, 1);
      assert.equal(fRes.structuredContent.items[0]!.id, "PSF-002");

      const paged = await handleJsonRpcMessage(
        {
          jsonrpc: "2.0",
          id: 14,
          method: "tools/call",
          params: { name: "pointsafe_list_findings", arguments: { report_path: reportFile, limit: 1, offset: 0 } },
        },
        { allowedRoot: root },
      );
      const pRes = paged?.result as { structuredContent: { total_count: number; count: number; has_more: boolean; next_offset: number } };
      assert.equal(pRes.structuredContent.total_count, 3);
      assert.equal(pRes.structuredContent.count, 1);
      assert.equal(pRes.structuredContent.has_more, true);
      assert.equal(pRes.structuredContent.next_offset, 1);

      // Unknown tool argument must return isError.
      const badArg = await handleJsonRpcMessage(
        {
          jsonrpc: "2.0",
          id: 15,
          method: "tools/call",
          params: { name: "pointsafe_list_findings", arguments: { report_path: reportFile, bogus: 1 } },
        },
        { allowedRoot: root },
      );
      assert.equal((badArg?.result as { isError: boolean }).isError, true);
    } finally {
      rmSync(root, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("runs scan, diff, and inspect MCP tools end-to-end against virtax/testing fake with zero leaks", async () => {
    let basePointId = "";
    const fake = await control({
      exec: (exec) => {
        if (exec.command[0] === "rm") return { code: 0 };
        const m = fake.state.machines.get(exec.machine);
        const isBase = m?.labels?.["pointsafe/source-point"] === basePointId;
        const lines = isBase
          ? [
              "PS|HOST|base",
              "PS|OS|Alpine 3.21",
              "PS|KERNEL|6.18",
              "PS|ARCH|x86_64",
              "PS|AIRGAP|true|true",
              "PS|DONE|OK",
            ]
          : [
              "PS|HOST|tgt",
              "PS|OS|Alpine 3.21",
              "PS|KERNEL|6.18",
              "PS|ARCH|x86_64",
              "PS|AIRGAP|true|true",
              "PS|PORT|tcp|00000000:238B",
              `PS|FILE|b64:${b64("/app/.env")}|40|b64:${b64("644")}|b64:${b64("sha1")}`,
              `PS|SECCAND|file|b64:${b64("/app/.env")}|b64:${b64("644")}|b64:${b64(`GITHUB_TOKEN=${CANARY_GH}\n`)}`,
              `PS|SECCAND|proc-mem|12|b64:${b64("awk")}|b64:${b64("anon")}|b64:${b64(`RAM_ONLY_API_KEY=${CANARY_RAM}\n`)}`,
              "PS|DONE|OK",
            ];
        return { code: 0, output: lines.join("\n") };
      },
    });
    const outDir = mkdtempSync(join(tmpdir(), "pointsafe-mcp-inspect-"));
    const makeClient = () => connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_fake_mcp_key" });
    const seedClient = await makeClient();
    try {
      const net = await seedClient.network.create({ name: "mcp-seed-net" });
      const boot = await seedClient.image.oci("docker.io/library/alpine:3.21", { name: "mcp-boot" });
      const vm = await seedClient.machine.create(
        { name: "mcp-seed-vm", from: boot, devices: [seedClient.machine.device.net({ name: "eth0", network: net })] },
        { wait: true },
      );
      if (!("arrived" in vm)) throw new Error("seed VM failed");
      const pBase = await seedClient.machine.capture(vm.arrived, { name: "mcp-base" }, { wait: true });
      const pTgt = await seedClient.machine.capture(vm.arrived, { name: "mcp-tgt" }, { wait: true });
      basePointId = pBase.id;

      const scanResp = await handleJsonRpcMessage(
        {
          jsonrpc: "2.0",
          id: 20,
          method: "tools/call",
          params: { name: "pointsafe_scan_point", arguments: { point_id: pTgt.id, include_proc_mem: true, fail_on: "high" } },
        },
        { createClient: makeClient, allowedRoot: outDir },
      );
      const scanText = JSON.stringify(scanResp);
      assert.ok(!scanText.includes(CANARY_GH));
      assert.ok(!scanText.includes(CANARY_RAM));
      assert.ok(scanText.includes("proc-mem"));

      const diffResp = await handleJsonRpcMessage(
        {
          jsonrpc: "2.0",
          id: 21,
          method: "tools/call",
          params: {
            name: "pointsafe_diff_points",
            arguments: { baseline_point_id: pBase.id, target_point_id: pTgt.id, fail_on_new_port: true },
          },
        },
        { createClient: makeClient, allowedRoot: outDir },
      );
      assert.equal(
        (diffResp?.result as { structuredContent: { policyPassed: boolean } }).structuredContent.policyPassed,
        false,
      );

      const reportOut = join(outDir, "nested", "out.html");
      const inspectResp = await handleJsonRpcMessage(
        {
          jsonrpc: "2.0",
          id: 22,
          method: "tools/call",
          params: {
            name: "pointsafe_inspect_point",
            arguments: {
              target_point_id: pTgt.id,
              baseline_point_id: pBase.id,
              include_proc_mem: true,
              include_explain: true,
              report_out: reportOut,
              report_format: "html",
            },
          },
        },
        { createClient: makeClient, allowedRoot: outDir },
      );
      assert.ok(!JSON.stringify(inspectResp).includes(CANARY_GH));
      assert.ok(!JSON.stringify(inspectResp).includes(CANARY_RAM));
      assert.ok(existsSync(reportOut));
      const html = readFileSync(reportOut, "utf8");
      assert.ok(!html.includes(CANARY_GH));
      assert.ok(!html.includes(CANARY_RAM));
      assert.ok(html.includes('role="tablist"'));
    } finally {
      rmSync(outDir, { recursive: true, force: true });
      await seedClient.close();
      await fake.close();
    }
  });

  it("persists contextual report agent memory, triage status, and history across MCP calls", async () => {
    const root = mkdtempSync(join(tmpdir(), "pointsafe-mcp-agent-"));
    try {
      const reportFile = join(root, "report.json");
      const dbPath = join(root, ".pointsafe", "mcp-agent.db");
      writeFileSync(reportFile, JSON.stringify(makeReport()), "utf8");
      const opts = { allowedRoot: root, agentDbPath: dbPath, allowLlm: false };

      const blocked = await handleJsonRpcMessage(
        {
          jsonrpc: "2.0",
          id: 30,
          method: "tools/call",
          params: {
            name: "pointsafe_agent_ask",
            arguments: { question: "summarize", report_path: "report.json", llm: true },
          },
        },
        opts,
      );
      assert.equal((blocked?.result as { isError: boolean }).isError, true);

      const ask1 = await handleJsonRpcMessage(
        {
          jsonrpc: "2.0",
          id: 31,
          method: "tools/call",
          params: {
            name: "pointsafe_agent_ask",
            arguments: { question: "explain PSF-002", report_path: "report.json", session_id: "ses_mcp", response_format: "json" },
          },
        },
        opts,
      );
      const a1 = (ask1?.result as { isError?: boolean; structuredContent: { intent: string; answer: string; turnCount: number } }).structuredContent;
      assert.equal((ask1?.result as { isError?: boolean }).isError, undefined);
      assert.equal(a1.intent, "finding");
      assert.ok(a1.answer.includes("5555666677778888"));
      assert.equal(a1.turnCount, 2);

      const mark = await handleJsonRpcMessage(
        {
          jsonrpc: "2.0",
          id: 32,
          method: "tools/call",
          params: {
            name: "pointsafe_agent_mark_finding",
            arguments: { fingerprint: "5555666677778888", status: "rotating", note: "SEC-42" },
          },
        },
        opts,
      );
      assert.equal((mark?.result as { structuredContent: { status: string; note: string } }).structuredContent.status, "rotating");

      const ask2 = await handleJsonRpcMessage(
        {
          jsonrpc: "2.0",
          id: 33,
          method: "tools/call",
          params: {
            name: "pointsafe_agent_ask",
            arguments: { question: "how do I fix it?", session_id: "ses_mcp", response_format: "json" },
          },
        },
        opts,
      );
      const a2 = (ask2?.result as { structuredContent: { intent: string; answer: string; turnCount: number } }).structuredContent;
      assert.equal(a2.intent, "follow-up");
      assert.ok(a2.answer.includes("PSF-002"));
      assert.ok(a2.answer.includes("status=rotating: SEC-42"));
      assert.equal(a2.turnCount, 4);

      const hist = await handleJsonRpcMessage(
        {
          jsonrpc: "2.0",
          id: 34,
          method: "tools/call",
          params: {
            name: "pointsafe_agent_history",
            arguments: { session_id: "ses_mcp", fingerprint: "5555666677778888", response_format: "json" },
          },
        },
        opts,
      );
      const h = (hist?.result as {
        structuredContent: {
          reports: unknown[];
          sessions: unknown[];
          statuses: { status: string }[];
          messages: unknown[];
          fingerprintHistory: unknown[];
        };
      }).structuredContent;
      assert.equal(h.reports.length, 1);
      assert.equal(h.sessions.length, 1);
      assert.equal(h.statuses[0]!.status, "rotating");
      assert.equal(h.messages.length, 4);
      assert.equal(h.fingerprintHistory.length, 1);

      const badMark = await handleJsonRpcMessage(
        {
          jsonrpc: "2.0",
          id: 35,
          method: "tools/call",
          params: { name: "pointsafe_agent_mark_finding", arguments: { fingerprint: "abc", status: "bogus" } },
        },
        opts,
      );
      assert.equal((badMark?.result as { isError: boolean }).isError, true);

      assert.ok(existsSync(dbPath));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("serves real newline-delimited JSON-RPC over spawned stdio (`dist/cli.js mcp`)", async () => {
    const cliJs = "dist/cli.js";
    if (!existsSync(cliJs)) return;
    const dir = mkdtempSync(join(tmpdir(), "pointsafe-mcp-stdio-"));
    try {
      const reportFile = join(dir, "sample.json");
      writeFileSync(reportFile, JSON.stringify(makeReport()), "utf8");

      const child = spawn(process.execPath, [cliJs, "mcp", "--root", dir, "--disable-llm"], {
        stdio: ["pipe", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (chunk) => {
        stdout += String(chunk);
      });
      child.stderr.on("data", (chunk) => {
        stderr += String(chunk);
      });

      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } }) + "\n");
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
      child.stdin.write("{broken json\n");
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n");
      child.stdin.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "pointsafe_explain_report", arguments: { report_path: reportFile, response_format: "json" } },
        }) + "\n",
      );
      child.stdin.end();

      const exitCode = await new Promise<number | null>((resolveExit) => child.once("close", resolveExit));
      assert.equal(exitCode, 0, `stderr=${stderr}`);
      const lines = stdout.trim().split(/\r?\n/).filter(Boolean);
      assert.equal(lines.length, 4, "notification must produce no stdout line");
      const responses = lines.map((l) => JSON.parse(l) as JsonRpcResponse);
      assert.equal(responses[0]!.id, 1);
      assert.equal(responses[1]!.error?.code, -32700);
      assert.equal(responses[2]!.id, 2);
      assert.equal((responses[2]!.result as { tools: unknown[] }).tools.length, 8);
      assert.equal(responses[3]!.id, 3);
      assert.equal(
        (responses[3]!.result as { structuredContent: { exposureStats: { totalFindings: number } } }).structuredContent.exposureStats.totalFindings,
        3,
      );
      assert.ok(stderr.includes("pointsafe-mcp-server ready on stdio"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

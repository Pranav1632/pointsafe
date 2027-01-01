import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import type { ChildProcess } from "node:child_process";
import { describe, it } from "node:test";
import { askReportAgent } from "../src/agent/assistant.js";
import {
  buildBoxdRunArgs,
  parseBoxdJsonOutput,
  runBoxdAgent,
  validateBoxdMachine,
  validateBoxdModel,
  validateBoxdSession,
  type BoxdSpawnFn,
} from "../src/agent/boxd.js";
import { AgentStore } from "../src/agent/store.js";
import { handleJsonRpcMessage } from "../src/mcp/server.js";
import type { PointSafeReport } from "../src/report/model.js";

function sampleReport(): PointSafeReport {
  return {
    schemaVersion: "1.0",
    tool: "pointsafe",
    toolVersion: "0.1.0",
    generatedAt: "2027-01-01T15:00:00.000Z",
    disclaimer: "PointSafe disclaimer.",
    mode: "scan",
    targetPointId: "pnt_boxd_test",
    riskLevel: "high",
    policyPassed: false,
    policyFailures: ["1 high finding"],
    timings: [
      {
        pointId: "pnt_boxd_test",
        role: "target",
        bootMs: 180,
        collectMs: 2200,
        airGap: { egressConfiguredFalse: true, networkId: "net_boxd", dnsBlocked: true, outboundBlocked: true },
        cleanup: { machineRemoved: true, disksRemoved: 1, disksLeft: [] },
      },
    ],
    totalWallMs: 2500,
    warnings: [],
    scan: {
      pointId: "pnt_boxd_test",
      totalScannedCandidates: 12,
      counts: { critical: 0, high: 1, medium: 0, low: 0 },
      findings: [
        {
          id: "PSF-001",
          ruleId: "env-secret-assignment",
          title: "Sensitive Environment/Config Assignment",
          severity: "high",
          source: "proc-mem",
          location: "proc:pid=15(awk)/mem:anon",
          redactedPreview: "Live****...8wT5",
          fingerprint: "84f7c695c4db4f86",
          description: "RAM-only credential.",
        },
      ],
    },
  };
}

function makeFakeSpawn(
  behavior: { stdout?: string; stderr?: string; code?: number; delayMs?: number },
  onSpawn?: (cmd: string, args: readonly string[], opts: { shell: false }, stdinData: () => string) => void,
): BoxdSpawnFn {
  return (cmd, args, opts) => {
    const child = new EventEmitter() as unknown as ChildProcess & EventEmitter;
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    let capturedStdin = "";
    stdin.on("data", (chunk) => {
      capturedStdin += String(chunk);
    });
    (child as unknown as Record<string, unknown>)["stdin"] = stdin;
    (child as unknown as Record<string, unknown>)["stdout"] = stdout;
    (child as unknown as Record<string, unknown>)["stderr"] = stderr;
    (child as unknown as Record<string, unknown>)["kill"] = () => {
      child.emit("close", 143);
      return true;
    };
    onSpawn?.(cmd, args, opts, () => capturedStdin);
    setTimeout(() => {
      if (behavior.stdout) stdout.write(behavior.stdout);
      if (behavior.stderr) stderr.write(behavior.stderr);
      stdout.end();
      stderr.end();
      child.emit("close", behavior.code ?? 0);
    }, behavior.delayMs ?? 5);
    return child;
  };
}

describe("boxd-codex opt-in agent adapter", () => {
  it("validates machine, session, harness, and model against flag/shell injection", () => {
    assert.equal(validateBoxdMachine("weak-frost"), "weak-frost");
    assert.throws(() => validateBoxdMachine("--help"), /Invalid --boxd-machine/);
    assert.throws(() => validateBoxdMachine("vm; rm -rf /"), /Invalid --boxd-machine/);
    assert.equal(validateBoxdSession("3d9e3e9f51a744debb4eb10662d69827"), "3d9e3e9f51a744debb4eb10662d69827");
    assert.throws(() => validateBoxdSession("--evil"), /Invalid --boxd-session/);
    assert.equal(validateBoxdModel("gpt-5-codex"), "gpt-5-codex");
    assert.throws(() => validateBoxdModel("bad model;id"), /Invalid --model/);
    assert.throws(
      () => buildBoxdRunArgs({ machine: "weak-frost", harness: "bash" as never, prompt: "hi" }),
      /Invalid --boxd-harness/,
    );
  });

  it("builds safe stdin-only argv with shell=false, --max-steps 1, and optional session/model", () => {
    const args = buildBoxdRunArgs({
      machine: "weak-frost",
      harness: "codex",
      session: "3d9e3e9f51a744debb4eb10662d69827",
      model: "codex-default",
      prompt: "secret-free redacted prompt",
      timeoutMs: 45_000,
    });
    assert.deepEqual(args.slice(0, 5), ["agent", "run", "weak-frost", "codex", "-"]);
    assert.ok(args.includes("--json"));
    assert.ok(args.includes("--max-steps"));
    assert.equal(args[args.indexOf("--max-steps") + 1], "1");
    assert.equal(args[args.indexOf("--timeout") + 1], "45");
    assert.equal(args[args.indexOf("--session") + 1], "3d9e3e9f51a744debb4eb10662d69827");
    assert.equal(args[args.indexOf("--model") + 1], "codex-default");
    assert.ok(!args.includes("secret-free redacted prompt"), "prompt must never appear in argv");
    assert.ok(!args.includes("--keep"), "ephemeral run must not keep unwanted sessions");
  });

  it("parses boxd JSON replies, rejects failed turns/non-JSON, and sanitizes control/secret output", () => {
    const ok = parseBoxdJsonOutput(
      JSON.stringify({
        reply: "Rotate PSF-001.\u001b[31m ghp_BOXDTST7x9K2mP4qR6sT8uV0wY1zA3bC",
        status: "done",
        session: { id: "3d9e3e9f", model: "codex-0.180" },
      }),
      "codex",
    );
    assert.equal(ok.sessionId, "3d9e3e9f");
    assert.equal(ok.model, "codex-0.180");
    assert.ok(!ok.text.includes("\u001b"));
    assert.ok(!ok.text.includes("ghp_BOXDTST7x9K2mP4qR6sT8uV0wY1zA3bC"));

    assert.throws(
      () => parseBoxdJsonOutput(JSON.stringify({ status: "failed", error: "quota exceeded" }), "codex"),
      /ended with "failed"/,
    );
    assert.throws(() => parseBoxdJsonOutput("plain text not json", "codex"), /non-JSON/);
  });

  it("runs via spawnImpl with shell=false, pipes redacted prompt on stdin, and scrubs exit errors", async () => {
    let seenCmd = "";
    let seenShell: boolean | undefined;
    let getStdin: () => string = () => "";
    const out = await runBoxdAgent({
      machine: "weak-frost",
      prompt: "Check PSF-001 DB_PASSWORD=BoxdCanaryPass9988!",
      spawnImpl: makeFakeSpawn(
        { stdout: JSON.stringify({ reply: "Rotate fingerprint 84f7c695c4db4f86.", status: "done", session_id: "ses_b1" }) },
        (cmd, _args, opts, stdinGetter) => {
          seenCmd = cmd;
          seenShell = opts.shell;
          getStdin = stdinGetter;
        },
      ),
    });
    assert.equal(seenCmd, "boxd");
    assert.equal(seenShell, false);
    assert.ok(!getStdin().includes("BoxdCanaryPass9988!"), "stdin prompt must be redacted before sending");
    assert.equal(out.sessionId, "ses_b1");
    assert.equal(out.text, "Rotate fingerprint 84f7c695c4db4f86.");

    await assert.rejects(
      () =>
        runBoxdAgent({
          machine: "weak-frost",
          prompt: "test",
          spawnImpl: makeFakeSpawn({ code: 1, stderr: "auth error bxd_FAKEERROR1234567890123456" }),
        }),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.ok(!err.message.includes("bxd_FAKEERROR1234567890123456"));
        return true;
      },
    );

    // EPIPE emitted on stdin when boxd exits early must not crash the process.
    const epipeSpawn: BoxdSpawnFn = () => {
      const child = new EventEmitter() as unknown as ChildProcess & EventEmitter;
      const stdin = new PassThrough();
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      (child as unknown as Record<string, unknown>)["stdin"] = stdin;
      (child as unknown as Record<string, unknown>)["stdout"] = stdout;
      (child as unknown as Record<string, unknown>)["stderr"] = stderr;
      (child as unknown as Record<string, unknown>)["kill"] = () => true;
      setTimeout(() => {
        stdin.emit("error", Object.assign(new Error("write EPIPE"), { code: "EPIPE" }));
        stderr.write("not signed in");
        stderr.end();
        stdout.end();
        child.emit("close", 1);
      }, 2);
      return child;
    };
    await assert.rejects(() => runBoxdAgent({ machine: "weak-frost", prompt: "hi", spawnImpl: epipeSpawn }), /not signed in/);
  });

  it("integrates with askReportAgent + SQLite persistence and stays blocked by MCP --disable-llm", async () => {
    const store = new AgentStore(":memory:");
    await assert.rejects(
      () =>
        askReportAgent(store, {
          report: sampleReport(),
          question: "explain PSF-001",
          llm: true,
          provider: "boxd-codex",
          env: {},
        }),
      /requires --boxd-machine/,
    );

    const ans = await askReportAgent(store, {
      report: sampleReport(),
      sessionId: "ses_boxd",
      question: "explain PSF-001",
      llm: true,
      provider: "boxd-codex",
      boxdMachine: "weak-frost",
      boxdSpawnImpl: makeFakeSpawn({
        stdout: JSON.stringify({
          reply: "PSF-001 is a live RAM-only secret in awk. Rotate it immediately.",
          status: "done",
          session: { id: "3d9e3e9f51a744debb4eb10662d69827", model: "codex-0.180" },
        }),
      }),
    });
    assert.equal(ans.mode, "llm");
    assert.equal(ans.provider, "boxd-codex");
    assert.equal(ans.boxdSessionId, "3d9e3e9f51a744debb4eb10662d69827");
    assert.equal(store.getSessionMessages("ses_boxd").length, 2);
    assert.equal(store.getSessionMessages("ses_boxd")[1]?.mode, "llm");
    store.close();

    const blocked = await handleJsonRpcMessage(
      {
        jsonrpc: "2.0",
        id: 99,
        method: "tools/call",
        params: {
          name: "pointsafe_agent_ask",
          arguments: { question: "explain", llm: true, provider: "boxd-codex", boxd_machine: "weak-frost" },
        },
      },
      { allowLlm: false },
    );
    assert.equal((blocked?.result as { isError: boolean }).isError, true);
  });
});

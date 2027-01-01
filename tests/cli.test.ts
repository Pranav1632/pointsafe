import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";
import { connect } from "virtax";
import { control } from "virtax/testing";
import { isEntrypoint, parseArgs, resolveInvocation, runPointSafe } from "../src/cli.js";

function b64(text: string): string {
  return Buffer.from(text, "utf8").toString("base64");
}

const CLEAN_OUTPUT = [
  "PS|HOST|candidate",
  "PS|OS|Alpine Linux v3.21",
  "PS|KERNEL|6.18.0-virtax",
  "PS|ARCH|x86_64",
  "PS|AIRGAP|true|true",
  "PS|PKG|apk|busybox-1.37|installed",
  `PS|PROC|1|httpd|0|4096|/bin/busybox|${b64("httpd -f -p 8080")}`,
  "PS|PORT|tcp|00000000:1F90",
  "PS|FILE|/etc/app.conf|23|644|sha_base",
  `PS|SECCAND|file|/etc/app.conf|644|${b64("env=staging\nport=8080\n")}`,
  "PS|AUTHKEYS|0",
  "PS|DONE|OK",
].join("\n");

describe("PointSafe CLI argument parsing and target resolution", () => {
  it("parses value flags in both --flag value and --flag=value forms plus booleans", () => {
    const parsed = parseArgs([
      "diff",
      "pnt_base",
      "pnt_target",
      "--format=json",
      "--out",
      "reports/out.json",
      "--fail-on=high",
      "--fail-on-new-port",
      "--fail-on-new-suid",
      "--include-proc-mem",
      "--network=airgap-custom",
    ]);
    assert.equal(parsed.command, "diff");
    assert.deepEqual(parsed.positionals, ["pnt_base", "pnt_target"]);
    assert.equal(parsed.format, "json");
    assert.equal(parsed.out, "reports/out.json");
    assert.equal(parsed.failOn, "high");
    assert.equal(parsed.failOnNewPort, true);
    assert.equal(parsed.failOnNewSuid, true);
    assert.equal(parsed.includeProcMem, true);
    assert.equal(parsed.network, "airgap-custom");
    assert.equal(parsed.keep, false);
    assert.equal(parsed.help, false);

    const inspect = parseArgs(["inspect", "pnt_target", "--baseline", "pnt_base", "--keep", "_h"]);
    // Unknown positional is preserved for resolveInvocation to reject, not silently dropped.
    assert.equal(inspect.baseline, "pnt_base");
    assert.equal(inspect.keep, true);
    assert.deepEqual(inspect.positionals, ["pnt_target", "_h"]);
  });

  it("rejects missing values, empty --flag= values, unknown flags, and invalid enums with sanitized errors", () => {
    assert.throws(() => parseArgs(["scan", "pnt_a", "--format"]), /Missing value for --format/);
    assert.throws(() => parseArgs(["scan", "pnt_a", "--format="]), /Missing value for --format/);
    assert.throws(() => parseArgs(["scan", "pnt_a", "--format", "--keep"]), /Missing value for --format/);
    assert.throws(() => parseArgs(["scan", "pnt_a", "--out"]), /Missing value for --out/);
    assert.throws(() => parseArgs(["scan", "pnt_a", "--baseline", ""]), /Missing value for --baseline/);

    assert.throws(() => parseArgs(["scan", "pnt_a", "--bogus"]), /Unknown flag "--bogus"/);
    assert.throws(
      () => parseArgs(["scan", "pnt_a", "--bad\x1b[31mflag"]),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.ok(!err.message.includes("\x1b"), "ANSI escape must be stripped from flag errors");
        return true;
      },
    );

    assert.throws(
      () => parseArgs(["scan", "pnt_a", "--format", "xml"]),
      /Unsupported --format "xml"/,
    );
    assert.throws(
      () => parseArgs(["scan", "pnt_a", "--format", "ghp_CLITEST7x9K2mP4qR6sT8uV0wY1zA3bC5"]),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.ok(!err.message.includes("ghp_CLITEST7x9K2mP4qR6sT8uV0wY1zA3bC5"));
        return true;
      },
    );
    assert.throws(
      () => parseArgs(["scan", "pnt_a", "--fail-on", "severe"]),
      /Invalid --fail-on severity "severe"/,
    );
  });

  it("resolves valid invocations and rejects missing/extra positionals or unknown commands", () => {
    assert.deepEqual(resolveInvocation(parseArgs(["diff", "pnt_b", "pnt_t"])), {
      mode: "diff",
      baselinePointId: "pnt_b",
      targetPointId: "pnt_t",
    });
    assert.deepEqual(resolveInvocation(parseArgs(["scan", "pnt_t"])), {
      mode: "scan",
      targetPointId: "pnt_t",
    });
    assert.deepEqual(resolveInvocation(parseArgs(["inspect", "pnt_t", "--baseline", "pnt_b"])), {
      mode: "inspect",
      baselinePointId: "pnt_b",
      targetPointId: "pnt_t",
    });
    assert.deepEqual(resolveInvocation(parseArgs(["inspect", "pnt_t"])), {
      mode: "inspect",
      targetPointId: "pnt_t",
    });

    assert.throws(() => resolveInvocation(parseArgs(["diff", "pnt_b"])), /Usage: pointsafe diff/);
    assert.throws(() => resolveInvocation(parseArgs(["diff", "pnt_b", "pnt_t", "extra"])), /Usage: pointsafe diff/);
    assert.throws(() => resolveInvocation(parseArgs(["scan"])), /Usage: pointsafe scan/);
    assert.throws(() => resolveInvocation(parseArgs(["scan", "pnt_t", "extra"])), /Usage: pointsafe scan/);
    assert.throws(
      () => resolveInvocation(parseArgs(["inspect", "pnt_t", "extra"])),
      /Usage: pointsafe inspect/,
    );
    assert.throws(
      () => resolveInvocation(parseArgs(["bogus", "pnt_t"])),
      /Unknown command "bogus"/,
    );
    assert.throws(() => resolveInvocation(parseArgs([])), /Unknown command/);

    const explainArgs = parseArgs([
      "explain",
      "reports/live-report.json",
      "--format=markdown",
      "--llm",
      "--provider=anthropic",
      "--model=claude-test",
      "--base-url=https://proxy.example.com",
    ]);
    assert.equal(explainArgs.command, "explain");
    assert.deepEqual(explainArgs.positionals, ["reports/live-report.json"]);
    assert.equal(explainArgs.format, "markdown");
    assert.equal(explainArgs.llm, true);
    assert.equal(explainArgs.provider, "anthropic");
    assert.equal(explainArgs.model, "claude-test");
    assert.equal(explainArgs.baseUrl, "https://proxy.example.com");
    assert.throws(() => parseArgs(["explain", "r.json", "--provider", "gemini"]), /Invalid --provider/);

    const mcpArgs = parseArgs(["mcp", "--root=reports", "--db=.pointsafe/test.db", "--disable-llm"]);
    assert.equal(mcpArgs.command, "mcp");
    assert.equal(mcpArgs.root, "reports");
    assert.equal(mcpArgs.dbPath, ".pointsafe/test.db");
    assert.equal(mcpArgs.disableLlm, true);

    const agentArgs = parseArgs([
      "agent",
      "ask",
      "summarize",
      "risks",
      "--report=reports/mock-report.json",
      "--session=ses_cli",
      "--db=.pointsafe/cli.db",
      "--note=ticket-7",
      "--llm",
      "--provider=ollama",
      "--model=llama3.2",
      "--format=json",
    ]);
    assert.equal(agentArgs.command, "agent");
    assert.deepEqual(agentArgs.positionals, ["ask", "summarize", "risks"]);
    assert.equal(agentArgs.reportRef, "reports/mock-report.json");
    assert.equal(agentArgs.sessionId, "ses_cli");
    assert.equal(agentArgs.dbPath, ".pointsafe/cli.db");
    assert.equal(agentArgs.note, "ticket-7");
    assert.equal(agentArgs.llm, true);
    assert.equal(agentArgs.provider, "ollama");
    assert.equal(agentArgs.model, "llama3.2");
    assert.equal(agentArgs.format, "json");

    const boxdArgs = parseArgs([
      "agent",
      "ask",
      "explain",
      "PSF-001",
      "--llm",
      "--provider=boxd-codex",
      "--boxd-machine=weak-frost",
      "--boxd-session=3d9e3e9f51a744debb4eb10662d69827",
      "--boxd-harness=codex",
    ]);
    assert.equal(boxdArgs.provider, "boxd-codex");
    assert.equal(boxdArgs.boxdMachine, "weak-frost");
    assert.equal(boxdArgs.boxdSession, "3d9e3e9f51a744debb4eb10662d69827");
    assert.equal(boxdArgs.boxdHarness, "codex");
    assert.throws(
      () => parseArgs(["agent", "ask", "hi", "--boxd-harness=bash"]),
      /Invalid --boxd-harness/,
    );

    const offlineArgs = parseArgs([
      "inspect",
      "pnt_target",
      "--baseline",
      "pnt_base",
      "--offline-disk",
      "--inspector-image=docker.io/library/alpine:3.21",
    ]);
    assert.equal(offlineArgs.offlineDisk, true);
    assert.equal(offlineArgs.inspectorImage, "docker.io/library/alpine:3.21");
  });

  it("isEntrypoint matches the real module path only and handles Windows/missing paths safely", () => {
    const self = fileURLToPath(import.meta.url);
    assert.equal(isEntrypoint(self, import.meta.url), true);
    assert.equal(isEntrypoint("", import.meta.url), false);
    assert.equal(isEntrypoint(self, "https://example.com/cli.js"), false);
    assert.equal(
      isEntrypoint(fileURLToPath(import.meta.url).replace(/cli\.test\.ts$/, "other.ts"), import.meta.url),
      false,
    );
    assert.equal(isEntrypoint("Z:\\definitely-missing\\cli.ts", "file:///C:/cli.js"), false);
  });
});

describe("PointSafe runPointSafe guards and abort cleanup", () => {
  it("rejects pre-aborted signals and diff without a baseline before touching the cluster", async () => {
    const fake = await control();
    const client = await connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_fake_test_key" });
    try {
      const controller = new AbortController();
      controller.abort(new Error("pre-aborted"));
      await assert.rejects(
        () => runPointSafe(client, { mode: "scan", targetPointId: "pnt_any", signal: controller.signal }),
        /aborted before start/i,
      );
      await assert.rejects(
        () => runPointSafe(client, { mode: "diff", targetPointId: "pnt_any" }),
        /requires a baseline/i,
      );
      assert.equal((fake.state.networks as Map<string, unknown>).size, 0, "no inspection network created");
      assert.equal((fake.state.machines as Map<string, unknown>).size, 0, "no clone created");
    } finally {
      await client.close();
      await fake.close();
    }
  });

  it("aborts an in-flight inspection, removes clones/disks, and cleans the inspection network", async () => {
    const controller = new AbortController();
    let abortedOnce = false;
    let rmCalls = 0;
    const fake = await control({
      exec: (exec) => {
        if (exec.command[0] === "rm") {
          rmCalls++;
          return { code: 0 };
        }
        if (!abortedOnce) {
          abortedOnce = true;
          controller.abort(new Error("operator abort"));
        }
        return new Promise((resolve) => {
          setTimeout(() => resolve({ code: 0, output: CLEAN_OUTPUT }), 80);
        });
      },
    });
    const client = await connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_fake_test_key" });
    try {
      const seedNet = await client.network.create({ name: "abort-seed-net" });
      const boot = await client.image.oci("docker.io/library/alpine:3.21", { name: "abort-boot" });
      const m = await client.machine.create(
        { name: "abort-seed-vm", from: boot, devices: [client.machine.device.net({ name: "eth0", network: seedNet })] },
        { wait: true },
      );
      if (!("arrived" in m)) throw new Error("seed VM failed");
      const pt = await client.machine.capture(m.arrived, { name: "abort-point" }, { wait: true });

      const machinesBefore = (await client.machine.list()).length;
      const disksBefore = (await client.disk.list()).length;

      await assert.rejects(() =>
        runPointSafe(client, {
          mode: "scan",
          targetPointId: pt.id,
          config: { inspectNetworkName: "abort-airgap-net" },
          signal: controller.signal,
        }),
      );

      assert.equal((await client.machine.list()).length, machinesBefore, "clone must be removed after abort");
      assert.equal((await client.disk.list()).length, disksBefore, "copied disks must be removed after abort");
      const remaining = await client.network.list({ labels: { "pointsafe/role": "airgap" } });
      assert.equal(
        remaining.length,
        0,
        "per-clone inspection network must be removed after abort",
      );
      assert.ok(rmCalls >= 1, "collector cleanup rm -f must still run after abort");
    } finally {
      await client.close();
      await fake.close();
    }
  });
});

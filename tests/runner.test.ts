import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { connect } from "virtax";
import { control } from "virtax/testing";
import { formatReport, runPointSafe } from "../src/cli.js";

function b64(text: string): string {
  return Buffer.from(text, "utf8").toString("base64");
}

// Synthetic test-only canary secrets to prove detection + zero leakage across all formats.
const CANARY_GH = "ghp_MOCKTEST7x9K2mP4qR6sT8uV0wY1zA3bC5";
const CANARY_CFG = "CfgMockCanary_9kP2xQ7vL4nR8wT";
const CANARY_ENV = "EnvMockCanary_3zM6nB9vC2xL5kJ";

function makeFakeStdout(role: "baseline" | "target"): string {
  if (role === "baseline") {
    return [
      "PS|HOST|golden-base",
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
  }
  return [
    "PS|HOST|candidate-v2",
    "PS|OS|Alpine Linux v3.21",
    "PS|KERNEL|6.18.0-virtax",
    "PS|ARCH|x86_64",
    "PS|AIRGAP|true|true",
    "PS|PKG|apk|busybox-1.37|installed",
    "PS|PKG|apk|curl-8.12|installed",
    `PS|PROC|1|httpd|0|4096|/bin/busybox|${b64("httpd -f -p 8080")}`,
    `PS|PROC|55|worker|0|8192|/usr/local/bin/worker|${b64("worker --listen 9099")}`,
    `PS|SECCAND|proc-environ|pid=55:worker|${b64(`PATH=/usr/bin\0RUNTIME_API_KEY=${CANARY_ENV}\0`)}`,
    "PS|PORT|tcp|00000000:1F90",
    "PS|PORT|tcp|00000000:238B",
    "PS|FILE|/etc/app.conf|58|644|sha_tgt",
    `PS|SECCAND|file|/etc/app.conf|644|${b64(`env=prod\nport=8080\nDB_SECRET=${CANARY_CFG}\n`)}`,
    "PS|FILE|/app/.env|48|644|sha_env",
    `PS|SECCAND|file|/app/.env|644|${b64(`GITHUB_TOKEN=${CANARY_GH}\n`)}`,
    "PS|SUID|/usr/local/bin/worker",
    "PS|AUTHKEYS|1",
    "PS|DONE|OK",
  ].join("\n");
}

describe("PointSafe end-to-end (virtax/testing wire-level fake)", () => {
  it("inspects baseline vs target Points air-gapped, detects leaks, redacts all formats, and cleans up", async () => {
    let basePointId = "";
    let targetPointId = "";
    const seenExecMachines: string[] = [];

    const fake = await control({
      exec: (exec) => {
        if (exec.command[0] === "rm") return { code: 0 };
        seenExecMachines.push(exec.machine);
        const m = fake.state.machines.get(exec.machine);
        const src = m?.labels?.["pointsafe/source-point"];
        // Verify at the wire level that the clone was created with egress strictly disabled.
        const devices = m?.shape?.devices ?? [];
        for (const d of devices) {
          if (d?.net) {
            const egress = d.net.egress;
            const disabled = egress?.everything === false || egress?.egress === false;
            assert.equal(disabled, true, `Clone ${exec.machine} net device did not disable egress: ${JSON.stringify(egress)}`);
          }
        }
        return {
          code: 0,
          output: makeFakeStdout(src === basePointId ? "baseline" : "target"),
        };
      },
    });

    const client = await connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_fake_test_key" });
    try {
      const seedNet = await client.network.create({ name: "seed-net" });
      const boot = await client.image.oci("docker.io/library/alpine:3.21", { name: "seed-boot" });
      const mBase = await client.machine.create(
        { name: "golden", from: boot, devices: [client.machine.device.net({ name: "eth0", network: seedNet })] },
        { wait: true },
      );
      if (!("arrived" in mBase)) throw new Error("seed VM failed");

      const pBase = await client.machine.capture(mBase.arrived, { name: "baseline" }, { wait: true });
      const pTarget = await client.machine.capture(mBase.arrived, { name: "target" }, { wait: true });
      basePointId = pBase.id;
      targetPointId = pTarget.id;

      // Capture snapshot of machine/disk counts before PointSafe runs.
      const machinesBefore = (await client.machine.list()).length;
      const disksBefore = (await client.disk.list()).length;
      const pointsBefore = (await client.point.list()).length;

      const report = await runPointSafe(client, {
        mode: "inspect",
        baselinePointId: basePointId,
        targetPointId: targetPointId,
        config: { failOn: "high", failOnNewPort: true, failOnNewSuid: true },
      });

      assert.equal(report.policyPassed, false);
      assert.equal(report.riskLevel, "critical");
      assert.equal(report.timings.length, 2);
      assert.ok(seenExecMachines.length === 2);

      // Strict PointDiff assertions (ensures baseline vs target were truly distinct).
      assert.ok(report.diff);
      assert.equal(report.diff.files.added.length, 1);
      assert.equal(report.diff.files.modified.length, 1);
      assert.equal(report.diff.packages.added.length, 1);
      assert.equal(report.diff.processes.added.length, 1);
      assert.equal(report.diff.listeningPorts.added.length, 1);
      assert.equal(report.diff.listeningPorts.added[0]!.port, 9099);
      assert.deepEqual(report.diff.suid.added, ["/usr/local/bin/worker"]);
      assert.equal(report.diff.authorizedKeysDelta, 1);
      assert.equal(report.diff.summary.hasRiskyDrift, true);

      // Every clone used its own isolated private network with egress: false and cleaned up cleanly.
      const networkIds = new Set(report.timings.map((t) => t.airGap.networkId));
      assert.equal(networkIds.size, 2, "baseline and target clones must NEVER share the same network");
      for (const t of report.timings) {
        assert.equal(t.airGap.egressConfiguredFalse, true);
        assert.equal(t.cleanup.machineRemoved, true);
        assert.equal(t.cleanup.disksLeft.length, 0);
      }
      assert.equal(
        (await client.network.list({ labels: { "pointsafe/role": "airgap" } })).length,
        0,
        "both per-clone air-gap networks must be removed after inspection",
      );

      // Verify zero leaked ephemeral VMs/disks and untouched Points.
      assert.equal((await client.machine.list()).length, machinesBefore);
      assert.equal((await client.disk.list()).length, disksBefore);
      assert.equal((await client.point.list()).length, pointsBefore);

      // Verify zero raw canary secrets in ALL 5 report formats.
      for (const fmt of ["text", "json", "markdown", "html", "sarif"] as const) {
        const rendered = formatReport(report, fmt);
        assert.ok(!rendered.includes(CANARY_GH), `${fmt} leaked CANARY_GH`);
        assert.ok(!rendered.includes(CANARY_CFG), `${fmt} leaked CANARY_CFG`);
        assert.ok(!rendered.includes(CANARY_ENV), `${fmt} leaked CANARY_ENV`);
      }

      // Verify SARIF parses cleanly as v2.1.0.
      const sarifObj = JSON.parse(formatReport(report, "sarif")) as { version: string; runs: { results: unknown[] }[] };
      assert.equal(sarifObj.version, "2.1.0");
      assert.ok(sarifObj.runs[0]!.results.length >= 3);
    } finally {
      await client.close();
      await fake.close();
    }
  });

  it("cleans up ephemeral clone & copied disks even when collector execution fails", async () => {
    const commands: string[][] = [];
    const fake = await control({
      exec: (exec) => {
        commands.push([...exec.command]);
        if (exec.command[0] === "rm") return { code: 0 };
        return { code: 127, errors: "simulated guest collector failure" };
      },
    });
    const client = await connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_fake_test_key" });
    try {
      const seedNet = await client.network.create({ name: "err-net" });
      const boot = await client.image.oci("docker.io/library/alpine:3.21", { name: "err-boot" });
      const m = await client.machine.create(
        { name: "err-vm", from: boot, devices: [client.machine.device.net({ name: "eth0", network: seedNet })] },
        { wait: true },
      );
      if (!("arrived" in m)) throw new Error("seed VM failed");
      const pt = await client.machine.capture(m.arrived, { name: "err-pt" }, { wait: true });

      const machinesBefore = (await client.machine.list()).length;
      const disksBefore = (await client.disk.list()).length;

      await assert.rejects(() => runPointSafe(client, { mode: "scan", targetPointId: pt.id }));

      assert.equal((await client.machine.list()).length, machinesBefore, "Leaked clone VM after failure!");
      assert.equal((await client.disk.list()).length, disksBefore, "Leaked copied disk after failure!");
      assert.ok(
        commands.some((c) => c[0] === "rm" && c[1] === "-f" && c[2] === "/tmp/.pointsafe-collect.sh"),
        "collector finally block must remove the uploaded script after exec failure",
      );
    } finally {
      await client.close();
      await fake.close();
    }
  });
});

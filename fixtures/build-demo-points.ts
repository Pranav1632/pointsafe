import { mkdirSync, writeFileSync } from "node:fs";
import { connect, MiB } from "virtax";
import { formatReport, runPointSafe } from "../src/cli.js";

/**
 * Live Virtax end-to-end fixture & verification proof.
 *
 * 1. Boots a clean Alpine 3.21 OCI microVM on Virtax (`golden-base`).
 * 2. Captures `baselinePoint` (clean config, single HTTP server process).
 * 3. Mutates the VM with synthetic canary drift & fake secrets:
 *    - modifies /etc/app.conf (adds fake DB_PASSWORD)
 *    - writes /app/.env with fake GitHub token + fake AWS key
 *    - drops a dummy SSH private key filename & header
 *    - launches a live process with a secret ONLY in /proc/PID/environ listening on TCP 9099
 *    - marks a tiny helper file SUID and adds a cron file
 * 4. Captures `targetPoint`.
 * 5. Runs `pointsafe inspect` (air-gapped clones with `egress: false`).
 * 6. Asserts detections, air-gap, ZERO raw canary leakage across all formats, and ZERO leftover VMs/disks.
 */
async function main(): Promise<void> {
  const FAKE_GH = ["ghp", "_LIVEPROOF7x9K2mP4qR6sT8uV0wY1zA3bC"].join("");
  const FAKE_AWS = ["AKIA", "IOSFODNN7LIVEPRO"].join("");
  const FAKE_LIVE_ENV = ["LiveEnvCanary", "_9kP2xQ7vL4nR8wT5"].join("");
  const FAKE_RAM_ONLY = ["LiveRamOnly", "_7mQ2xP9vL4nR8wT5"].join("");
  const FAKE_CFG_DB = ["LiveCfgPass", "_4mN7pQ2rS8tU1vW"].join("");
  const FAKE_PEM_BODY = "MIIEpAIBAAKCAQEAFAKELIVEPROOFBODY";

  const client = await connect();
  const createdNets: string[] = [];
  const createdPoints: string[] = [];
  let seedVmId: string | undefined;

  try {
    const net = await client.network.create({ name: "pointsafe-fixture-net" });
    createdNets.push(net.id);

    const boot = await client.image.oci("docker.io/library/alpine:3.21", { name: "pointsafe-fixture-boot" });
    const arrival = await client.machine.create(
      {
        name: "pointsafe-fixture-vm",
        from: boot,
        cpus: 1,
        memory: MiB(512),
        args: ["sh", "-c", "mkdir -p /app && sleep 3600"],
        devices: [client.machine.device.net({ name: "eth0", network: net, egress: true })],
      },
      { wait: true },
    );
    if (!("arrived" in arrival)) throw new Error("Failed to start fixture VM");
    if (arrival.arrived.kind !== "oci") throw new Error("Expected OCI fixture VM");
    const vm = arrival.arrived;
    seedVmId = vm.id;

    // Clean baseline state
    const baseSetup = await client.machine.exec(
      vm,
      [
        "sh",
        "-c",
        "set -eu\nmkdir -p /app /etc /root/.ssh\nprintf 'mode=production\\nport=8080\\n' > /etc/app.conf\nprintf 'ok\\n' > /app/index.html\n",
      ],
      { user: "0" },
    );
    if (baseSetup.code !== 0) {
      throw new Error(`Baseline setup failed (exit ${baseSetup.code}): ${new TextDecoder().decode(baseSetup.errors)}`);
    }

    const baselinePoint = await client.machine.capture(vm, { name: "pointsafe-demo-baseline" }, { wait: true });
    createdPoints.push(baselinePoint.id);
    console.log(`Captured baseline Point: ${baselinePoint.id}`);

    // Mutate state with synthetic drift + FAKE canary secrets (disk + live /proc environ).
    // Use newline-separated commands (NOT `&& ... &`) so every file write completes before
    // the background listener launches.
    const mutateScript = [
      "set -eu",
      "mkdir -p /app /root/.ssh /usr/local/bin /etc/cron.d",
      `printf 'mode=production\\nport=8080\\nDB_PASSWORD=${FAKE_CFG_DB}\\n' > /etc/app.conf`,
      `printf 'GITHUB_TOKEN=${FAKE_GH}\\nAWS_ACCESS_KEY_ID=${FAKE_AWS}\\n' > /app/.env`,
      `printf '-----BEGIN RSA PRIVATE KEY-----\\n${FAKE_PEM_BODY}\\n-----END RSA PRIVATE KEY-----\\n' > /root/.ssh/id_ed25519`,
      "chmod 600 /root/.ssh/id_ed25519",
      "cp /bin/busybox /usr/local/bin/ps-rogue",
      "chmod 4755 /usr/local/bin/ps-rogue",
      "printf '* * * * * root true\\n' > /etc/cron.d/pointsafe-demo",
      `env RUNTIME_API_KEY=${FAKE_LIVE_ENV} sh -c 'while true; do nc -l -p 9099 >/dev/null 2>&1; done' </dev/null >/dev/null 2>&1 &`,
      `sh -c 'printf "RAM_ONLY_API_KEY=%s\\n" "$1"' _ '${FAKE_RAM_ONLY}' | awk '{ buf=$0; system("sleep 3600") }' >/dev/null 2>&1 &`,
      "sleep 1",
      "ls -l /etc/app.conf /app/.env /root/.ssh/id_ed25519 /usr/local/bin/ps-rogue /etc/cron.d/pointsafe-demo",
    ].join("\n");

    const mutSetup = await client.machine.exec(vm, ["sh", "-c", mutateScript], { user: "0" });
    if (mutSetup.code !== 0) {
      throw new Error(`Mutation setup failed (exit ${mutSetup.code}): ${new TextDecoder().decode(mutSetup.errors)}`);
    }
    console.log("Mutation setup output:\n" + new TextDecoder().decode(mutSetup.output));

    const targetPoint = await client.machine.capture(vm, { name: "pointsafe-demo-target" }, { wait: true });
    createdPoints.push(targetPoint.id);
    console.log(`Captured target Point  : ${targetPoint.id}`);

    // Stop seed VM before inspecting to prove Points are standalone and untouched.
    await client.machine.stop(vm, { force: true, wait: true });
    await client.machine.remove(vm, { disks: "all" });
    seedVmId = undefined;

    const machinesBefore = (await client.machine.list()).length;
    const disksBefore = (await client.disk.list()).length;

    // Run PointSafe inspect across both Points inside air-gapped clones (including bounded /proc/PID/mem).
    const report = await runPointSafe(client, {
      mode: "inspect",
      baselinePointId: baselinePoint.id,
      targetPointId: targetPoint.id,
      config: { failOn: "high", failOnNewPort: true, failOnNewSuid: true, includeProcMem: true },
    });

    const formats = ["text", "json", "markdown", "html", "sarif"] as const;
    mkdirSync("reports", { recursive: true });
    for (const fmt of formats) {
      const rendered = formatReport(report, fmt);
      const ext = fmt === "markdown" ? "md" : fmt === "text" ? "txt" : fmt;
      writeFileSync(`reports/live-report.${ext}`, rendered, "utf8");

      for (const secret of [FAKE_GH, FAKE_AWS, FAKE_LIVE_ENV, FAKE_RAM_ONLY, FAKE_CFG_DB, FAKE_PEM_BODY]) {
        if (rendered.includes(secret)) {
          throw new Error(`SECURITY FAILURE: raw canary leaked into ${fmt} report!`);
        }
      }
    }

    const machinesAfter = (await client.machine.list()).length;
    const disksAfter = (await client.disk.list()).length;

    console.log(formatReport(report, "text"));
    console.log(`\nCleanup verification: machines ${machinesBefore} -> ${machinesAfter}, disks ${disksBefore} -> ${disksAfter}`);

    if (!report.scan || report.scan.findings.length < 4) {
      throw new Error(`Expected >= 4 PointScan findings, got ${report.scan?.findings.length ?? 0}`);
    }
    if (!report.scan.findings.some((f) => f.source === "proc-environ")) {
      throw new Error("Expected at least one live proc-environ finding!");
    }
    if (!report.scan.findings.some((f) => f.source === "proc-mem")) {
      throw new Error("Expected at least one live proc-mem (heap/RAM-only) finding!");
    }
    if (!report.diff || report.diff.listeningPorts.added.length < 1) {
      throw new Error("Expected PointDiff to detect added listening port 9099!");
    }
    if (machinesAfter !== machinesBefore || disksAfter !== disksBefore) {
      throw new Error(`Ephemeral resource leak detected! machines=${machinesAfter - machinesBefore} disks=${disksAfter - disksBefore}`);
    }

    console.log("LIVE VIRTAX PROOF: PASS");
  } finally {
    if (seedVmId) {
      await client.machine.stop(seedVmId as never, { force: true, wait: true }).catch(() => {});
      await client.machine.remove(seedVmId as never, { disks: "all" }).catch(() => {});
    }
    for (const pid of createdPoints) {
      await client.point.remove(pid as never).catch(() => {});
    }
    for (const nid of createdNets) {
      await client.network.remove(nid as never).catch(() => {});
    }
    await client.close();
  }
}

main().catch((err) => {
  console.error("LIVE PROOF FAILED:", err);
  process.exit(1);
});

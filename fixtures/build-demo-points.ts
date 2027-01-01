import { mkdirSync, writeFileSync } from "node:fs";
import { connect, MiB } from "virtax";
import { formatReport, runPointSafe } from "../src/cli.js";
import { createPerCloneNetwork, removeInspectionNetworkIfEmpty } from "../src/virtax/network.js";
import { bootAirGappedClone, cleanupCloneWithSweep } from "../src/virtax/runner.js";

/**
 * Live Virtax end-to-end fixture & multi-layer verification proof.
 *
 * 1. Boots a clean Alpine 3.21 OCI microVM on Virtax and captures `baselinePoint`.
 * 2. Mutates the VM with synthetic drift + fake canary secrets covering BOTH classic & new detections:
 *    - /etc/app.conf (DB_PASSWORD)
 *    - /app/.env (GitHub token, AWS key ID, unknown-prefix `acme_live_...` token)
 *    - /app/application.properties (dotted key `spring.datasource.password`)
 *    - /root/.ssh/id_ed25519 AND renamed /root/.ssh/id_rsa_v2 (PEM header/body)
 *    - chmod 666 /etc/hosts (mode-only drift regression)
 *    - live process with secret ONLY in /proc/PID/environ listening on TCP 9099
 *    - live awk process with heap/anon-only RAM secret
 *    - SUID binary + cron file
 * 3. Captures `targetPoint` and removes the seed VM.
 * 4. Proof A — Live-clone air-gapped inspection (`--include-proc-mem`), asserting all detections + 0 raw canary leaks.
 * 5. Proof B — Live KVM cross-clone packet isolation: boots baseline & target on distinct per-clone networks,
 *    listens on TCP 18081 in baseline, confirms target CANNOT reach baseline's IP:18081, tears down cleanly.
 * 6. Proof C — Trusted `--offline-disk` inspector VM: attaches copied Point disks to a separate clean Alpine VM
 *    (never booting the untrusted Point!), asserts disk detections + mode drift + 0 live /proc hits + 0 leaks.
 * 7. Verifies ZERO leftover VMs, disks, or inspection networks across all three proofs.
 */
async function main(): Promise<void> {
  const FAKE_GH = ["ghp", "_LIVEPROOF7x9K2mP4qR6sT8uV0wY1zA3bC"].join("");
  const FAKE_AWS = ["AKIA", "IOSFODNN7LIVEPRO"].join("");
  const FAKE_UNKNOWN = ["acme", "_live_9xK2mP4qR6sT8uV0wY1zA3"].join("");
  const FAKE_DOTTED = ["LiveDottedPw", "_8qR4sT2vW6xY"].join("");
  const FAKE_LIVE_ENV = ["LiveEnvCanary", "_9kP2xQ7vL4nR8wT5"].join("");
  const FAKE_RAM_ONLY = ["LiveRamOnly", "_7mQ2xP9vL4nR8wT5"].join("");
  const FAKE_CFG_DB = ["LiveCfgPass", "_4mN7pQ2rS8tU1vW"].join("");
  const FAKE_PEM_BODY = "MIIEpAIBAAKCAQEAFAKELIVEPROOFBODY";
  const ALL_CANARIES = [
    FAKE_GH,
    FAKE_AWS,
    FAKE_UNKNOWN,
    FAKE_DOTTED,
    FAKE_LIVE_ENV,
    FAKE_RAM_ONLY,
    FAKE_CFG_DB,
    FAKE_PEM_BODY,
  ];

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
        "set -eu\nmkdir -p /app /etc /root/.ssh\nprintf 'mode=production\\nport=8080\\n' > /etc/app.conf\nprintf 'policy=strict\\n' > /etc/ps-mode.conf\nchmod 644 /etc/ps-mode.conf /etc/hosts\nprintf 'ok\\n' > /app/index.html\n",
      ],
      { user: "0" },
    );
    if (baseSetup.code !== 0) {
      throw new Error(`Baseline setup failed (exit ${baseSetup.code}): ${new TextDecoder().decode(baseSetup.errors)}`);
    }

    const baselinePoint = await client.machine.capture(vm, { name: "pointsafe-demo-baseline" }, { wait: true });
    createdPoints.push(baselinePoint.id);
    console.log(`Captured baseline Point: ${baselinePoint.id}`);

    // Mutate state with synthetic drift + fake canary secrets covering classic + new detections.
    const mutateScript = [
      "set -eu",
      "mkdir -p /app /root/.ssh /usr/local/bin /etc/cron.d",
      `printf 'mode=production\\nport=8080\\nDB_PASSWORD=${FAKE_CFG_DB}\\n' > /etc/app.conf`,
      `printf 'GITHUB_TOKEN=${FAKE_GH}\\nAWS_ACCESS_KEY_ID=${FAKE_AWS}\\nVENDOR_CUSTOM_TOK=${FAKE_UNKNOWN}\\n' > /app/.env`,
      `printf 'spring.datasource.password=${FAKE_DOTTED}\\n' > /app/application.properties`,
      `printf '-----BEGIN RSA PRIVATE KEY-----\\n${FAKE_PEM_BODY}\\n-----END RSA PRIVATE KEY-----\\n' > /root/.ssh/id_ed25519`,
      `printf '-----BEGIN OPENSSH PRIVATE KEY-----\\n${FAKE_PEM_BODY}\\n-----END OPENSSH PRIVATE KEY-----\\n' > /root/.ssh/id_rsa_v2`,
      "chmod 600 /root/.ssh/id_ed25519 /root/.ssh/id_rsa_v2",
      "chmod 666 /etc/hosts /etc/ps-mode.conf",
      "cp /bin/busybox /usr/local/bin/ps-rogue",
      "chmod 4755 /usr/local/bin/ps-rogue",
      "printf '* * * * * root true\\n' > /etc/cron.d/pointsafe-demo",
      `env RUNTIME_API_KEY=${FAKE_LIVE_ENV} sh -c 'while true; do nc -l -p 9099 >/dev/null 2>&1; done' </dev/null >/dev/null 2>&1 &`,
      `sh -c 'printf "RAM_ONLY_API_KEY=%s\\n" "$1"' _ '${FAKE_RAM_ONLY}' | awk '{ buf=$0; system("sleep 3600") }' >/dev/null 2>&1 &`,
      "sleep 1",
      "ls -l /etc/app.conf /etc/hosts /app/.env /app/application.properties /root/.ssh/id_ed25519 /root/.ssh/id_rsa_v2 /usr/local/bin/ps-rogue /etc/cron.d/pointsafe-demo",
    ].join("\n");

    const mutSetup = await client.machine.exec(vm, ["sh", "-c", mutateScript], { user: "0" });
    if (mutSetup.code !== 0) {
      throw new Error(`Mutation setup failed (exit ${mutSetup.code}): ${new TextDecoder().decode(mutSetup.errors)}`);
    }
    console.log("Mutation setup output:\n" + new TextDecoder().decode(mutSetup.output));

    const targetPoint = await client.machine.capture(vm, { name: "pointsafe-demo-target" }, { wait: true });
    createdPoints.push(targetPoint.id);
    console.log(`Captured target Point  : ${targetPoint.id}`);

    // Stop and remove seed VM before inspecting to prove Points are standalone and untouched.
    await client.machine.stop(vm, { force: true, wait: true });
    await client.machine.remove(vm, { disks: "all" });
    seedVmId = undefined;

    const machinesBefore = (await client.machine.list()).length;
    const disksBefore = (await client.disk.list()).length;
    const airgapNetsBefore = (await client.network.list({ labels: { "pointsafe/role": "airgap" } })).length;

    // -------------------------------------------------------------------------
    // PROOF A: Live-clone air-gapped inspection (disk + live /proc + RAM)
    // -------------------------------------------------------------------------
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
      for (const secret of ALL_CANARIES) {
        if (rendered.includes(secret)) {
          throw new Error(`SECURITY FAILURE: raw canary leaked into live ${fmt} report!`);
        }
      }
    }

    console.log(formatReport(report, "text"));

    const findings = report.scan?.findings ?? [];
    if (findings.length < 7) throw new Error(`Expected >= 7 PointScan findings, got ${findings.length}`);
    if (!findings.some((f) => f.source === "proc-environ")) throw new Error("Expected live proc-environ finding!");
    if (!findings.some((f) => f.source === "proc-mem")) throw new Error("Expected live proc-mem finding!");
    if (!findings.some((f) => f.ruleId === "ssh-private-key-file" && f.location === "file:/root/.ssh/id_rsa_v2")) {
      throw new Error("Expected renamed SSH key detection for /root/.ssh/id_rsa_v2!");
    }
    if (!findings.some((f) => f.location === "file:/app/application.properties" && f.ruleId === "env-secret-assignment")) {
      throw new Error("Expected dotted-key detection in /app/application.properties!");
    }
    if (!findings.some((f) => f.ruleId === "unknown-key-token")) {
      throw new Error("Expected unknown-key-token detection for acme_live_...!");
    }
    if (!report.diff || report.diff.listeningPorts.added.length < 1) {
      throw new Error("Expected PointDiff to detect added listening port 9099!");
    }
    const modeDrift = report.diff.files.modified.find((m) => m.path === "/etc/ps-mode.conf");
    if (!modeDrift || modeDrift.beforeMode !== "644" || modeDrift.afterMode !== "666") {
      throw new Error(`Expected PointDiff to flag /etc/ps-mode.conf mode 644 -> 666, got: ${JSON.stringify(modeDrift)}`);
    }
    const liveHostsDrift = report.diff.files.modified.find((m) => m.path === "/etc/hosts");
    console.log(
      `Live-clone /etc/hosts mode drift visible: ${liveHostsDrift ? `${liveHostsDrift.beforeMode}->${liveHostsDrift.afterMode}` : "reset by guest boot (caught by offline-disk Proof C)"}`,
    );
    const liveNets = new Set(report.timings.map((t) => t.airGap.networkId));
    if (liveNets.size !== 2) throw new Error(`Expected 2 distinct per-clone networks, got ${liveNets.size}`);
    if (!report.timings.every((t) => t.airGap.egressConfiguredFalse)) {
      throw new Error("Expected control-plane egressConfiguredFalse=true on every clone!");
    }
    console.log("PROOF A (LIVE CLONE + NEW DETECTIONS): PASS");

    // -------------------------------------------------------------------------
    // PROOF B: Live KVM cross-clone packet isolation (target cannot reach baseline)
    // -------------------------------------------------------------------------
    const baseIsoNet = await createPerCloneNetwork(client, "pointsafe-iso-proof", "baseline");
    const tgtIsoNet = await createPerCloneNetwork(client, "pointsafe-iso-proof", "target");
    let baseIsoClone: Awaited<ReturnType<typeof bootAirGappedClone>> | undefined;
    let tgtIsoClone: Awaited<ReturnType<typeof bootAirGappedClone>> | undefined;
    try {
      baseIsoClone = await bootAirGappedClone(client, baselinePoint.id, baseIsoNet.network, { label: "iso-base" });
      tgtIsoClone = await bootAirGappedClone(client, targetPoint.id, tgtIsoNet.network, { label: "iso-target" });
      const baseNetDev = baseIsoClone.machine.devices.find((d) => d.kind === "net");
      const tgtNetDev = tgtIsoClone.machine.devices.find((d) => d.kind === "net");
      const baseIp = baseNetDev && baseNetDev.kind === "net" ? baseNetDev.ip : "";
      const tgtIp = tgtNetDev && tgtNetDev.kind === "net" ? tgtNetDev.ip : "";
      if (!baseIp) throw new Error("Baseline clone did not expose a network IP for isolation test.");

      const listenRes = await client.machine.exec(
        baseIsoClone.machine,
        [
          "sh",
          "-c",
          "sh -c 'while true; do nc -l -p 18081 >/dev/null 2>&1; done' </dev/null >/dev/null 2>&1 & sleep 1; nc -z -w 2 127.0.0.1 18081 && echo SELF_OK",
        ],
        { user: "0", timeout: 10 },
      );
      if (listenRes.code !== 0) {
        throw new Error(`Baseline loopback listener check failed: exit=${listenRes.code}`);
      }

      const probeRes = await client.machine.exec(
        tgtIsoClone.machine,
        ["sh", "-c", `nc -z -w 2 ${baseIp} 18081`],
        { user: "0", timeout: 10 },
      );
      if (probeRes.code === 0) {
        throw new Error(`SECURITY FAILURE: target clone (${tgtIp}) reached baseline clone (${baseIp}:18081)!`);
      }
      console.log(
        `PROOF B (CROSS-CLONE ISOLATION): PASS (target=${tgtIp || "n/a"} -> baseline=${baseIp}:18081 blocked, exit=${probeRes.code})`,
      );
    } finally {
      if (baseIsoClone) await cleanupCloneWithSweep(client, baseIsoClone).catch(() => {});
      if (tgtIsoClone) await cleanupCloneWithSweep(client, tgtIsoClone).catch(() => {});
      await removeInspectionNetworkIfEmpty(client, baseIsoNet.network);
      await removeInspectionNetworkIfEmpty(client, tgtIsoNet.network);
    }

    // -------------------------------------------------------------------------
    // PROOF C: Trusted --offline-disk inspector VM (zero untrusted code booted)
    // -------------------------------------------------------------------------
    // Quick diagnostic probe on targetPoint's copied disk layout inside a clean inspector VM.
    {
      const dbgNet = await createPerCloneNetwork(client, "pointsafe-offdbg", "target");
      const { bootTrustedOfflineInspector: bootOff } = await import("../src/virtax/runner.js");
      let dbgClone: Awaited<ReturnType<typeof bootOff>> | undefined;
      try {
        dbgClone = await bootOff(client, targetPoint.id, dbgNet.network, {
          label: "dbg",
          inspectorImage: "docker.io/library/alpine:3.21",
        });
        const dbg = await client.machine.exec(
          dbgClone.machine,
          [
            "sh",
            "-c",
            "echo '=== MOUNTS ==='; cat /proc/mounts; echo '=== PARTITIONS ==='; cat /proc/partitions; echo '=== LSBLK ==='; ls -la /dev/vd* /mnt/pointsafe-target /mnt/pointsafe-target/app /mnt/pointsafe-target/etc/app.conf /mnt/pointsafe-target/root/.ssh 2>&1 || true; echo '=== FIND DEPTH 2 ==='; find /mnt/pointsafe-target -maxdepth 2 2>&1 | head -n 60 || true",
          ],
          { user: "0", timeout: 15 },
        );
        console.log("=== OFFLINE DISK LAYOUT PROBE ===\n" + new TextDecoder().decode(dbg.output));
      } finally {
        if (dbgClone) await cleanupCloneWithSweep(client, dbgClone).catch(() => {});
        await removeInspectionNetworkIfEmpty(client, dbgNet.network);
      }
    }

    const offlineReport = await runPointSafe(client, {
      mode: "inspect",
      baselinePointId: baselinePoint.id,
      targetPointId: targetPoint.id,
      config: { offlineDisk: true, inspectorImage: "docker.io/library/alpine:3.21", failOn: "high" },
    });

    for (const fmt of formats) {
      const rendered = formatReport(offlineReport, fmt);
      const ext = fmt === "markdown" ? "md" : fmt === "text" ? "txt" : fmt;
      writeFileSync(`reports/offline-report.${ext}`, rendered, "utf8");
      for (const secret of ALL_CANARIES) {
        if (rendered.includes(secret)) {
          throw new Error(`SECURITY FAILURE: raw canary leaked into offline ${fmt} report!`);
        }
      }
    }

    console.log("\n=== OFFLINE TRUSTED INSPECTOR REPORT ===");
    console.log(formatReport(offlineReport, "text"));

    const offFindings = offlineReport.scan?.findings ?? [];
    if (offFindings.some((f) => f.source === "proc-environ" || f.source === "proc-cmdline" || f.source === "proc-mem")) {
      throw new Error("Offline-disk inspector must NEVER produce live /proc findings!");
    }
    if (!offFindings.some((f) => f.ruleId === "github-pat")) {
      throw new Error("Expected offline-disk inspector to detect github-pat!");
    }
    if (!offFindings.some((f) => f.ruleId === "ssh-private-key-file" && f.location === "file:/root/.ssh/id_rsa_v2")) {
      throw new Error("Expected offline-disk inspector to detect renamed /root/.ssh/id_rsa_v2!");
    }
    if (!offFindings.some((f) => f.location === "file:/app/application.properties" && f.ruleId === "env-secret-assignment")) {
      throw new Error("Expected offline-disk inspector to detect dotted key!");
    }
    if (!offFindings.some((f) => f.ruleId === "unknown-key-token")) {
      throw new Error("Expected offline-disk inspector to detect unknown-key-token!");
    }
    const offHostsDrift = offlineReport.diff?.files.modified.find((m) => m.path === "/etc/hosts");
    if (!offHostsDrift || offHostsDrift.afterMode !== "666") {
      throw new Error(`Expected offline-disk PointDiff to detect /etc/hosts mode 666, got: ${JSON.stringify(offHostsDrift)}`);
    }
    console.log("PROOF C (OFFLINE TRUSTED INSPECTOR VM): PASS");

    // Verify ZERO leaked ephemeral resources across ALL THREE proofs.
    const machinesAfter = (await client.machine.list()).length;
    const disksAfter = (await client.disk.list()).length;
    const airgapNetsAfter = (await client.network.list({ labels: { "pointsafe/role": "airgap" } })).length;
    console.log(
      `\nCleanup verification: machines ${machinesBefore} -> ${machinesAfter}, disks ${disksBefore} -> ${disksAfter}, airgapNets ${airgapNetsBefore} -> ${airgapNetsAfter}`,
    );
    if (machinesAfter !== machinesBefore || disksAfter !== disksBefore || airgapNetsAfter !== airgapNetsBefore) {
      throw new Error(
        `Ephemeral resource leak detected! machines=${machinesAfter - machinesBefore} disks=${disksAfter - disksBefore} airgapNets=${airgapNetsAfter - airgapNetsBefore}`,
      );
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

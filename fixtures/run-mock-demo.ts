import { mkdirSync, writeFileSync } from "node:fs";
import { connect } from "virtax";
import { control } from "virtax/testing";
import { formatReport, runPointSafe } from "../src/cli.js";

function b64(text: string): string {
  return Buffer.from(text, "utf8").toString("base64");
}

// Synthetic fake canary values strictly for testing redaction & detection.
const FAKE_GH = "ghp_DEMOFAKE7x9K2mP4qR6sT8uV0wY1zA3bC";
const FAKE_AWS = "AKIAIOSFODNN7EXAMPLE";
const FAKE_LIVE_ENV = "DemoMemOnly_9kP2xQ7vL4nR8wT5";
const FAKE_RAM_ONLY = "DemoRamHeap_7mQ2xP9vL4nR8wT5";
const FAKE_CFG_DB = "DemoDbPass_4mN7pQ2rS8tU1vW";

async function main(): Promise<void> {
  let basePointId = "";
  const fake = await control({
    exec: (exec) => {
      if (exec.command[0] === "rm") return { code: 0 };
      const m = fake.state.machines.get(exec.machine);
      const isBase = m?.labels?.["pointsafe/source-point"] === basePointId;
      const lines = isBase
        ? [
            "PS|HOST|golden-api-v1",
            "PS|OS|Alpine Linux v3.21",
            "PS|KERNEL|6.18.0-virtax",
            "PS|ARCH|x86_64",
            "PS|AIRGAP|true|true",
            "PS|PKG|apk|busybox-1.37|installed",
            "PS|PKG|apk|nodejs-22.13|installed",
            `PS|PROC|1|node|1000|32768|/usr/bin/node|${b64("node /app/server.js")}`,
            "PS|PORT|tcp|00000000:1F90",
            "PS|FILE|/etc/app.conf|34|644|aaa111",
            `PS|SECCAND|file|/etc/app.conf|644|${b64("mode=production\nlog_level=info\n")}`,
            "PS|AUTHKEYS|0",
            "PS|DONE|OK",
          ]
        : [
            "PS|HOST|candidate-api-v2",
            "PS|OS|Alpine Linux v3.21",
            "PS|KERNEL|6.18.0-virtax",
            "PS|ARCH|x86_64",
            "PS|AIRGAP|true|true",
            "PS|PKG|apk|busybox-1.37|installed",
            "PS|PKG|apk|nodejs-22.13|installed",
            "PS|PKG|apk|openssh-client-9.9|installed",
            `PS|PROC|1|node|1000|34816|/usr/bin/node|${b64("node /app/server.js")}`,
            `PS|PROC|77|debug-agent|0|8192|/usr/local/bin/debug-agent|${b64("debug-agent --listen 0.0.0.0:9099")}`,
            `PS|SECCAND|proc-environ|pid=77:debug-agent|${b64(`PATH=/usr/bin\0OPENAI_API_KEY=${FAKE_LIVE_ENV}\0`)}`,
            `PS|SECCAND|proc-mem|77|b64:${b64("debug-agent")}|b64:${b64("heap")}|b64:${b64(`RAM_ONLY_API_KEY=${FAKE_RAM_ONLY}\n`)}`,
            "PS|PORT|tcp|00000000:1F90",
            "PS|PORT|tcp|00000000:238B",
            "PS|FILE|/etc/app.conf|68|644|bbb222",
            `PS|SECCAND|file|/etc/app.conf|644|${b64(`mode=production\nlog_level=debug\nDB_PASSWORD=${FAKE_CFG_DB}\n`)}`,
            "PS|FILE|/app/.env|96|644|ccc333",
            `PS|SECCAND|file|/app/.env|644|${b64(`GITHUB_TOKEN=${FAKE_GH}\nAWS_ACCESS_KEY_ID=${FAKE_AWS}\n`)}`,
            "PS|FILE|/root/.ssh/id_ed25519|411|600|ddd444",
            "PS|SUID|/usr/local/bin/debug-agent",
            "PS|AUTHKEYS|1",
            "PS|CRON|/etc/cron.d/heartbeat",
            "PS|DONE|OK",
          ];
      return { code: 0, output: lines.join("\n") };
    },
  });

  const client = await connect({ endpoint: "http://127.0.0.1:1", apiKey: "vxk_mock_demo" });
  try {
    const net = await client.network.create({ name: "demo-net" });
    const boot = await client.image.oci("docker.io/library/alpine:3.21", { name: "demo-boot" });
    const vm = await client.machine.create(
      { name: "golden-api", from: boot, devices: [client.machine.device.net({ name: "eth0", network: net })] },
      { wait: true },
    );
    if (!("arrived" in vm)) throw new Error("Failed to start mock seed VM");
    const pBase = await client.machine.capture(vm.arrived, { name: "golden-v1" }, { wait: true });
    const pTarget = await client.machine.capture(vm.arrived, { name: "candidate-v2" }, { wait: true });
    basePointId = pBase.id;

    const report = await runPointSafe(client, {
      mode: "inspect",
      baselinePointId: pBase.id,
      targetPointId: pTarget.id,
      config: { failOn: "high", failOnNewPort: true, failOnNewSuid: true },
    });

    mkdirSync("reports", { recursive: true });
    writeFileSync("reports/mock-report.json", formatReport(report, "json"));
    writeFileSync("reports/mock-report.md", formatReport(report, "markdown"));
    writeFileSync("reports/mock-report.html", formatReport(report, "html"));
    writeFileSync("reports/mock-report.sarif", formatReport(report, "sarif"));

    console.log(formatReport(report, "text"));
    console.log("\nGenerated reports/mock-report.{json,md,html,sarif}");
  } finally {
    await client.close();
    await fake.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

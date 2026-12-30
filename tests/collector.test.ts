import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { parseCollectorOutput } from "../src/collector/collect.js";

function b64(text: string): string {
  return Buffer.from(text, "utf8").toString("base64");
}

describe("collector parser", () => {
  it("parses OS, packages, processes, little-endian ports, env, files, SUID, and sentinel", () => {
    const sample = [
      "PS|HOST|vm-alpha",
      "PS|OS|Alpine Linux v3.21",
      "PS|KERNEL|6.18.0-virtax",
      "PS|ARCH|x86_64",
      "PS|AIRGAP|true|true",
      "PS|PKG|apk|busybox-1.37.0-r0|installed",
      `PS|PROC|42|node|1000|24576|/usr/local/bin/node|${b64("node server.js --port 8080")}`,
      `PS|SECCAND|proc-environ|pid=42:node|${b64("PATH=/usr/bin\0API_KEY=Zk9xLp2mQr7vW4nB8tY\0")}`,
      // 0100007F:1F90 -> 127.0.0.1:8080
      "PS|PORT|tcp|0100007F:1F90",
      "PS|FILE|/etc/app.conf|28|644|abcdef123456",
      `PS|SECCAND|file|/etc/app.conf|644|${b64("mode=production\nport=8080\n")}`,
      "PS|SUID|/usr/bin/sudo",
      "PS|AUTHKEYS|2",
      "PS|CRON|/etc/cron.d/backup",
      "PS|DONE|OK",
    ].join("\n");

    const { state, candidates } = parseCollectorOutput("pnt_test1", sample);

    assert.equal(state.hostname, "vm-alpha");
    assert.equal(state.os, "Alpine Linux v3.21");
    assert.equal(state.airGap?.dnsBlocked, true);
    assert.equal(state.airGap?.outboundBlocked, true);
    assert.equal(state.packages.length, 1);
    assert.equal(state.processes.length, 1);
    assert.equal(state.processes[0]!.cmdline, "node server.js --port 8080");
    assert.deepEqual(state.listeningPorts[0], { protocol: "tcp", address: "127.0.0.1", port: 8080 });
    assert.deepEqual(state.suidFiles, ["/usr/bin/sudo"]);
    assert.equal(state.authorizedKeysCount, 2);
    assert.deepEqual(state.cronFiles, ["/etc/cron.d/backup"]);
    assert.deepEqual(state.envKeys[0]!.keys, ["API_KEY", "PATH"]);
    assert.equal(state.files[0]!.textPreview, "mode=production\nport=8080\n");
    assert.equal(state.warnings.length, 0);
    assert.ok(candidates.some((c) => c.source === "proc-environ" && c.keyName === "API_KEY"));
    assert.ok(candidates.some((c) => c.source === "file" && c.location === "file:/etc/app.conf"));
  });

  it("warns if PS|DONE|OK sentinel is missing", () => {
    const { state } = parseCollectorOutput("pnt_trunc", "PS|HOST|cut\n");
    assert.equal(state.warnings.length, 1);
    assert.match(state.warnings[0]!, /PS\|DONE\|OK/);
  });
});

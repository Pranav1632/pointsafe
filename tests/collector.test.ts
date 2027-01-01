import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { decodeProcNetAddr, parseCollectorOutput } from "../src/collector/collect.js";
import { buildCollectorScript } from "../src/collector/script.js";
import { DEFAULT_CONFIG } from "../src/config.js";

function b64(text: string): string {
  return Buffer.from(text, "utf8").toString("base64");
}

function enc(text: string): string {
  return `b64:${b64(text)}`;
}

function hexEnc(text: string): string {
  return `hex:${Buffer.from(text, "utf8").toString("hex")}`;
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

  it("parses prefixed-encoded records, resists delimiter injection, redacts previews, and decodes IPv6/apk", () => {
    const rawSecret = "SuperSecretCfg12345";
    const encodedSecret = "EnvEncodedSecret_9kP2xQ7vL4nR8wT";
    const hostileHost = "vm|PS|DONE|OK\nFAKE";
    const sample = [
      `PS|HOST|${enc(hostileHost)}`,
      `PS|OS|${hexEnc("Alpine Linux v3.21")}`,
      `PS|KERNEL|${enc("6.18.0-virtax")}`,
      `PS|ARCH|${enc("x86_64")}`,
      `PS|PKG|apk|${enc("busybox")}|${enc("1.37.0-r0")}`,
      "PS|PKG|apk|ca-certificates-20241121-r0|installed",
      "PS|PKG|apk|dnsmasq-2.90-r3|",
      `PS|PROC|42|${enc("node|evil")}|1000|24576|${enc("/usr/bin/node")}|${enc("node server.js --port 8080")}`,
      `PS|SECCAND|proc-environ|42|${enc("node|evil")}|${enc(`PATH=/usr/bin\0API_KEY=${encodedSecret}\0PATH=/bin\0`)}`,
      `PS|FILE|${enc("/etc/app.conf")}|64|${enc("644")}|${enc("abc123")}`,
      `PS|SECCAND|file|${enc("/etc/app.conf")}|${enc("644")}|${enc(`mode=production\nDB_PASSWORD=${rawSecret}\n`)}`,
      `PS|FILE|${enc("/etc/weird|name\n.conf")}|10|${enc("644")}|${enc("def")}`,
      // ::1:80 and ::ffff:127.0.0.1:443, plus 0.0.0.0:53 UDP.
      "PS|PORT|tcp6|00000000000000000000000001000000:0050",
      "PS|PORT|udp|00000000:0035",
      "PS|PORT|udp6|0000000000000000ffff00000100007f:01BB",
      "PS|DONE|OK",
    ].join("\n");

    const { state, candidates } = parseCollectorOutput("pnt_evil\u001b[31m", sample);

    assert.equal(state.pointId, "pnt_evil[31m");
    assert.equal(state.hostname, "vm|PS|DONE|OK FAKE");
    assert.equal(state.os, "Alpine Linux v3.21");
    assert.deepEqual(
      state.packages.map((p) => `${p.name}@${p.version}`),
      ["busybox@1.37.0-r0", "ca-certificates@20241121-r0", "dnsmasq@2.90-r3"],
    );
    assert.equal(state.processes[0]!.name, "node|evil");
    assert.equal(state.processes[0]!.cmdline, "node server.js --port 8080");
    assert.deepEqual(state.listeningPorts, [
      { protocol: "tcp6", address: "::1", port: 80 },
      { protocol: "udp", address: "0.0.0.0", port: 53 },
      { protocol: "udp6", address: "::ffff:127.0.0.1", port: 443 },
    ]);
    assert.equal(state.files.length, 2);
    assert.equal(state.files[1]!.path, "/etc/weird|name .conf");

    // Config preview is sanitized/redacted; raw candidate content is still available to scan in memory.
    const conf = state.files.find((f) => f.path === "/etc/app.conf");
    assert.ok(conf?.textPreview?.includes("mode=production"));
    assert.ok(!conf?.textPreview?.includes(rawSecret), "textPreview leaked raw secret");
    assert.ok(conf?.textPreview?.includes("****"));
    assert.ok(candidates.some((c) => c.source === "file" && c.content.includes(rawSecret)));
    assert.ok(!JSON.stringify(state).includes(rawSecret));

    // Env keys are sanitized, sorted and deduped; candidate carries the raw env blob for scanning.
    assert.deepEqual(state.envKeys[0]!.keys, ["API_KEY", "PATH"]);
    const envCand = candidates.find((c) => c.source === "proc-environ" && c.keyName === "API_KEY");
    assert.ok(envCand);
    assert.equal(envCand.location, "proc:pid=42(node|evil)/environ:API_KEY");
    assert.ok(envCand.content.includes(encodedSecret));
    assert.equal(state.warnings.length, 0);
  });

  it("decodes and validates IPv4/IPv6 /proc/net addresses", () => {
    assert.deepEqual(decodeProcNetAddr("0100007F:1F90", false), { address: "127.0.0.1", port: 8080 });
    assert.deepEqual(decodeProcNetAddr("b80d0120000000000000000001000000:0050", true), {
      address: "2001:db8::1",
      port: 80,
    });
    assert.deepEqual(decodeProcNetAddr("00000000000000000000000001000000:0050", true), {
      address: "::1",
      port: 80,
    });
    assert.deepEqual(decodeProcNetAddr("0000000000000000ffff00000100007f:01BB", true), {
      address: "::ffff:127.0.0.1",
      port: 443,
    });
    assert.equal(decodeProcNetAddr("bad", false), undefined);
    assert.equal(decodeProcNetAddr("0100007F", false), undefined);
    assert.equal(decodeProcNetAddr("ZZZZZZZZ:0050", false), undefined);
    assert.equal(decodeProcNetAddr("00000000000000000000000001000000:10000", true), undefined);
    assert.equal(decodeProcNetAddr("nothex:0050", true), undefined);
  });

  it("builds a POSIX collector with encoded metadata, pruning, limits, and safe scan path quoting", () => {
    const script = buildCollectorScript({
      ...DEFAULT_CONFIG,
      scanPaths: ["/etc", "/tmp/it's here"],
      maxFiles: 5000,
      maxTotalCandidateBytes: 2048,
    });
    assert.match(script, /PS\|FILE\|\$\(enc "\$f"\)/);
    assert.match(script, /PS\|SECCAND\|file\|\$\(enc "\$f"\)/);
    assert.match(script, /grep -c -E -v '\^\[\[:space:\]\]\*\(#\|\$\)'/);
    assert.match(script, /is_binary\(\)/);
    assert.ok(script.includes("-path '/proc/*' -o -path"));
    assert.ok(script.includes("'/tmp/it'\\''s here'"));
    assert.ok(script.includes("-gt 5000"));
    assert.ok(script.includes("-le 2048"));
    assert.ok(!script.includes("PS|PREV"));
    // Regression: /proc/PID/environ has st_size 0 on Linux, so `[ -s ]` would skip every live env.
    assert.ok(!script.includes('-s "$piddir/environ"'));
    assert.ok(script.includes('if [ "$pid" != "$$" ] && [ -r "$piddir/environ" ]; then'));
    assert.ok(script.includes("PS|SECCAND|proc-environ|$pid|$(enc \"$name\")|$env_blob"));
    assert.ok(!script.includes("PS|SECCAND|proc-mem|"), "proc-mem scan must be opt-in");
    assert.ok(script.includes("head -c 1024"), "cmdline cap raised to 1024 bytes");

    const memScript = buildCollectorScript({
      ...DEFAULT_CONFIG,
      includeProcMem: true,
      maxProcMemRegionBytes: 65536,
      maxTotalProcMemBytes: 131072,
    });
    assert.ok(memScript.includes("PS|SECCAND|proc-mem|$pid|$(enc \"$pname\")|$(enc \"$region_label\")|$mem_blob"));
    assert.ok(memScript.includes("65536"));
    assert.ok(memScript.includes("131072"));
    assert.ok(memScript.includes("PAGE_SIZE="));
    assert.ok(memScript.includes("skip=\"$skip_pages\""));
    assert.ok(memScript.includes("printf '0|%s\\n'"));
    assert.ok(memScript.includes("*id_dsa*"));
    assert.ok(memScript.includes("done | sort | while IFS= read -r entry; do"));
  });

  it("parses encoded proc-mem candidate records with hostile process/region metadata", () => {
    const ramSecret = "RamOnlyParser_7mQ2xP9vL4nR8wT5";
    const sample = [
      "PS|HOST|mem-vm",
      `PS|SECCAND|proc-mem|88|${enc("awk|worker")}|${enc("heap")}|${enc(`RAM_ONLY_API_KEY=${ramSecret}\n`)}`,
      "PS|DONE|OK",
    ].join("\n");
    const { state, candidates } = parseCollectorOutput("pnt_mem", sample);
    assert.equal(state.warnings.length, 0);
    const memCand = candidates.find((c) => c.source === "proc-mem");
    assert.ok(memCand);
    assert.equal(memCand.location, "proc:pid=88(awk|worker)/mem:heap");
    assert.ok(memCand.content.includes(ramSecret));
  });

  it("builds a trusted offline-disk collector script that reads from mount root and warns about skipped live /proc", () => {
    const offlineScript = buildCollectorScript(DEFAULT_CONFIG, { offlineTargetRoot: "/mnt/pointsafe-target" });
    assert.ok(offlineScript.includes("TROOT='/mnt/pointsafe-target'"));
    assert.ok(offlineScript.includes('mount -o remount,ro,nosuid,nodev,noexec "$TROOT"'));
    assert.ok(offlineScript.includes('PS|MODE|offline-disk'));
    assert.ok(offlineScript.includes('[ ! -L "$f" ]'));
    assert.ok(!offlineScript.includes("PS|PROC|"), "offline-disk mode must never emit guest /proc processes");
    assert.ok(!offlineScript.includes("PS|SECCAND|proc-environ"), "offline-disk mode must never read live environ");
    assert.ok(!offlineScript.includes("find -P "), "avoid non-BusyBox find -P flag");

    const parsed = parseCollectorOutput("pnt_off", "PS|MODE|offline-disk\nPS|HOST|b64:b2ZmbGluZQ==\nPS|DONE|OK\n");
    assert.ok(parsed.state.warnings.some((w) => w.includes("Offline-disk mode")));
    assert.equal(parsed.state.hostname, "offline");
  });
});

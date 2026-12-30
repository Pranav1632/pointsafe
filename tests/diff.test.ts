import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { CollectedState } from "../src/collector/types.js";
import { diffPoints } from "../src/diff/engine.js";

describe("PointDiff engine", () => {
  it("detects file/config/package/process/port/SUID/env drift and redacts secrets in diffs and cmdlines", () => {
    const configSecret = "CfgCanary_X8kL2mP4qR6sT9vW";
    const cliSecret = "CliCanary_Z7jN3qS5tU8wX2yB";

    const baseline: CollectedState = {
      pointId: "pnt_base",
      collectedAt: "2026-12-30T00:00:00Z",
      hostname: "svc",
      os: "Alpine 3.21",
      kernel: "6.18",
      arch: "x86_64",
      files: [
        {
          path: "/etc/app.conf",
          size: 20,
          mode: "644",
          sha256: "aaa",
          textPreview: "debug=false\nport=8080\n",
        },
        { path: "/app/old.txt", size: 5, mode: "644", sha256: "bbb" },
      ],
      packages: [{ manager: "apk", name: "busybox", version: "1.36" }],
      processes: [{ pid: 1, name: "init", uid: "0", rssKb: 1024, cmdline: "/sbin/init" }],
      listeningPorts: [{ protocol: "tcp", address: "0.0.0.0", port: 8080 }],
      suidFiles: [],
      authorizedKeysCount: 0,
      cronFiles: [],
      envKeys: [{ pid: 1, procName: "init", keys: ["PATH"] }],
      warnings: [],
    };

    const target: CollectedState = {
      ...baseline,
      pointId: "pnt_target",
      files: [
        {
          path: "/etc/app.conf",
          size: 60,
          mode: "644",
          sha256: "ccc",
          textPreview: `debug=true\nport=8080\nAPI_KEY=${configSecret}\n`,
        },
        { path: "/usr/local/bin/rogue", size: 4200, mode: "755", sha256: "ddd" },
      ],
      packages: [
        { manager: "apk", name: "busybox", version: "1.37" },
        { manager: "apk", name: "netcat-openbsd", version: "1.226" },
      ],
      processes: [
        { pid: 1, name: "init", uid: "0", rssKb: 1024, cmdline: "/sbin/init" },
        { pid: 99, name: "rogue", uid: "0", rssKb: 2048, cmdline: `rogue --token=${cliSecret}` },
      ],
      listeningPorts: [
        { protocol: "tcp", address: "0.0.0.0", port: 8080 },
        { protocol: "tcp", address: "0.0.0.0", port: 9099 },
      ],
      suidFiles: ["/usr/local/bin/rogue"],
      authorizedKeysCount: 1,
      cronFiles: ["/etc/cron.d/persist"],
      envKeys: [{ pid: 99, procName: "rogue", keys: ["PATH", "RUNTIME_TOKEN"] }],
    };

    const diff = diffPoints(baseline, target);
    const json = JSON.stringify(diff);

    assert.equal(diff.files.added.length, 1);
    assert.equal(diff.files.removed.length, 1);
    assert.equal(diff.files.modified.length, 1);
    assert.equal(diff.packages.added.length, 1);
    assert.equal(diff.packages.upgraded.length, 1);
    assert.equal(diff.processes.added.length, 1);
    assert.equal(diff.listeningPorts.added.length, 1);
    assert.equal(diff.listeningPorts.added[0]!.port, 9099);
    assert.deepEqual(diff.suid.added, ["/usr/local/bin/rogue"]);
    assert.deepEqual(diff.cron.added, ["/etc/cron.d/persist"]);
    assert.equal(diff.authorizedKeysDelta, 1);
    assert.deepEqual(diff.envKeys.added, ["RUNTIME_TOKEN"]);
    assert.equal(diff.summary.hasRiskyDrift, true);
    assert.ok(diff.summary.reasons.length >= 4);

    // Crucial: secrets in config diff & process cmdline must NEVER leak raw
    assert.ok(!json.includes(configSecret), "Config diff leaked raw secret!");
    assert.ok(!json.includes(cliSecret), "Process cmdline leaked raw secret!");
    assert.ok(json.includes("****"));
  });
});

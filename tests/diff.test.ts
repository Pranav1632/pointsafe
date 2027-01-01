import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { CollectedState } from "../src/collector/types.js";
import { diffPoints, unifiedDiff } from "../src/diff/engine.js";

function emptyState(overrides: Partial<CollectedState> = {}): CollectedState {
  return {
    pointId: "pnt_base",
    collectedAt: "2026-12-30T00:00:00Z",
    hostname: "svc",
    os: "Alpine 3.21",
    kernel: "6.18",
    arch: "x86_64",
    files: [],
    packages: [],
    processes: [],
    listeningPorts: [],
    suidFiles: [],
    authorizedKeysCount: 0,
    cronFiles: [],
    envKeys: [],
    warnings: [],
    ...overrides,
  };
}

/** Verifies every hunk header count matches the hunk body actually emitted. */
function assertHunkCounts(diff: string): void {
  const lines = diff.split("\n");
  let i = 2; // skip --- / +++ headers
  while (i < lines.length) {
    const header = lines[i]!;
    if (header === "... (diff truncated)") break;
    const m = /^@@ -(\d+),(\d+) \+(\d+),(\d+) @@$/.exec(header);
    assert.ok(m, `bad hunk header: ${header}`);
    const expectedOld = Number(m[2]);
    const expectedNew = Number(m[4]);
    let oldCount = 0;
    let newCount = 0;
    i++;
    while (i < lines.length && !lines[i]!.startsWith("@@ ") && lines[i] !== "... (diff truncated)") {
      const line = lines[i]!;
      assert.ok(line.length > 0 && [" ", "+", "-"].includes(line[0]!), `bad diff line: ${line}`);
      if (line[0] !== "+") oldCount++;
      if (line[0] !== "-") newCount++;
      i++;
    }
    assert.equal(oldCount, expectedOld, `old count mismatch for ${header}`);
    assert.equal(newCount, expectedNew, `new count mismatch for ${header}`);
  }
}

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

  it("emits proper LCS unified diffs with accurate hunk headers for shifted insertions and deletions", () => {
    const before = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"].join("\n");
    const after = ["a", "X", "b", "c", "d", "e", "f", "g", "h", "Y", "i", "j"].join("\n");
    const inserted = unifiedDiff("/etc/app.conf", before, after);
    assert.ok(inserted.startsWith("--- a/etc/app.conf\n+++ b/etc/app.conf\n"));
    assert.ok(inserted.includes("@@ -1,4 +1,5 @@"));
    assert.ok(inserted.includes("@@ -6,5 +7,6 @@"));
    assert.ok(inserted.includes("\n+X\n"));
    assert.ok(inserted.includes("\n+Y\n"));
    assert.ok(!inserted.includes("\n-a\n"), "unchanged lines must not be deleted");
    assertHunkCounts(inserted);

    const deleted = unifiedDiff("/etc/app.conf", "a\nb\nc\nd\ne\nf\ng\nh\n", "a\nc\nd\ne\nf\ng\nh\n");
    assert.ok(deleted.includes("@@ -1,5 +1,4 @@"));
    assert.ok(deleted.includes("\n-b\n"));
    assert.ok(!deleted.includes("\n+b\n"));
    assertHunkCounts(deleted);
  });

  it("caps large diffs and keeps truncated hunk headers consistent with emitted lines", () => {
    const beforeLines = Array.from({ length: 300 }, (_, i) => `line-${i}`);
    const afterLines = beforeLines.map((line, i) => (i % 5 === 0 ? `${line}-changed` : line));
    const diff = unifiedDiff("/etc/big.conf", beforeLines.join("\n"), afterLines.join("\n"));
    assert.ok(diff.includes("... (diff truncated)"));
    // Ignore the ---/+++ file headers; only emitted hunk body lines count toward the 200 cap.
    const contentCount = diff
      .split("\n")
      .slice(2)
      .filter((l) => l[0] === " " || l[0] === "+" || l[0] === "-").length;
    assert.ok(contentCount > 0 && contentCount <= 200, `expected 1..200 emitted body lines, got ${contentCount}`);
    assertHunkCounts(diff);

    // Pathological replacement beyond the LCS cell cap still yields bounded unified output.
    const hugeA = Array.from({ length: 2100 }, (_, i) => `old-${i}`).join("\n");
    const hugeB = Array.from({ length: 2100 }, (_, i) => `new-${i}`).join("\n");
    const huge = unifiedDiff("/etc/huge.conf", hugeA, hugeB);
    assert.ok(huge.startsWith("--- a/etc/huge.conf\n+++ b/etc/huge.conf\n"));
    assert.ok(huge.includes("... (diff truncated)"));
    assertHunkCounts(huge);
  });

  it("never serializes textPreview, ignores per-clone hostname drift, and sanitizes paths/processes", () => {
    const cfgPhrase = "c0rrect horse battery staple 42";
    const cliPhrase = "t0ken phrase with spaces 99";
    const addedSecret = "ghp_ADDEDCANARY7x9K2mP4qR6sT8uV0wY";
    const removedSecret = "ghp_REMOVEDCANARY7x9K2mP4qR6sT8uV0w";
    const baseline = emptyState({
      pointId: "pnt_base",
      hostname: "clone-aaa",
      files: [
        { path: "/etc/hostname", size: 10, mode: "644", sha256: "h1", textPreview: "clone-aaa\n" },
        { path: "/etc/hosts", size: 20, mode: "644", sha256: "hs1", textPreview: "127.0.0.1 clone-aaa\n" },
        { path: "/etc/real.conf", size: 2, mode: "644", sha256: "r1", textPreview: "a\n" },
        {
          path: "/app/removed.txt",
          size: 10,
          mode: "644",
          sha256: "rm1",
          textPreview: `GITHUB_TOKEN=${removedSecret}`,
        },
      ],
    });
    const target = emptyState({
      pointId: "pnt_target",
      hostname: "clone-bbb",
      files: [
        { path: "/etc/hostname", size: 10, mode: "644", sha256: "h2", textPreview: "clone-bbb\n" },
        { path: "/etc/hosts", size: 20, mode: "644", sha256: "hs2", textPreview: "127.0.0.1 clone-bbb\n" },
        {
          path: "/etc/real.conf",
          size: 40,
          mode: "644",
          sha256: "r2",
          textPreview: `a\nDB_PASSWORD="${cfgPhrase}"\n`,
        },
        {
          path: "/app/added\nname.txt",
          size: 10,
          mode: "644",
          sha256: "ad1",
          textPreview: `GITHUB_TOKEN=${addedSecret}`,
        },
      ],
      processes: [
        {
          pid: 9,
          name: "evil\u001b[31m",
          uid: "0",
          rssKb: 10,
          cmdline: `rogue --password "${cliPhrase}" --token ${cliPhrase}`,
          exe: "/usr/local/bin/rogue\u001b[31m",
        },
      ],
    });

    const diff = diffPoints(baseline, target);
    const json = JSON.stringify(diff);

    for (const secret of [cfgPhrase, cliPhrase, addedSecret, removedSecret]) {
      assert.ok(!json.includes(secret), `PointDiff leaked raw value: ${secret}`);
    }
    assert.ok(!json.includes("textPreview"));
    assert.ok(!json.includes("\u001b"));
    assert.ok(json.includes("****"));

    // Hostname-only drift is clone noise and must be ignored.
    assert.deepEqual(
      diff.files.modified.map((f) => f.path),
      ["/etc/real.conf"],
    );
    const modified = diff.files.modified[0]!;
    assert.ok(modified.unifiedDiff);
    assert.ok(modified.unifiedDiff.includes("@@ -1,2 +1,3 @@"));
    assert.ok(modified.unifiedDiff.includes("+DB_PASSWORD=\""));
    assertHunkCounts(modified.unifiedDiff);

    assert.equal(diff.files.added.length, 1);
    assert.ok(!diff.files.added[0]!.path.includes("\n"));
    assert.equal(diff.files.removed.length, 1);
    assert.equal(diff.processes.added.length, 1);
    assert.ok(!diff.processes.added[0]!.name.includes("\u001b"));
    assert.ok(!diff.processes.added[0]!.exe?.includes("\u001b"));

    // A real change inside /etc/hostname is still flagged.
    const realHostnameChange = diffPoints(
      emptyState({ files: [{ path: "/etc/hostname", size: 5, mode: "644", sha256: "x", textPreview: "clone-a\n" }] }),
      emptyState({
        hostname: "clone-b",
        files: [{ path: "/etc/hostname", size: 10, mode: "644", sha256: "y", textPreview: "clone-b\n# real-change\n" }],
      }),
    );
    assert.equal(realHostnameChange.files.modified.length, 1);

    // Short hostnames must not mask edits to sibling tokens (e.g. `app` inside `app-db.internal`).
    const siblingHostChange = diffPoints(
      emptyState({
        hostname: "app",
        files: [{ path: "/etc/hosts", size: 28, mode: "644", sha256: "h1", textPreview: "127.0.0.1 app app-db.internal\n" }],
      }),
      emptyState({
        hostname: "web",
        files: [{ path: "/etc/hosts", size: 28, mode: "644", sha256: "h2", textPreview: "127.0.0.1 web web-db.internal\n" }],
      }),
    );
    assert.equal(siblingHostChange.files.modified.length, 1);

    // Permission-only changes to /etc/hosts or /etc/hostname must never be swallowed.
    const modeOnlyHostsChange = diffPoints(
      emptyState({
        hostname: "clone-a",
        files: [{ path: "/etc/hosts", size: 20, mode: "644", sha256: "h1", textPreview: "127.0.0.1 clone-a\n" }],
      }),
      emptyState({
        hostname: "clone-b",
        files: [{ path: "/etc/hosts", size: 20, mode: "666", sha256: "h2", textPreview: "127.0.0.1 clone-b\n" }],
      }),
    );
    assert.equal(modeOnlyHostsChange.files.modified.length, 1);
    assert.equal(modeOnlyHostsChange.files.modified[0]!.beforeMode, "644");
    assert.equal(modeOnlyHostsChange.files.modified[0]!.afterMode, "666");
  });
});

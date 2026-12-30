import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { CollectedState, RawSecretCandidate } from "../src/collector/types.js";
import { scanPointState } from "../src/scan/engine.js";

function baseState(): CollectedState {
  return {
    pointId: "pnt_scan_test",
    collectedAt: "2026-12-30T00:00:00.000Z",
    hostname: "app",
    os: "Alpine",
    kernel: "6.18",
    arch: "x86_64",
    files: [
      { path: "/root/.ssh/id_ed25519", size: 419, mode: "600", sha256: "111" },
      { path: "/app/.env", size: 120, mode: "644", sha256: "222" },
      { path: "/app/.env.example", size: 50, mode: "644", sha256: "333" },
    ],
    packages: [],
    processes: [],
    listeningPorts: [],
    suidFiles: [],
    authorizedKeysCount: 0,
    cronFiles: [],
    envKeys: [],
    warnings: [],
  };
}

describe("PointScan engine", () => {
  it("detects disk secrets, live /proc environ secrets, and artifacts without leaking raw values", () => {
    // Clearly synthetic test canary values (not real credentials).
    const fakeGh = "ghp_CANARY7x9K2mP4qR6sT8uV0wY1zA3bC5dE";
    const fakePem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAFAKECANARY\n-----END RSA PRIVATE KEY-----";
    const fakeMemSecret = "MemOnlyCanary_9kP2xQ7vL4nR8wT";
    const fakePlaceholder = "changeme_please_1234";

    const candidates: RawSecretCandidate[] = [
      { source: "file", location: "file:/app/.env", content: `GITHUB_TOKEN=${fakeGh}\nAPI_KEY=${fakePlaceholder}\n` },
      { source: "file", location: "file:/root/.ssh/id_ed25519", content: fakePem },
      {
        source: "proc-environ",
        location: "proc:pid=42(app)/environ:RUNTIME_SECRET",
        keyName: "RUNTIME_SECRET",
        content: `RUNTIME_SECRET=${fakeMemSecret}`,
      },
    ];

    const result = scanPointState(baseState(), candidates);
    const serialized = JSON.stringify(result);

    // Zero raw secret leakage check
    assert.ok(!serialized.includes(fakeGh), "Raw GitHub canary leaked!");
    assert.ok(!serialized.includes(fakeMemSecret), "Raw proc-environ canary leaked!");
    assert.ok(!serialized.includes("MIIEpAIBAAKCAQEAFAKECANARY"), "Raw PEM body leaked!");

    // Expected detections
    assert.ok(result.findings.some((f) => f.ruleId === "github-pat" && f.severity === "critical"));
    assert.ok(result.findings.some((f) => f.ruleId === "private-key-pem" && f.severity === "critical"));
    assert.ok(result.findings.some((f) => f.ruleId === "ssh-private-key-file" && f.source === "artifact"));
    assert.ok(result.findings.some((f) => f.ruleId === "dotenv-file" && f.location === "file:/app/.env"));
    assert.ok(!result.findings.some((f) => f.location === "file:/app/.env.example"));
    assert.ok(
      result.findings.some(
        (f) => f.source === "proc-environ" && f.severity === "high" && f.description.includes("live process"),
      ),
    );
    assert.ok(!result.findings.some((f) => f.location === "file:/app/.env" && f.ruleId === "env-secret-assignment"));
    assert.ok(result.counts.critical >= 3);
  });
});

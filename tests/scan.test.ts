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

  it("separates OpenAI/Anthropic keys, dedups generic assignments, and catches quoted space values", () => {
    const openai = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx1234";
    const anthropic = "sk-ant-AbCdEfGhIjKlMnOpQrStUvWx1234";
    const quoted = "c0rrect horse battery staple 42";
    const candidates: RawSecretCandidate[] = [
      {
        source: "file",
        location: "file:/app/.env",
        content: [
          `OPENAI_API_KEY=${openai}`,
          `ANTHROPIC_API_KEY=${anthropic}`,
          `DB_PASSWORD="${quoted}"`,
          "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
          "SOME_TOKEN=changeme_please_1234",
        ].join("\n"),
      },
      {
        source: "proc-environ",
        location: "proc:pid=7(worker)/environ:DB_PASSWORD",
        keyName: "DB_PASSWORD",
        content: `DB_PASSWORD="${quoted}"`,
      },
    ];

    const result = scanPointState(baseState(), candidates);
    const serialized = JSON.stringify(result);

    for (const secret of [openai, anthropic, quoted]) {
      assert.ok(!serialized.includes(secret), `Raw secret leaked into scan result: ${secret}`);
    }

    assert.equal(result.findings.filter((f) => f.ruleId === "openai-api-key").length, 1);
    assert.equal(result.findings.filter((f) => f.ruleId === "anthropic-api-key").length, 1);
    assert.equal(
      result.findings.filter((f) => f.ruleId === "env-secret-assignment" && f.source === "file").length,
      1,
      "generic assignment should not duplicate specific key findings",
    );
    const fileGeneric = result.findings.find(
      (f) => f.ruleId === "env-secret-assignment" && f.source === "file",
    );
    assert.equal(fileGeneric?.line, 3);
    assert.ok(fileGeneric?.redactedPreview.includes("****"));
    assert.ok(
      result.findings.some(
        (f) => f.ruleId === "env-secret-assignment" && f.source === "proc-environ" && f.severity === "high",
      ),
    );
    assert.ok(!result.findings.some((f) => f.location.includes("AKIAIOSFODNN7EXAMPLE")));
    assert.ok(!result.findings.some((f) => f.redactedPreview.includes("AKIAIOSFODNN7EXAMPLE")));
  });

  it("detects PGP and ENCRYPTED PEM headers and dedups repeats per line while keeping distinct lines", () => {
    const token = "ghp_REPEATCANARY7x9K2mP4qR6sT8uV0wY1z";
    const pgpBody = "lQOYBPgpSecretBodyMaterial9876543210";
    const candidates: RawSecretCandidate[] = [
      {
        source: "file",
        location: "file:/root/pgp.asc",
        content: `-----BEGIN PGP PRIVATE KEY BLOCK-----\n${pgpBody}\n-----END PGP PRIVATE KEY BLOCK-----`,
      },
      {
        source: "file",
        location: "file:/etc/other.pem",
        content: "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIEEncryptedBody\n-----END ENCRYPTED PRIVATE KEY-----",
      },
      {
        source: "file",
        location: "file:/app/.env",
        content: `${token} ${token}\n${token}`,
      },
    ];

    const result = scanPointState(baseState(), candidates);
    const serialized = JSON.stringify(result);
    assert.ok(!serialized.includes(pgpBody));
    assert.ok(!serialized.includes(token));
    assert.ok(!serialized.includes("MIIEEncryptedBody"));
    assert.ok(!serialized.includes("-----BEGIN ENCRYPTED PRIVATE KEY-----"));

    const pemFindings = result.findings.filter((f) => f.ruleId === "private-key-pem");
    assert.equal(pemFindings.length, 2);
    assert.ok(pemFindings.every((f) => f.redactedPreview === "-----BEGIN **** PRIVATE KEY-----"));

    const ghFindings = result.findings.filter((f) => f.ruleId === "github-pat");
    assert.equal(ghFindings.length, 2, "same line duplicate deduped; second line kept as its own finding");
    assert.deepEqual(ghFindings.map((f) => f.line).sort(), [1, 2]);
  });

  it("sanitizes point IDs, candidate locations, and cmdline findings", () => {
    const token = "ghp_INJECTCANARY7x9K2mP4qR6sT8uV0wY";
    const state = { ...baseState(), pointId: `pnt_\u001b[31m${token}` };
    const candidates: RawSecretCandidate[] = [
      {
        source: "proc-cmdline",
        location: "proc:pid=1(evil\u0000name)/cmdline\u001b[31m",
        content: `worker --token ${token}`,
      },
    ];
    const result = scanPointState(state, candidates);
    const serialized = JSON.stringify(result);
    assert.ok(!serialized.includes(token));
    assert.ok(!serialized.includes("\u001b"));
    assert.ok(!serialized.includes("\u0000"));
    assert.ok(result.pointId.startsWith("pnt_[31m"));
    assert.ok(result.findings.some((f) => f.ruleId === "github-pat" && f.source === "proc-cmdline"));
  });

  it("detects RAM-only proc-mem secrets, upgrades severity, and deduplicates same-PID env duplicates", () => {
    const ramOnly = "RamHeapOnly_9kP2xQ7vL4nR8wT5";
    const envDup = "EnvAlsoOnStack_3zM6nB9vC2xL5kJ";
    const candidates: RawSecretCandidate[] = [
      {
        source: "proc-environ",
        location: "proc:pid=10(sh)/environ:RUNTIME_API_KEY",
        keyName: "RUNTIME_API_KEY",
        content: `RUNTIME_API_KEY=${envDup}`,
      },
      {
        source: "proc-mem",
        location: "proc:pid=10(sh)/mem:stack",
        content: `RUNTIME_API_KEY=${envDup}\n`,
      },
      {
        source: "proc-mem",
        location: "proc:pid=22(awk)/mem:heap",
        content: `unrelated noise string\nRAM_ONLY_API_KEY=${ramOnly}\n`,
      },
    ];
    const result = scanPointState(baseState(), candidates);
    const serialized = JSON.stringify(result);
    assert.ok(!serialized.includes(ramOnly), "raw proc-mem secret leaked");
    assert.ok(!serialized.includes(envDup), "raw proc-environ secret leaked");

    const memFindings = result.findings.filter((f) => f.source === "proc-mem");
    assert.equal(memFindings.length, 1, "stack copy of pid=10 environ secret should be deduped");
    assert.equal(memFindings[0]!.location, "proc:pid=22(awk)/mem:heap");
    assert.equal(memFindings[0]!.severity, "high");
    assert.match(memFindings[0]!.description, /heap\/memory/);
  });

  it("detects passphrase, credential, dotted keys, renamed SSH keys, unknown-prefix tokens, and cross-rule proc-mem dedup", () => {
    const passPhrase = "PassPhrase_9kP2xQ7vL4nR8wT5";
    const credVal = "CredValue_3zM6nB9vC2xL5kJ8";
    const dottedVal = "DottedDb_7qR8sT2vW4xY6zA1";
    const customPrefix = "acme_live_9xK2mP4qR6sT8uV0wY1zA3";
    const sampleSecret = "x9K2mP_sample_7qR8sT2vW4zA";
    const state: CollectedState = {
      ...baseState(),
      files: [
        { path: "/root/.ssh/id_rsa_v2", size: 419, mode: "600", sha256: "999" },
        { path: "/root/.ssh/id_rsa_v2.pub", size: 99, mode: "644", sha256: "888" },
      ],
    };
    const candidates: RawSecretCandidate[] = [
      {
        source: "file",
        location: "file:/app/settings.properties",
        content: [
          `key_passphrase=${passPhrase}`,
          `service_credential=${credVal}`,
          `spring.datasource.password=${dottedVal}`,
          `VENDOR_FOO=${customPrefix}`,
          `API_TOKEN=${sampleSecret}`,
          "FILE_HASH=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "REQ_ID=550e8400-e29b-41d4-a716-446655440000",
        ].join("\n"),
      },
      {
        source: "proc-environ",
        location: "proc:pid=77(app)/environ:VENDOR_FOO",
        keyName: "VENDOR_FOO",
        content: `VENDOR_FOO=${customPrefix}`,
      },
      {
        source: "proc-mem",
        location: "proc:pid=77(app)/mem:heap",
        content: `${customPrefix}\n`,
      },
    ];

    const result = scanPointState(state, candidates);
    const serialized = JSON.stringify(result);

    for (const raw of [passPhrase, credVal, dottedVal, customPrefix, sampleSecret]) {
      assert.ok(!serialized.includes(raw), `raw secret leaked: ${raw}`);
    }

    assert.ok(result.findings.some((f) => f.ruleId === "ssh-private-key-file" && f.location === "file:/root/.ssh/id_rsa_v2"));
    assert.ok(!result.findings.some((f) => f.location.endsWith(".pub")));
    assert.ok(result.findings.filter((f) => f.source === "file" && f.ruleId === "env-secret-assignment").length >= 4);
    assert.ok(result.findings.some((f) => f.source === "file" && f.ruleId === "unknown-key-token"));
    assert.equal(
      result.findings.filter((f) => f.source === "proc-mem").length,
      0,
      "same-PID proc-mem copy should dedupe even when matched by a different rule",
    );
    assert.ok(!serialized.includes("550e8400-e29b-41d4-a716-446655440000"));
    assert.ok(!serialized.includes("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
  });
});

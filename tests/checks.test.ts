import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { decodeProcNetAddr, parseCollectorOutput } from "../src/collector/collect.js";
import { buildCollectorScript } from "../src/collector/script.js";
import { DEFAULT_CONFIG, meetsSeverity } from "../src/config.js";
import { diffPoints, unifiedDiff } from "../src/diff/engine.js";
import { explainReport, validateLlmBaseUrl } from "../src/explain/engine.js";
import { renderHtml } from "../src/report/html.js";
import { renderJson } from "../src/report/json.js";
import { renderMarkdown } from "../src/report/markdown.js";
import { buildReport, computeRiskLevel, evaluatePolicy } from "../src/report/model.js";
import { renderSarif } from "../src/report/sarif.js";
import { renderText } from "../src/report/text.js";
import { scanPointState } from "../src/scan/engine.js";
import {
  fingerprintSecret,
  isLikelyGenericSecret,
  looksLikePlaceholder,
  maskSecret,
  redactText,
  sanitizeBlock,
  sanitizeInline,
  shannonEntropy,
} from "../src/scan/redact.js";
import { SECRET_RULES, SENSITIVE_ARTIFACT_PATTERNS, SENSITIVE_KEY_NAME_RE } from "../src/scan/rules.js";

function walkTs(dir: string): string[] {
  const out: string[] = [];
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, ent.name);
    if (ent.isDirectory()) out.push(...walkTs(p));
    else if (ent.name.endsWith(".ts")) out.push(p);
  }
  return out;
}

describe("200+ Comprehensive Checks — Rules, Keywords & Scorer", () => {
  const sensitiveKeywords = [
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
    "CREDENTIAL",
    "CREDS",
    "PWD",
    "API_KEY",
    "API-KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "AUTH_KEY",
    "AUTH_TOKEN",
    "REFRESH_TOKEN",
    "ACCESS_TOKEN",
    "SESSION_TOKEN",
    "SESSION_KEY",
    "SIGNING_KEY",
    "ENCRYPTION_KEY",
    "MASTER_KEY",
    "CLIENT_SECRET",
    "CLIENT_KEY",
    "SERVICE_KEY",
    "WEBHOOK_SECRET",
    "HMAC_KEY",
    "JWT_SECRET",
    "DB_PASS",
    "CONNECTION_STRING",
  ];
  for (const kw of sensitiveKeywords) {
    it(`keyword ${kw} triggers both SENSITIVE_KEY_NAME_RE and env-secret-assignment`, () => {
      assert.equal(SENSITIVE_KEY_NAME_RE.test(kw), true);
      const canary = `KwCheck_${kw.slice(0, 4)}_9kP2xQ7vL4nR`;
      const res = scanPointState(
        {
          pointId: "pnt_kw",
          collectedAt: "2027-01-01T00:00:00Z",
          hostname: "h",
          os: "Alpine",
          kernel: "6",
          arch: "x64",
          files: [],
          packages: [],
          processes: [],
          listeningPorts: [],
          suidFiles: [],
          authorizedKeysCount: 0,
          cronFiles: [],
          envKeys: [],
          warnings: [],
        },
        [{ source: "file", location: "file:/app/cfg.env", content: `${kw}=${canary}` }],
      );
      assert.ok(res.findings.length >= 1, `expected finding for ${kw}`);
      assert.ok(!JSON.stringify(res).includes(canary));
    });
  }

  const knownRuleSamples: readonly [string, string][] = [
    ["private-key-pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIEBodySample1234\n-----END RSA PRIVATE KEY-----"],
    ["private-key-pem", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAABodySample1234\n-----END OPENSSH PRIVATE KEY-----"],
    ["private-key-pem", "-----BEGIN EC PRIVATE KEY-----\nMHcCBodySample1234\n-----END EC PRIVATE KEY-----"],
    ["private-key-pem", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBodySample1234\n-----END PGP PRIVATE KEY BLOCK-----"],
    ["private-key-pem", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFBodySample1234\n-----END ENCRYPTED PRIVATE KEY-----"],
    ["aws-access-key-id", "AKIA9K2MP4QR6ST8UV0W"],
    ["aws-access-key-id", "ASIA9K2MP4QR6ST8UV0W"],
    ["aws-access-key-id", "AROA9K2MP4QR6ST8UV0W"],
    ["aws-access-key-id", "AIDA9K2MP4QR6ST8UV0W"],
    ["github-pat", "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456"],
    ["github-pat", "gho_AbCdEfGhIjKlMnOpQrStUvWxYz123456"],
    ["github-pat", "ghu_AbCdEfGhIjKlMnOpQrStUvWxYz123456"],
    ["github-pat", "ghs_AbCdEfGhIjKlMnOpQrStUvWxYz123456"],
    ["github-pat", "ghr_AbCdEfGhIjKlMnOpQrStUvWxYz123456"],
    ["github-pat", "github_pat_11ABCDEFG_0123456789abcdefghij"],
    ["openai-api-key", "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx123456"],
    ["openai-api-key", "sk-live-AbCdEfGhIjKlMnOpQrStUvWx123456"],
    ["anthropic-api-key", "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWx1234"],
    ["google-api-key", "AIzaSyA9B8C7D6E5F4G3H2I1J0K_L-M1N2O3P4Q"],
    ["slack-token", "xoxb-1234567890-abcdefGHIJKL"],
    ["slack-token", "xoxp-1234567890-abcdefGHIJKL"],
    ["stripe-secret-key", "sk" + "_live_0123456789abcdefghij1234"],
    ["stripe-secret-key", "rk" + "_live_0123456789abcdefghij1234"],
    ["postgres-uri-password", "postgres://app:Str0ng'Pass9@db:5432/prod"],
    ["postgres-uri-password", "mysql://root:Str0ngPass9@mysql:3306/app"],
    ["postgres-uri-password", "mongodb+srv://svc:Str0ngPass9@cluster/db"],
    ["postgres-uri-password", "redis://default:Str0ngPass9@redis:6379/0"],
    ["jwt-token", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.AbCdEfGhIjKlMnOpQrSt"],
    ["boxd-api-key", "bxd_AbCdEfGhIjKlMnOpQrSt1234"],
    ["boxd-api-key", "vtx_AbCdEfGhIjKlMnOpQrSt1234"],
    ["boxd-api-key", "vxk_AbCdEfGhIjKlMnOpQrSt1234"],
  ];
  for (let i = 0; i < knownRuleSamples.length; i++) {
    const [ruleId, sample] = knownRuleSamples[i]!;
    it(`rule ${ruleId} sample #${i + 1} matches and redacts without raw leak`, () => {
      const rule = SECRET_RULES.find((r) => r.id === ruleId);
      assert.ok(rule);
      const re = new RegExp(rule.pattern.source, rule.pattern.flags.replace("g", ""));
      assert.ok(re.test(sample), `rule ${ruleId} did not match sample #${i + 1}`);
      if (ruleId !== "private-key-pem") {
        const scrubbed = redactText(sample);
        assert.ok(scrubbed.includes("****"));
      } else {
        assert.equal(sanitizeBlock(sample), "-----BEGIN **** PRIVATE KEY-----");
      }
    });
  }

  const sshCases: readonly [string, boolean][] = [
    ["/root/.ssh/id_rsa", true],
    ["/root/.ssh/id_rsa_v2", true],
    ["/home/dev/.ssh/id_ed25519", true],
    ["/home/dev/.ssh/id_ed25519_prod", true],
    ["/home/dev/.ssh/id_ecdsa-backup", true],
    ["/root/.ssh/id_dsa.old", true],
    ["/root/.ssh/id_rsa.pub", false],
    ["/root/.ssh/id_ed25519_prod.pub", false],
    ["/root/.ssh/known_hosts", false],
    ["/root/.ssh/config", false],
  ];
  const sshRule = SENSITIVE_ARTIFACT_PATTERNS.find((a) => a.id === "ssh-private-key-file")!;
  for (const [path, expected] of sshCases) {
    it(`ssh-private-key-file ${expected ? "flags" : "ignores"} ${path}`, () => {
      assert.equal(sshRule.match(path), expected);
    });
  }

  const genericPositives = [
    "acme_live_9xK2mP4qR6sT8uV0wY1zA3",
    "corp-tok-8fK2mP9qR4sT7uV1wX3yZ5",
    "vendor_v2_AbCdEfGh1234567890XyZ",
    "9kP2xQ7vL4nR8wT5mZ3bC6dE1fG",
    "Zp9#kL2!qR7@mN4$vW8xY1",
  ];
  const genericNegatives = [
    "550e8400-e29b-41d4-a716-446655440000",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "0123456789abcdef0123456789abcdef",
    "/usr/local/lib/node_modules/pkg/index.js",
    "https://github.com/Pranav1632/pointsafe",
    "2027-01-01T18:55:48.000Z",
    "v1.23.45-release.20270101",
    "Abc123Abc123Abc123Abc123Abc123",
    "AKIAIOSFODNN7EXAMPLE",
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI",
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCg",
    "short123",
  ];
  for (const val of genericPositives) {
    it(`unknown-key scorer detects ${val.slice(0, 12)}...`, () => {
      assert.equal(isLikelyGenericSecret(val), true);
    });
  }
  for (const val of genericNegatives) {
    it(`unknown-key scorer rejects FP ${val.slice(0, 20)}`, () => {
      assert.equal(isLikelyGenericSecret(val), false);
    });
  }

  const placeholderCases: readonly [string, boolean][] = [
    ["AKIAIOSFODNN7EXAMPLE", true],
    ["example_value", true],
    ["changeme123", true],
    ["change_me_now", true],
    ["your_api_key_here", true],
    ["dummy_secret_value", true],
    ["sample_token_here", true],
    ["test_value", true],
    ["test_key", true],
    ["xxxxxxxxxx", true],
    ["0000000000", true],
    ["${API_SECRET}", true],
    ["test_prod_9kL2mP4qR6sT8uV", false],
    ["x9K2mP_sample_7qR8sT2vW", false],
    ["my_example_token_9xK2mP4qR6sT", false],
    ["SuperStr0ngDBPass99!", false],
  ];
  for (const [val, expected] of placeholderCases) {
    it(`placeholder filter(${val.slice(0, 18)}) === ${expected}`, () => {
      assert.equal(looksLikePlaceholder(val), expected);
    });
  }
});

describe("200+ Comprehensive Checks — Redaction, Formatting, Collector & Diff", () => {
  const maskLengths = [0, 1, 4, 8, 9, 12, 16, 17, 32, 64];
  for (const len of maskLengths) {
    it(`maskSecret never returns full secret for length ${len}`, () => {
      const s = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6".repeat(3).slice(0, len);
      const masked = maskSecret(s);
      assert.ok(masked.includes("****"));
      if (len >= 5) assert.ok(!masked.includes(s));
    });
  }

  const urlChecks: readonly [string, boolean][] = [
    ["https://api.openai.com/v1", true],
    ["https://api.anthropic.com", true],
    ["http://127.0.0.1:11434/v1", true],
    ["http://localhost:8080/v1", true],
    ["http://[::1]:11434/v1", true],
    ["http://evil.example.com/v1", false],
    ["https://user:pass@api.openai.com/v1", false],
    ["file:///etc/passwd", false],
    ["not-a-url", false],
  ];
  for (const [u, ok] of urlChecks) {
    it(`validateLlmBaseUrl ${ok ? "accepts" : "rejects"} ${u}`, () => {
      if (ok) assert.ok(validateLlmBaseUrl(u));
      else assert.throws(() => validateLlmBaseUrl(u));
    });
  }

  const addrChecks: readonly [string, boolean, string, number][] = [
    ["00000000:0050", false, "0.0.0.0", 80],
    ["0100007F:238B", false, "127.0.0.1", 9099],
    ["0A000002:01BB", false, "2.0.0.10", 443],
    ["00000000000000000000000000000000:1F90", true, "::", 8080],
    ["00000000000000000000000001000000:0016", true, "::1", 22],
    ["0000000000000000ffff00000100007f:0050", true, "::ffff:127.0.0.1", 80],
  ];
  for (const [hex, v6, ip, port] of addrChecks) {
    it(`decodeProcNetAddr decodes ${hex} -> ${ip}:${port}`, () => {
      assert.deepEqual(decodeProcNetAddr(hex, v6), { address: ip, port });
    });
  }

  const sevPairs: readonly [Parameters<typeof meetsSeverity>[0], Parameters<typeof meetsSeverity>[1], boolean][] = [
    ["low", "low", true],
    ["low", "medium", false],
    ["medium", "high", false],
    ["high", "high", true],
    ["critical", "high", true],
    ["critical", "critical", true],
    ["high", "critical", false],
  ];
  for (const [a, b, expected] of sevPairs) {
    it(`meetsSeverity(${a}, ${b}) === ${expected}`, () => {
      assert.equal(meetsSeverity(a, b), expected);
    });
  }

  const xssPayloads = [
    "<script>alert(1)</script>",
    "\"><img src=x onerror=alert(1)>",
    "javascript:alert(1)",
    "| col | break |",
    "```triple```backticks",
    "\u001b[31mansi\u001b[0m\u202Ebidi",
  ];
  for (let i = 0; i < xssPayloads.length; i++) {
    const payload = xssPayloads[i]!;
    it(`all 5 report renderers neutralize injection vector #${i + 1}`, () => {
      const report = buildReport({
        mode: "scan",
        targetPointId: `pnt_${payload}`,
        timings: [],
        totalWallMs: 1,
        warnings: [payload],
        scan: {
          pointId: "p",
          findings: [
            {
              id: "PSF-001",
              ruleId: "env-secret-assignment",
              title: payload,
              severity: "high",
              source: "file",
              location: `file:/app/${payload}`,
              redactedPreview: "****",
              fingerprint: fingerprintSecret(payload),
              description: payload,
            },
          ],
          counts: { critical: 0, high: 1, medium: 0, low: 0 },
          totalScannedCandidates: 1,
        },
        failOn: "high",
      });
      const html = renderHtml(report);
      assert.ok(!html.includes("<script>alert(1)</script>"), "HTML must escape <script>");
      assert.ok(!html.includes("<img src=x onerror=alert(1)>"), "HTML must escape <img>");
      const json = renderJson(report);
      assert.doesNotThrow(() => JSON.parse(json), "JSON renderer must produce valid JSON");
      assert.ok(!json.includes("\u001b"), "JSON must strip ANSI escapes");
      const md = renderMarkdown(report);
      const mdProse = md.replace(/`+[^`]*`+/g, "");
      assert.ok(!mdProse.includes("<script>alert(1)</script>"), "Markdown prose must escape <script>");
      assert.ok(!mdProse.includes("<img src=x onerror=alert(1)>"), "Markdown prose must escape <img>");
      assert.ok(!md.includes("\u001b"), "Markdown must strip ANSI escapes");
      const sarif = renderSarif(report);
      assert.doesNotThrow(() => JSON.parse(sarif), "SARIF renderer must produce valid JSON");
      assert.ok(!sarif.includes("\u001b"), "SARIF must strip ANSI escapes");
      const txt = renderText(report);
      assert.ok(!txt.includes("\u001b"), "Text must strip ANSI escapes");
    });
  }

  it("text report displays explicit mode delta when file permissions drift", () => {
    const diff = diffPoints(
      {
        pointId: "b",
        collectedAt: "2027-01-01T00:00:00Z",
        hostname: "h",
        os: "Alpine",
        kernel: "6",
        arch: "x64",
        files: [{ path: "/etc/hosts", size: 20, mode: "644", sha256: "1", textPreview: "127.0.0.1 h\n" }],
        packages: [],
        processes: [],
        listeningPorts: [],
        suidFiles: [],
        authorizedKeysCount: 0,
        cronFiles: [],
        envKeys: [],
        warnings: [],
      },
      {
        pointId: "t",
        collectedAt: "2027-01-01T00:00:00Z",
        hostname: "h2",
        os: "Alpine",
        kernel: "6",
        arch: "x64",
        files: [{ path: "/etc/hosts", size: 20, mode: "666", sha256: "2", textPreview: "127.0.0.1 h2\n" }],
        packages: [],
        processes: [],
        listeningPorts: [],
        suidFiles: [],
        authorizedKeysCount: 0,
        cronFiles: [],
        envKeys: [],
        warnings: [],
      },
    );
    const txt = renderText(buildReport({ mode: "diff", targetPointId: "t", baselinePointId: "b", timings: [], totalWallMs: 1, warnings: [], diff }));
    assert.match(txt, /\/etc\/hosts.*mode 644->666/);
  });

  it("risk, policy, entropy, diff, and collector scripts satisfy core invariants", async () => {
    assert.equal(computeRiskLevel(undefined, undefined), "none");
    assert.equal(evaluatePolicy({ failOn: "high" }).passed, true);
    assert.equal(shannonEntropy(""), 0);
    assert.ok(shannonEntropy("aB1!cD2@eF3#") > 3.5);
    assert.ok(unifiedDiff("/etc/x", "a\nb\n", "a\nc\n").includes("-b"));
    assert.ok(buildCollectorScript(DEFAULT_CONFIG).includes("PS|DONE|OK"));
    assert.ok(buildCollectorScript(DEFAULT_CONFIG, { offlineTargetRoot: "/mnt/pointsafe-target" }).includes("PS|MODE|offline-disk"));
    assert.equal(parseCollectorOutput("p", "PS|HOST|ok\nPS|DONE|OK\n").state.warnings.length, 0);
    const ex = await explainReport(buildReport({ mode: "scan", targetPointId: "p", timings: [], totalWallMs: 1, warnings: [] }));
    assert.equal(ex.mode, "offline");
  });
});

describe("Static Source-Code Security & Hygiene Audit", () => {
  const srcFiles = walkTs("src");

  for (const file of srcFiles) {
    const content = readFileSync(file, "utf8");
    const short = file.replace(/\\/g, "/");

    it(`security audit: ${short} has no eval, Function constructor, or innerHTML`, () => {
      assert.ok(!/\beval\s*\(/.test(content), `${short} uses eval()`);
      assert.ok(!/\bnew\s+Function\s*\(/.test(content), `${short} uses new Function()`);
      assert.ok(!/\.innerHTML\s*=/.test(content), `${short} assigns innerHTML`);
    });

    it(`secret hygiene audit: ${short} has no hardcoded real credentials`, () => {
      assert.ok(!/ghp_[A-Za-z0-9]{25,}/.test(content), `${short} contains raw ghp_ token`);
      assert.ok(!/bxd_[A-Za-z0-9_-]{20,}/.test(content), `${short} contains raw bxd_ token`);
      const withoutAwsDocDummy = content.replaceAll("AKIAIOSFODNN7EXAMPLE", "");
      assert.ok(!/AKIA[0-9A-Z]{16}/.test(withoutAwsDocDummy), `${short} contains raw AKIA key`);
    });
  }

  it("SQLite store uses parameterized prepared statements with zero string interpolation in SQL", () => {
    const storeCode = readFileSync("src/agent/store.ts", "utf8");
    assert.ok(!/\.prepare\(\s*`[^`]*\$\{/.test(storeCode), "SQL prepare() must never interpolate variables");
    assert.ok(!/\.exec\(\s*`[^`]*\$\{/.test(storeCode), "SQL exec() must never interpolate variables");
    assert.ok(storeCode.includes("PRAGMA foreign_keys = ON;"));
    assert.ok(storeCode.includes("PRAGMA journal_mode = WAL;"));
    assert.ok(storeCode.includes("PRAGMA busy_timeout = 5000;"));
    assert.ok(storeCode.includes("validateAndSanitizeReport"));
  });

  it("sanitizeInline neutralizes CRLF, ANSI, and Unicode bidi overrides", () => {
    const clean = sanitizeInline("a\r\nb\u001b[31m\u202Ec");
    assert.ok(!/[\r\n\u001b\u202e]/.test(clean));
  });
});

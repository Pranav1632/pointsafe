import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { parseCollectorOutput } from "../src/collector/collect.js";
import { redactText, sanitizeBlock, sanitizeInline } from "../src/scan/redact.js";

/** Deterministic Mulberry32 PRNG so every fuzz case is 100% reproducible across runs and OSes. */
function makeRng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick<T>(rng: () => number, items: readonly T[]): T {
  return items[Math.floor(rng() * items.length)]!;
}

function randAlphaNum(rng: () => number, len: number): string {
  const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  let out = "";
  for (let i = 0; i < len; i++) out += chars[Math.floor(rng() * chars.length)]!;
  return out;
}

function b64(s: string): string {
  return `b64:${Buffer.from(s, "utf8").toString("base64")}`;
}

describe("Property & fuzz verification (1,000 deterministic cases)", () => {
  it("never leaks raw secrets or throws across 600 randomized redaction cases", () => {
    const rng = makeRng(0x5a17f00d);
    const specialBits = ["$&", "$1", "$$", "$'", "!", "%", "+", "_", "-", "~"];
    const prefixes = ["ghp_", "sk-ant-", "sk-proj-", "bxd_", "vtx_"];
    const keys = [
      "DB_PASSWORD",
      "api_key",
      "key_passphrase",
      "service_credential",
      "spring.datasource.password",
      "auth_token",
      "webhook_secret",
      "CLIENT_KEY",
      "db_pass",
    ];
    const noisePrefix = [
      "",
      "mode=prod ",
      "env=staging\\nport=8080\\n",
      "header: ok; ",
      "\u001b[31mwarn\u001b[0m ",
      "note\u202Ebidi ",
    ];

    for (let i = 0; i < 600; i++) {
      const mode = i % 6;
      const noise = pick(rng, noisePrefix);
      let rawSecret: string;
      let input: string;

      if (mode === 0) {
        // Known vendor-prefix token with optional trailing random chars
        const prefix = pick(rng, prefixes);
        rawSecret = `${prefix}${randAlphaNum(rng, 24 + Math.floor(rng() * 10))}`;
        input = `${noise}tok=${rawSecret} end`;
      } else if (mode === 1) {
        // Sensitive assignment with `$&` / `$1` / `$$` replacement metacharacters
        const k = pick(rng, keys);
        rawSecret = `Fuzz${pick(rng, specialBits)}${randAlphaNum(rng, 14)}${pick(rng, specialBits)}9Z`;
        input = `${noise}${k}="${rawSecret}" after`;
      } else if (mode === 2) {
        // Sensitive bare assignment following a non-sensitive key
        const k = pick(rng, keys);
        rawSecret = `Bare${randAlphaNum(rng, 16)}xY`;
        input = `${noise}mode=production\\n${k}=${rawSecret}\\n`;
      } else if (mode === 3) {
        // Database URI with embedded credential
        rawSecret = `Db${pick(rng, specialBits)}${randAlphaNum(rng, 14)}9`;
        input = `${noise}postgres://app:${rawSecret}@db.internal:5432/prod`;
      } else if (mode === 4) {
        // Authorization header (Bearer / Basic / Token)
        const scheme = pick(rng, ["Bearer", "Basic", "Token"]);
        rawSecret = `Hdr${randAlphaNum(rng, 20)}!`;
        input = `${noise}Authorization: ${scheme} ${rawSecret}`;
      } else {
        // Unterminated or complete PEM private key block
        const kind = pick(rng, ["RSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK"]);
        rawSecret = `MIIEFuzzPemBody${randAlphaNum(rng, 24)}`;
        input =
          i % 12 === 5
            ? `${noise}-----BEGIN ${kind}-----\n${rawSecret}`
            : `${noise}-----BEGIN ${kind}-----\n${rawSecret}\n-----END ${kind}-----\ntail`;
      }

      const outRedact = redactText(input);
      const outInline = sanitizeInline(input);
      const outBlock = sanitizeBlock(input);

      assert.ok(!outRedact.includes(rawSecret), `case ${i} mode ${mode}: redactText leaked raw secret`);
      assert.ok(!outInline.includes(rawSecret), `case ${i} mode ${mode}: sanitizeInline leaked raw secret`);
      assert.ok(!outBlock.includes(rawSecret), `case ${i} mode ${mode}: sanitizeBlock leaked raw secret`);
      assert.ok(!/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u202a-\u202e]/.test(outInline), `case ${i}: control/bidi survived sanitizeInline`);
    }
  });

  it("resists delimiter injection, truncation, and invalid encodings across 400 parser fuzz cases", () => {
    const rng = makeRng(0xc0ffee42);
    const hostileChars = ["|", "\n", "\r", "\u001b[31m", "\u202E", "\0", "PS|DONE|OK", "PS|FILE|fake"];

    for (let i = 0; i < 400; i++) {
      const secret = `FuzzParse_${randAlphaNum(rng, 18)}`;
      const hostile = `${pick(rng, hostileChars)}_${randAlphaNum(rng, 6)}_${pick(rng, hostileChars)}`;
      const includeDone = i % 5 !== 0;
      const lines = [
        `PS|HOST|${b64(hostile)}`,
        `PS|OS|${i % 4 === 0 ? "hex:zz_bad" : b64(`Alpine ${hostile}`)}`,
        `PS|KERNEL|${b64("6.18.0")}`,
        `PS|ARCH|${b64("x86_64")}`,
        `PS|PROC|${10 + i}|${b64(hostile)}|0|1024|${b64("/bin/app")}|${b64(`app --token=${secret}`)}`,
        `PS|FILE|${b64(`/etc/${hostile}.conf`)}|32|${b64("644")}|${b64("abc123")}`,
        `PS|SECCAND|file|${b64(`/etc/${hostile}.conf`)}|${b64("644")}|${b64(`DB_PASSWORD=${secret}\n`)}`,
        // Bogus/corrupt wire lines that must never crash the parser
        `PS|PORT|tcp|${randAlphaNum(rng, 12)}`,
        `PS|PKG|apk|${i % 3 === 0 ? "b64:!!!invalid!!!" : b64(`pkg-${i}-1.0-r0`)}|`,
        `PS|SECCAND|proc-mem|notanumber|${b64("x")}|${b64("heap")}|${b64(secret)}`,
      ];
      if (includeDone) lines.push("PS|DONE|OK");

      const { state } = parseCollectorOutput(`pnt_${hostile}`, lines.join("\n"));
      const serialized = JSON.stringify(state);

      assert.ok(!serialized.includes(secret), `parser case ${i}: raw secret leaked into CollectedState`);
      assert.ok(!/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u202a-\u202e]/.test(serialized), `parser case ${i}: control/bidi survived state serialization`);
      assert.ok(state.files.length >= 1, `parser case ${i}: valid encoded file record should parse`);
      if (!includeDone) {
        assert.ok(
          state.warnings.some((w) => w.includes("PS|DONE|OK")),
          `parser case ${i}: missing sentinel warning expected`,
        );
      }
    }
  });
});

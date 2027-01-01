import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  fingerprintSecret,
  isLikelyGenericSecret,
  looksLikePlaceholder,
  maskSecret,
  redactText,
  sanitizeBlock,
  sanitizeInline,
  sanitizeLine,
  shannonEntropy,
  stripControlChars,
} from "../src/scan/redact.js";

describe("redact helpers", () => {
  it("masks secrets without exposing raw values", () => {
    const raw = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz1234567890";
    const masked = maskSecret(raw);
    assert.ok(!masked.includes(raw));
    assert.ok(masked.includes("****"));
    assert.ok(masked.endsWith("7890"));
    assert.equal(maskSecret("short"), "****");
  });

  it("fingerprints deterministically with 16 hex chars", () => {
    const fp1 = fingerprintSecret("canary-value-1");
    const fp2 = fingerprintSecret("canary-value-1");
    const fp3 = fingerprintSecret("canary-value-2");
    assert.equal(fp1, fp2);
    assert.notEqual(fp1, fp3);
    assert.match(fp1, /^[0-9a-f]{16}$/);
  });

  it("distinguishes placeholders and computes entropy", () => {
    assert.equal(looksLikePlaceholder("example_value"), true);
    assert.equal(looksLikePlaceholder("changeme123"), true);
    assert.equal(looksLikePlaceholder("aaaaaaaaaa"), true);
    assert.equal(looksLikePlaceholder("short"), true);
    assert.equal(looksLikePlaceholder("K9mP2xQ8vL4nR7wT"), false);
    assert.ok(shannonEntropy("aaaa") === 0);
    assert.ok(shannonEntropy("aB1!cD2@eF3#") > 3.2);
  });

  it("redacts secrets from config lines and command lines", () => {
    const fakeAws = "AKIAIOSFODNN7EXAMPLE";
    const fakeGh = "ghp_X9kL2mP4qR6sT8uV0wY1zA3bC5dE7fG9";
    const fakePw = "SuperStr0ngDBPass99!";
    const fakeCli = "Tok9xLmP2qR7vW4zA8bC";
    const fakeBearer = "eyJabc123DEF456ghi789JKL012mno";

    const line = `key=${fakeAws} gh=${fakeGh} postgres://app:${fakePw}@db:5432/prod --token=${fakeCli} Authorization: Bearer ${fakeBearer}`;
    const scrubbed = redactText(line);

    for (const secret of [fakeAws, fakeGh, fakePw, fakeCli, fakeBearer]) {
      assert.ok(!scrubbed.includes(secret), `Leaked secret fragment: ${secret}`);
    }
    assert.ok(scrubbed.includes("****"));
  });

  it("redacts quoted assignments with spaces, hyphenated keys, CLI values, and $ replacement patterns", () => {
    const phrase = "correct horse battery staple";
    const dollar = "p$&q$1$$wR7vW4nB8tY";
    const input = [
      `DB_PASSWORD="${phrase}"`,
      `client-secret: "${dollar}"`,
      `--password "${phrase}" --token=${dollar}`,
      `postgres://app:${dollar}@db:5432/prod`,
      `Authorization: Bearer ${dollar}`,
    ].join("\n");

    const out = redactText(input);
    for (const raw of [phrase, dollar]) {
      assert.ok(!out.includes(raw), `Raw value leaked: ${raw}`);
    }
    assert.ok(out.includes("****"));
    assert.match(out, /DB_PASSWORD="[^"\n]*\*\*\*\*[^"\n]*"/, "assignment quotes preserved");
    assert.ok(out.includes("postgres://app:"), "URL structure preserved");
    assert.ok(out.includes("@db:5432/prod"), "URL host/path preserved");
    assert.ok(!out.includes("$&q$1"), "replacement metacharacters must not be interpreted");

    // A secret containing $& must not corrupt sibling text the way String.replace would.
    const single = redactText(`x DB_PASSWORD="${dollar}" y`);
    assert.ok(single.startsWith("x DB_PASSWORD=\""));
    assert.ok(single.endsWith("\" y"));
  });

  it("redacts complete and unterminated PEM blocks across variants and multiple lines", () => {
    const pgpBody = "lQOYBFakePgpSecretBodyMaterial1234567890";
    const encBody = "MIIEEncryptedSecretBodyMaterial1234567890";
    const pgp =
      `-----BEGIN PGP PRIVATE KEY BLOCK-----\n${pgpBody}\n-----END PGP PRIVATE KEY BLOCK-----`;
    const encrypted =
      `-----BEGIN ENCRYPTED PRIVATE KEY-----\n${encBody}\n-----END ENCRYPTED PRIVATE KEY-----`;
    const combined = sanitizeBlock(`before\n${pgp}\n${encrypted}\nafter\n`);
    assert.ok(!combined.includes(pgpBody));
    assert.ok(!combined.includes(encBody));
    assert.ok(combined.includes("before"));
    assert.ok(combined.includes("after"));
    assert.ok(combined.includes("-----BEGIN **** PRIVATE KEY-----"));

    const open = "-----BEGIN RSA PRIVATE KEY-----\nMIIEUnterminatedSecretBodyXYZ";
    const unterminated = sanitizeBlock(`header\n${open}`);
    assert.ok(!unterminated.includes("MIIEUnterminatedSecretBodyXYZ"));
    assert.ok(unterminated.includes("header"));
    assert.ok(unterminated.includes("-----BEGIN **** PRIVATE KEY-----"));
  });

  it("strips control/ANSI/bidi characters and preserves whitespace only for diff lines", () => {
    const raw = "a\u001b[31mred\u001b[0m\nline\t2\u202Eevil\u0000end";
    const inline = sanitizeInline(raw);
    assert.ok(!/[\u0000-\u001f\u007f-\u009f\u202a-\u202e]/.test(inline));
    assert.ok(inline.includes("a[31mred[0m"));
    assert.ok(inline.includes("line 2evilend"));

    assert.equal(sanitizeLine("  indented\tline"), "  indented line");
    assert.equal(stripControlChars("a\r\nb", true), "a\nb");
    assert.equal(sanitizeBlock("a\r\nb\u0000c\n"), "a\nbc\n");
  });

  it("redacts sensitive assignments that follow non-sensitive ones inside the same quoted or bare string", () => {
    const dbSecret = "LiveCfgPass_4mN7pQ2rS8tU1vW";
    const escapedNewlineCmd = `printf 'mode=production\\nport=8080\\nDB_PASSWORD=${dbSecret}\\n' > /etc/app.conf`;
    const redactedCmd = redactText(escapedNewlineCmd);
    assert.ok(!redactedCmd.includes(dbSecret), `leaked secret after non-sensitive key: ${redactedCmd}`);
    assert.ok(redactedCmd.includes("****"));

    const nestedQuoted = `cfg="env=prod DB_PASSWORD=${dbSecret}"`;
    const redactedNested = redactText(nestedQuoted);
    assert.ok(!redactedNested.includes(dbSecret), `leaked secret inside quoted non-sensitive key: ${redactedNested}`);
    assert.ok(redactedNested.includes("****"));
  });

  it("treats AWS example keys as placeholders but not real tokens containing sample/test/example", () => {
    assert.equal(looksLikePlaceholder("AKIAIOSFODNN7EXAMPLE"), true);
    assert.equal(looksLikePlaceholder("ghp_X9kL2mP4qR6sT8uV0wY1zA3bC5dE7fG9"), false);
    assert.equal(looksLikePlaceholder("SuperStr0ngDBPass99!"), false);
    assert.equal(looksLikePlaceholder("test_prod_9kL2mP4qR6sT8uV"), false);
    assert.equal(looksLikePlaceholder("x9K2mP_sample_7qR8sT2vW"), false);
    assert.equal(looksLikePlaceholder("my_example_token_9xK2mP4qR6sT"), false);
    assert.equal(looksLikePlaceholder("test_value"), true);
    assert.equal(looksLikePlaceholder("sample_key"), true);
    assert.equal(looksLikePlaceholder("example_token"), true);
  });

  it("scores unknown-prefix and opaque high-entropy keys without flagging hashes/UUIDs/paths", () => {
    assert.equal(isLikelyGenericSecret("acme_live_9xK2mP4qR6sT8uV0wY1zA3"), true);
    assert.equal(isLikelyGenericSecret("corp-tok-8fK2mP9qR4sT7uV1wX3yZ5"), true);
    assert.equal(isLikelyGenericSecret("9kP2xQ7vL4nR8wT5mZ3bC6dE1fG"), true);
    // Structural false-positive rejections
    assert.equal(isLikelyGenericSecret("550e8400-e29b-41d4-a716-446655440000"), false);
    assert.equal(isLikelyGenericSecret("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), false);
    assert.equal(isLikelyGenericSecret("/usr/local/lib/node_modules/pkg/index.js"), false);
    assert.equal(isLikelyGenericSecret("https://example.com/v1/health/check"), false);
    assert.equal(isLikelyGenericSecret("2027-01-01T18:55:48.000Z"), false);
    assert.equal(isLikelyGenericSecret("Abc123Abc123Abc123Abc123Abc123"), false);
  });

  it("does not mangle prose after bare bearer/basic/token while still redacting auth credentials", () => {
    const prose = "GitHub personal access or OAuth token detected. Basic authentication required. Token Expired.";
    assert.equal(redactText(prose), prose);

    const lowerAuth = "Authorization: Token mysecretlowercase";
    const lowerAuthOut = redactText(lowerAuth);
    assert.ok(!lowerAuthOut.includes("mysecretlowercase"), `leaked lowercase explicit auth header: ${lowerAuthOut}`);
    assert.ok(lowerAuthOut.includes("****"));

    const jsonProxyAuth = '{"Proxy-Authorization": "Bearer supersecretvalue"}';
    const jsonProxyAuthOut = redactText(jsonProxyAuth);
    assert.ok(!jsonProxyAuthOut.includes("supersecretvalue"), `leaked JSON Proxy-Authorization: ${jsonProxyAuthOut}`);

    const bareMixed = "token credentials bearer abcdef12345 and Token sk_live_9x8K7m6P";
    const bareMixedOut = redactText(bareMixed);
    assert.ok(bareMixedOut.includes("token credentials"), "prose words preserved");
    assert.ok(!bareMixedOut.includes("abcdef12345"), `leaked chained bare bearer: ${bareMixedOut}`);
    assert.ok(!bareMixedOut.includes("sk_live_9x8K7m6P"), `leaked bare Token credential: ${bareMixedOut}`);
    assert.ok(redactText("token ........") === "token ........", "punctuation-only token left untouched");
  });
});

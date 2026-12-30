import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { fingerprintSecret, looksLikePlaceholder, maskSecret, redactText, shannonEntropy } from "../src/scan/redact.js";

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
});

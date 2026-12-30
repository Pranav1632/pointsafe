import { createHash } from "node:crypto";
import { SECRET_RULES } from "./rules.js";

/** Produces a deterministic non-reversible SHA-256 fingerprint (first 16 hex chars) for dedup. */
export function fingerprintSecret(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex").slice(0, 16);
}

/**
 * Produces a safe, redacted preview that NEVER leaks the full secret value.
 * Preserves at most a tiny recognizable prefix and last 4 characters for long tokens.
 */
export function maskSecret(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length <= 8) {
    return "****";
  }
  if (trimmed.length <= 16) {
    return `${trimmed.slice(0, 2)}****${trimmed.slice(-2)}`;
  }
  const head = Math.min(4, Math.floor(trimmed.length * 0.2));
  return `${trimmed.slice(0, head)}****...${trimmed.slice(-4)}`;
}

/**
 * Scrubs any rule-matching secret substrings from free-form text (config diffs, cmdlines)
 * so reports never accidentally leak raw credentials outside PointScan findings.
 */
export function redactText(input: string): string {
  if (!input) return input;
  let out = input;
  for (const rule of SECRET_RULES) {
    const re = new RegExp(rule.pattern.source, rule.pattern.flags);
    out = out.replace(re, (...args: unknown[]) => {
      const full = String(args[0] ?? "");
      const groupIdx = rule.valueGroup ?? 0;
      const target = groupIdx > 0 && typeof args[groupIdx] === "string" ? (args[groupIdx] as string) : full;
      if (rule.id === "private-key-pem") return "-----BEGIN **** PRIVATE KEY-----";
      if (!target) return "****";
      const masked = maskSecret(target);
      return groupIdx > 0 ? full.replace(target, masked) : masked;
    });
  }
  // Also scrub generic --password/--token/--secret CLI flags
  out = out.replace(/(--(?:password|token|api[-_]?key|secret)\s*[= ]\s*)([^\s'"]+)/gi, (_m, prefix: string, val: string) => {
    return `${prefix}${maskSecret(val)}`;
  });
  // Scrub Authorization Bearer tokens
  out = out.replace(/(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})/gi, (_m, prefix: string, val: string) => {
    return `${prefix}${maskSecret(val)}`;
  });
  return out;
}

/** Shannon entropy (bits per character) for filtering low-entropy placeholder strings. */
export function shannonEntropy(value: string): number {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const PLACEHOLDER_RE =
  /^(example|changeme|placeholder|your[_-]|dummy|sample|test|xxx+|000+|null|none|undefined|true|false|\$\{)/i;

export function looksLikePlaceholder(value: string): boolean {
  const v = value.trim().replace(/^["']|["']$/g, "");
  if (v.length < 8) return true;
  if (PLACEHOLDER_RE.test(v)) return true;
  if (/^([a-zA-Z0-9])\1{6,}$/.test(v)) return true;
  return false;
}

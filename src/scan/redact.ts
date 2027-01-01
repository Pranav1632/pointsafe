import { createHash } from "node:crypto";
import { SECRET_RULES, SENSITIVE_KEY_NAME_RE, type SecretRule } from "./rules.js";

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

function withFlags(pattern: RegExp, extra: string): RegExp {
  let flags = pattern.flags;
  for (const ch of extra) {
    if (!flags.includes(ch)) flags += ch;
  }
  return new RegExp(pattern.source, flags);
}

interface Capture {
  readonly value: string;
  readonly group: number;
}

/**
 * Picks the first non-empty capture among `groups` (or the single `valueGroup`/whole match).
 * Rules may expose several capture alternatives (double-quoted, single-quoted, bare value).
 */
export function selectCapture(
  match: RegExpExecArray,
  valueGroup?: number,
  valueGroups?: readonly number[],
): Capture {
  const groups = valueGroups ?? [valueGroup ?? 0];
  for (const group of groups) {
    const value = match[group];
    if (value !== undefined && value !== "") return { value, group };
  }
  return { value: "", group: 0 };
}

/**
 * Replaces the captured value with its masked preview, preserving the rest of the match.
 * Uses match indices (`d` flag) instead of String.replace so `$` sequences in secret material
 * can never be interpreted as replacement patterns.
 */
function scrubMatches(
  input: string,
  pattern: RegExp,
  valueGroup?: number,
  valueGroups?: readonly number[],
): string {
  const re = withFlags(pattern, "gd");
  let out = "";
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(input)) !== null) {
    const full = m[0];
    if (!full) {
      re.lastIndex++;
      continue;
    }
    const { value, group } = selectCapture(m, valueGroup, valueGroups);
    if (!value || value.includes("****")) continue;
    const indices = (m as unknown as { indices?: readonly ([number, number] | undefined)[] }).indices;
    const range = indices?.[group];
    if (!range) continue;
    const masked = maskSecret(value);
    out += input.slice(last, range[0]) + masked;
    last = range[1];
  }
  return out + input.slice(last);
}

function scrubRuleMatches(input: string, rule: SecretRule): string {
  return scrubMatches(input, rule.pattern, rule.valueGroup, rule.valueGroups);
}

const SENSITIVE_KEY_RE = SENSITIVE_KEY_NAME_RE;

// Key (bare or JSON/YAML quoted) followed by `:`/`=` and a double-quoted, single-quoted or bare value.
const ASSIGNMENT_RE =
  /(?:"([A-Za-z_][A-Za-z0-9_.-]{0,63})"|'([A-Za-z_][A-Za-z0-9_.-]{0,63})'|\b([A-Za-z_][A-Za-z0-9_.-]{0,63}))(\s*[:=]\s*)(?:"([^"\r\n]{1,4096})"|'([^'\r\n]{1,4096})'|([^\r\n#;,'"]{1,4096}))/gd;

function scrubSensitiveAssignments(input: string): string {
  const re = withFlags(ASSIGNMENT_RE, "gd");
  let out = "";
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(input)) !== null) {
    const key = selectCapture(m, undefined, [1, 2, 3]).value;
    if (!SENSITIVE_KEY_RE.test(key)) {
      // Rewind past only `key` + separator so a non-sensitive assignment earlier in the same
      // bare/quoted string (e.g. `mode=prod\nDB_PASSWORD=...`) never hides a later secret.
      const sepLen = m[4]?.length ?? 1;
      re.lastIndex = Math.max(m.index + 1, m.index + key.length + sepLen);
      continue;
    }
    const { value, group } = selectCapture(m, undefined, [5, 6, 7]);
    if (!value || value.includes("****")) continue;
    const indices = (m as unknown as { indices?: readonly ([number, number] | undefined)[] }).indices;
    const range = indices?.[group];
    if (!range) continue;
    out += input.slice(last, range[0]) + maskSecret(value);
    last = range[1];
  }
  return out + input.slice(last);
}

const URL_CREDENTIAL_RE = /\b([a-z][a-z0-9+.-]{1,20}:\/\/[^\s:@/]{1,128}:)([^\s@/\r\n]{1,256})(@)/gi;
const CLI_FLAG_RE =
  /(--(?:password|passwd|token|api[-_]?key|secret|auth[-_]?token|access[-_]?key)(?:=|\s+))(?:"([^"\r\n]{1,512})"|'([^'\r\n]{1,512})'|([^\s'"]{1,512}))/gi;
// Explicit Authorization / Proxy-Authorization headers: always scrub any 8..512-char value, even pure lowercase.
const EXPLICIT_AUTH_HEADER_RE =
  /\b((?:Proxy-)?Authorization["']?\s*[:=]\s*["']?(?:Bearer|Basic|Token)\s+)([^\s"'<>]{8,512})/gi;
// Bare scheme tokens (without an Authorization header) still scrub credential-shaped values while
// leaving ordinary English prose like "OAuth token detected." or "Basic authentication" intact.
const BARE_AUTH_SCHEME_RE = /\b(Bearer|Basic|Token)(\s+)([^\s"'<>]{8,512})/gi;

function scrubBareAuthSchemes(input: string): string {
  const re = withFlags(BARE_AUTH_SCHEME_RE, "gd");
  let out = "";
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(input)) !== null) {
    const scheme = m[1] ?? "";
    const value = m[3] ?? "";
    const core = value.replace(/[.,;:!?]+$/, "");
    // Skip ordinary single-word prose (`detected.`, `authentication`, `Expired.`) and already-masked text.
    // Rewind past only the scheme word so chains like `token credentials bearer abc12345` still match later.
    if (!value || value.includes("****") || !core || /^[A-Za-z][a-z]*$/.test(core)) {
      re.lastIndex = Math.max(m.index + 1, m.index + scheme.length);
      continue;
    }
    const indices = (m as unknown as { indices?: readonly ([number, number] | undefined)[] }).indices;
    const range = indices?.[3];
    if (!range) continue;
    out += input.slice(last, range[0]) + maskSecret(value);
    last = range[1];
  }
  return out + input.slice(last);
}
// Handles standard PEM blocks, PGP `PRIVATE KEY BLOCK`, ENCRYPTED keys, etc.
const PEM_BLOCK_RE =
  /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/gi;
const PEM_UNTERMINATED_RE = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*/gi;
const PEM_PLACEHOLDER = "-----BEGIN **** PRIVATE KEY-----";

/**
 * Scrubs any rule-matching secret substrings from free-form text (config diffs, cmdlines, paths,
 * locations) so reports never accidentally leak raw credentials outside PointScan findings.
 * Handles PEM blocks across multiple lines, generic secret assignments (quoted or unquoted,
 * including JSON keys), credentialed URIs, CLI flags and Authorization headers.
 */
export function redactText(input: string): string {
  if (!input) return input;
  let out = input;

  // PEM private key blocks: complete blocks first, then any unterminated header/body through end of text.
  out = out.replace(PEM_BLOCK_RE, PEM_PLACEHOLDER);
  out = out.replace(PEM_UNTERMINATED_RE, PEM_PLACEHOLDER);

  for (const rule of SECRET_RULES) {
    if (rule.id === "private-key-pem") continue; // handled above across multiple lines
    out = scrubRuleMatches(out, rule);
  }
  out = scrubSensitiveAssignments(out);
  out = scrubMatches(out, URL_CREDENTIAL_RE, 2);
  out = scrubMatches(out, CLI_FLAG_RE, undefined, [2, 3, 4]);
  out = scrubMatches(out, EXPLICIT_AUTH_HEADER_RE, 2);
  out = scrubBareAuthSchemes(out);
  return out;
}

// C0/C1 control characters, line/paragraph separators, and common Unicode bidi/zero-width spoofing characters.
const CONTROL_CHARS_RE =
  /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u200B-\u200F\u2028\u2029\u202A-\u202E\u2060-\u206F\uFEFF]/g;

/** Strips control/bidi characters and collapses all whitespace (including newlines) to one line. */
export function stripControlChars(text: string, keepNewlines = false): string {
  const normalized = keepNewlines ? text.replace(/\r\n?/g, "\n") : text.replace(/[\r\n\t]+/g, " ");
  return normalized.replace(CONTROL_CHARS_RE, "");
}

/** Safe single-line report field: control-stripped, secret-redacted. */
export function sanitizeInline(value: unknown): string {
  return redactText(stripControlChars(String(value ?? ""), false)).trim();
}

/** Safe single-line field that preserves leading/trailing spaces (e.g. unified diff lines). */
export function sanitizeLine(value: unknown): string {
  return redactText(stripControlChars(String(value ?? ""), false));
}

/** Safe multi-line report field (config diffs): control-stripped, PEM-block + secret-redacted. */
export function sanitizeBlock(value: string): string {
  return redactText(stripControlChars(value, true));
}

/** Shannon entropy (bits per character) for filtering low-entropy placeholder strings. */
export function shannonEntropy(value: string): number {
  if (!value) return 0;
  const chars = [...value];
  const counts = new Map<string, number>();
  for (const ch of chars) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / chars.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const KNOWN_PLACEHOLDER_LITERALS = new Set(["AKIAIOSFODNN7EXAMPLE"]);
const PLACEHOLDER_RE =
  /^(?:your[_-]|changeme|change[_-]?me|placeholder|redacted|example(?:[_-]?value|[_-]?key|[_-]?token|[_-]?secret|[_-]?pass(?:word)?)?|dummy(?:[_-]?value|[_-]?key|[_-]?token|[_-]?secret|[_-]?pass(?:word)?)?|sample(?:[_-]?value|[_-]?key|[_-]?token|[_-]?secret|[_-]?pass(?:word)?)?|test(?:[_-]?(?:value|key|token|secret|pass(?:word)?)|[0-9]{1,6})?|xxx+|000+|null|none|undefined|true|false|\$\{|<|\{\{)$/i;
const PLACEHOLDER_PREFIX_RE = /^(?:your[_-]|changeme[_-]?|change[_-]me[_-]?|placeholder[_-]?|example[_-]|dummy[_-]|sample[_-]|\$\{|<|\{\{)/i;
const PLACEHOLDER_BOUNDED_WORD_RE = /(?:^|[^A-Za-z0-9])(?:changeme|change[_-]?me|placeholder|redacted)(?:[^A-Za-z0-9]|$)/i;

export function looksLikePlaceholder(value: string): boolean {
  const v = value.trim().replace(/^["']|["']$/g, "");
  if (v.length < 8) return true;
  if (KNOWN_PLACEHOLDER_LITERALS.has(v)) return true;
  if (PLACEHOLDER_RE.test(v)) return true;
  if (PLACEHOLDER_PREFIX_RE.test(v)) return true;
  if (PLACEHOLDER_BOUNDED_WORD_RE.test(v)) return true;
  if (/^([a-zA-Z0-9])\1{6,}$/.test(v)) return true;
  if (/^[*xX._-]+$/.test(v)) return true;
  if (/^\$\{[^}]{1,256}\}$/.test(v)) return true;
  return false;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PURE_HEX_RE = /^[0-9a-f]{20,}$/i;
const URL_RE = /^[a-z][a-z0-9+.-]*:\/\//i;
const PATH_LIKE_RE = /^(?:\.{0,2}\/|[A-Za-z]:\\)/;
const SEMVER_RE = /^v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?$/;
const ISO_TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}/;
const PREFIXED_TOKEN_RE = /^[A-Za-z][A-Za-z0-9]{1,15}(?:[_-][A-Za-z0-9]{1,12})?[_-]([A-Za-z0-9_-]{16,})$/;

/**
 * Deterministic multi-signal scorer for catching unknown-prefix API keys and high-entropy
 * opaque credentials without relying on vendor prefixes or AI.
 *
 * Requires length, structural shape (mixed char classes or `prefix_payload` format),
 * Shannon entropy, character uniqueness, and passes an explicit structural FP deny-list
 * (UUIDs, bare hex hashes/SHAs, URLs, paths, semver, timestamps, public key blobs).
 */
export function isLikelyGenericSecret(value: string): boolean {
  const v = value.trim().replace(/^["']|["']$/g, "");
  if (v.length < 20 || v.length > 512) return false;
  if (looksLikePlaceholder(v)) return false;
  if (/\s/.test(v)) return false;
  if (UUID_RE.test(v)) return false;
  if (PURE_HEX_RE.test(v)) return false;
  if (URL_RE.test(v)) return false;
  if (PATH_LIKE_RE.test(v)) return false;
  if (SEMVER_RE.test(v)) return false;
  if (ISO_TIMESTAMP_RE.test(v)) return false;
  if (/^(?:MII[A-Za-z0-9+/=]{16,}|ssh-(?:rsa|ed25519|ecdsa|dss)\b)/i.test(v)) return false;

  const hasLower = /[a-z]/.test(v);
  const hasUpper = /[A-Z]/.test(v);
  const hasDigit = /[0-9]/.test(v);
  const hasSym = /[^A-Za-z0-9]/.test(v);
  const classes = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSym ? 1 : 0);

  const prefixed = PREFIXED_TOKEN_RE.exec(v);
  if (prefixed) {
    const payload = prefixed[1]!;
    const pClasses =
      (/[a-z]/.test(payload) ? 1 : 0) + (/[A-Z]/.test(payload) ? 1 : 0) + (/[0-9]/.test(payload) ? 1 : 0);
    // Unknown vendor prefix (`acme_live_...`, `corp-tok-...`) with mixed random payload.
    if (pClasses < 2 || PURE_HEX_RE.test(payload)) {
      if (shannonEntropy(payload) < 3.7) return false;
    } else if (shannonEntropy(payload) < 3.5) {
      return false;
    }
    const uniqueRatio = new Set(payload).size / payload.length;
    return uniqueRatio >= 0.4;
  }

  // Unprefixed opaque token: demand at least 3 character classes and solid entropy/diversity.
  if (classes < 3) return false;
  if (shannonEntropy(v) < 3.7) return false;
  const uniqueRatio = new Set(v).size / v.length;
  return uniqueRatio >= 0.4;
}

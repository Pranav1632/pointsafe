import { createHash } from "node:crypto";
import { SECRET_RULES, type SecretRule } from "./rules.js";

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

const SENSITIVE_KEY_RE =
  /(?:secret|token|passw(?:or)?d|passphrase|credential|apikey|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|session[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|client[_-]?secret)(?![a-z])/i;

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

const URL_CREDENTIAL_RE = /\b([a-z][a-z0-9+.-]{1,20}:\/\/[^\s:@/'"]{1,128}:)([^\s@/'"]{1,256})(@)/gi;
const CLI_FLAG_RE =
  /(--(?:password|passwd|token|api[-_]?key|secret|auth[-_]?token|access[-_]?key)(?:=|\s+))(?:"([^"\r\n]{1,512})"|'([^'\r\n]{1,512})'|([^\s'"]{1,512}))/gi;
// Authorization credentials can contain arbitrary opaque punctuation (e.g. `$`, `&`, `!`), so
// accept any non-whitespace/non-quote run after the scheme rather than a narrow base64 charset.
const AUTH_HEADER_RE = /\b(Bearer|Basic|Token)(\s+)([^\s"'<>]{8,512})/gi;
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
  out = scrubMatches(out, AUTH_HEADER_RE, 3);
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

const PLACEHOLDER_RE =
  /^(example|changeme|placeholder|your[_-]|dummy|sample|test|xxx+|000+|null|none|undefined|true|false|\$\{|<|\{\{)/i;
const PLACEHOLDER_WORD_RE = /(?:example|placeholder|changeme|change[_-]?me|dummy|sample|redacted)/i;

export function looksLikePlaceholder(value: string): boolean {
  const v = value.trim().replace(/^["']|["']$/g, "");
  if (v.length < 8) return true;
  if (PLACEHOLDER_RE.test(v)) return true;
  if (PLACEHOLDER_WORD_RE.test(v)) return true;
  if (/^([a-zA-Z0-9])\1{6,}$/.test(v)) return true;
  if (/^[*xX._-]+$/.test(v)) return true;
  if (/^\$\{[^}]{1,256}\}$/.test(v)) return true;
  return false;
}

import type { Severity } from "../config.js";

export interface SecretRule {
  readonly id: string;
  readonly title: string;
  readonly severity: Severity;
  readonly pattern: RegExp;
  readonly minEntropy?: number;
  /** Capture group index holding the secret value to redact (default 0). */
  readonly valueGroup?: number;
  /** Alternative capture groups (first non-empty wins), e.g. double/single/unquoted values. */
  readonly valueGroups?: readonly number[];
  readonly description: string;
}

/**
 * Single source of truth for sensitive assignment key terms, shared between deterministic
 * PointScan detection (`env-secret-assignment`) and free-form report redaction (`redact.ts`).
 */
export const SENSITIVE_KEY_ALT =
  "(?:secret|token|passw(?:or)?d|passphrase|credential|creds|pwd|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|auth[_-]?token|refresh[_-]?token|access[_-]?token|session[_-]?token|session[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|client[_-]?secret|client[_-]?key|service[_-]?key|webhook[_-]?secret|hmac[_-]?key|jwt[_-]?secret|db[_-]?pass|connection[_-]?string)";

export const SENSITIVE_KEY_NAME_RE = new RegExp(`${SENSITIVE_KEY_ALT}(?![a-z])`, "i");

const ENV_SECRET_ASSIGNMENT_RE = new RegExp(
  `(?:^|[\\s{,;])["']?([A-Z0-9_.-]{0,48}${SENSITIVE_KEY_ALT}[A-Z0-9_.-]{0,48})["']?\\s*[:=]\\s*(?:"([^"\\r\\n]{8,4096})"|'([^'\\r\\n]{8,4096})'|([^\\s'"#;,]{8,4096}))`,
  "gi",
);

export const SECRET_RULES: readonly SecretRule[] = [
  {
    id: "private-key-pem",
    title: "PEM Private Key",
    severity: "critical",
    // Covers RSA/EC/DSA/OPENSSH/ENCRYPTED/PGP PRIVATE KEY BLOCK and similar headers.
    pattern: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/gi,
    description: "Private cryptographic key block detected.",
  },
  {
    id: "aws-access-key-id",
    title: "AWS Access Key ID",
    severity: "high",
    pattern: /\b((?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16})\b/g,
    valueGroup: 1,
    description: "AWS IAM access key identifier detected.",
  },
  {
    id: "github-pat",
    title: "GitHub Token",
    severity: "critical",
    // No leading word boundary: tokens embedded in identifiers (e.g. `pnt_ghp_...`) must still
    // be detected and redacted; the explicit `ghp_`/`github_pat_` prefixes keep false positives low.
    pattern: /((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
    valueGroup: 1,
    description: "GitHub personal access or OAuth token detected.",
  },
  {
    id: "openai-api-key",
    title: "OpenAI-style API Key",
    severity: "high",
    // Negative lookahead keeps Anthropic `sk-ant-...` keys from matching both rules.
    pattern: /\b(sk-(?!ant-)(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,})\b/g,
    valueGroup: 1,
    minEntropy: 3.2,
    description: "API key matching OpenAI/sk- format detected.",
  },
  {
    id: "anthropic-api-key",
    title: "Anthropic API Key",
    severity: "critical",
    pattern: /\b(sk-ant-[A-Za-z0-9_-]{20,})\b/g,
    valueGroup: 1,
    minEntropy: 3.2,
    description: "Anthropic API key detected.",
  },
  {
    id: "google-api-key",
    title: "Google API Key",
    severity: "high",
    pattern: /\b(AIza[0-9A-Za-z\-_]{35})\b/g,
    valueGroup: 1,
    description: "Google Cloud / Firebase API key detected.",
  },
  {
    id: "slack-token",
    title: "Slack Token",
    severity: "high",
    pattern: /\b(xox[baprs]-[0-9A-Za-z-]{16,})\b/g,
    valueGroup: 1,
    description: "Slack bot/user/app token detected.",
  },
  {
    id: "stripe-secret-key",
    title: "Stripe Secret Key",
    severity: "critical",
    pattern: /\b((?:sk|rk)_live_[0-9a-zA-Z]{20,})\b/g,
    valueGroup: 1,
    description: "Stripe live secret key detected.",
  },
  {
    id: "postgres-uri-password",
    title: "Database Connection URI with Credentials",
    severity: "high",
    pattern: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s'"/]+:([^@\s\r\n]{6,})@[^\s'"]+)/gi,
    valueGroup: 2,
    description: "Database URI embedding a plaintext password detected.",
  },
  {
    id: "jwt-token",
    title: "JSON Web Token (JWT)",
    severity: "medium",
    pattern: /\b(eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{10,})\b/g,
    valueGroup: 1,
    minEntropy: 3.4,
    description: "Hardcoded or in-memory JWT token detected.",
  },
  {
    id: "env-secret-assignment",
    title: "Sensitive Environment/Config Assignment",
    severity: "medium",
    // Supports bare env keys, dotted keys (e.g. db.password), YAML keys, and JSON quoted keys.
    pattern: ENV_SECRET_ASSIGNMENT_RE,
    valueGroups: [2, 3, 4],
    minEntropy: 3.0,
    description: "Assignment to a sensitive variable name with a non-placeholder value.",
  },
  {
    id: "boxd-api-key",
    title: "Boxd/Virtax API Key",
    severity: "critical",
    pattern: /\b((?:bxd|vtx|vxk)_[A-Za-z0-9_-]{16,})\b/g,
    valueGroup: 1,
    description: "Platform API key token detected.",
  },
];

export const SENSITIVE_ARTIFACT_PATTERNS: readonly {
  readonly id: string;
  readonly title: string;
  readonly severity: Severity;
  readonly match: (path: string) => boolean;
  readonly description: string;
}[] = [
  {
    id: "ssh-private-key-file",
    title: "SSH Private Key File",
    severity: "critical",
    // Matches standard and renamed SSH private key variants (e.g. id_rsa_v2, id_ed25519_prod), excluding .pub.
    match: (p) =>
      /\/(id_rsa|id_ed25519|id_ecdsa|id_dsa)(?:[_.-][A-Za-z0-9._-]+)?$/.test(p) && !p.endsWith(".pub"),
    description: "SSH private key file exists inside the Point filesystem.",
  },
  {
    id: "dotenv-file",
    title: "Dotenv File Present",
    severity: "medium",
    match: (p) => /(^|\/)\.env(\.|$)/.test(p) && !p.endsWith(".example") && !p.endsWith(".sample"),
    description: "Environment file present in the Point filesystem.",
  },
  {
    id: "shell-history-file",
    title: "Shell History File Present",
    severity: "low",
    match: (p) => /\/\.(bash_history|zsh_history|ash_history)$/.test(p),
    description: "Shell command history may contain sensitive commands or tokens.",
  },
];

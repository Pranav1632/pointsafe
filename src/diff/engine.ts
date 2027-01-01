import type {
  CollectedState,
  FileEntry,
  ListeningPort,
  PackageEntry,
  ProcessEntry,
} from "../collector/types.js";
import { sanitizeBlock, sanitizeInline, sanitizeLine } from "../scan/redact.js";

export interface ModifiedFile {
  readonly path: string;
  readonly beforeSha256: string;
  readonly afterSha256: string;
  readonly beforeSize: number;
  readonly afterSize: number;
  readonly beforeMode: string;
  readonly afterMode: string;
  readonly unifiedDiff?: string;
}

export interface PackageChange {
  readonly name: string;
  readonly manager: PackageEntry["manager"];
  readonly beforeVersion?: string;
  readonly afterVersion?: string;
}

export interface PointDiffResult {
  readonly baselinePointId: string;
  readonly targetPointId: string;
  readonly osChanged: boolean;
  readonly kernelChanged: boolean;
  readonly files: {
    readonly added: readonly FileEntry[];
    readonly removed: readonly FileEntry[];
    readonly modified: readonly ModifiedFile[];
  };
  readonly packages: {
    readonly added: readonly PackageEntry[];
    readonly removed: readonly PackageEntry[];
    readonly upgraded: readonly PackageChange[];
  };
  readonly processes: {
    readonly added: readonly ProcessEntry[];
    readonly removed: readonly ProcessEntry[];
  };
  readonly listeningPorts: {
    readonly added: readonly ListeningPort[];
    readonly removed: readonly ListeningPort[];
  };
  readonly suid: {
    readonly added: readonly string[];
    readonly removed: readonly string[];
  };
  readonly cron: {
    readonly added: readonly string[];
    readonly removed: readonly string[];
  };
  readonly authorizedKeysDelta: number;
  readonly envKeys: {
    readonly added: readonly string[];
    readonly removed: readonly string[];
  };
  readonly summary: {
    readonly totalChanges: number;
    readonly hasRiskyDrift: boolean;
    readonly reasons: readonly string[];
  };
}

type DiffOp = { readonly kind: "equal" | "delete" | "insert"; readonly line: string };

const MAX_DIFF_LCS_CELLS = 4_000_000;
const MAX_DIFF_OUTPUT_LINES = 200;
const DIFF_CONTEXT = 3;

function lcsOps(a: readonly string[], b: readonly string[]): DiffOp[] {
  const n = a.length;
  const m = b.length;
  if (n === 0) return b.map((line) => ({ kind: "insert", line }));
  if (m === 0) return a.map((line) => ({ kind: "delete", line }));

  // Classic LCS DP over the trimmed middle section. Bounded by MAX_DIFF_LCS_CELLS caller-side.
  const dp: Uint32Array[] = new Array(n + 1);
  for (let i = 0; i <= n; i++) dp[i] = new Uint32Array(m + 1);
  for (let i = n - 1; i >= 0; i--) {
    const row = dp[i]!;
    const next = dp[i + 1]!;
    for (let j = m - 1; j >= 0; j--) {
      if (a[i] === b[j]) row[j] = next[j + 1]! + 1;
      else row[j] = Math.max(next[j]!, row[j + 1]!);
    }
  }

  const ops: DiffOp[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      ops.push({ kind: "equal", line: a[i]! });
      i++;
      j++;
    } else if (dp[i + 1]![j]! >= dp[i]![j + 1]!) {
      ops.push({ kind: "delete", line: a[i]! });
      i++;
    } else {
      ops.push({ kind: "insert", line: b[j]! });
      j++;
    }
  }
  while (i < n) ops.push({ kind: "delete", line: a[i++]! });
  while (j < m) ops.push({ kind: "insert", line: b[j++]! });
  return ops;
}

function computeOps(a: readonly string[], b: readonly string[]): DiffOp[] {
  let prefix = 0;
  while (prefix < a.length && prefix < b.length && a[prefix] === b[prefix]) prefix++;
  let suffix = 0;
  while (
    suffix < a.length - prefix &&
    suffix < b.length - prefix &&
    a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
  ) {
    suffix++;
  }

  const ops: DiffOp[] = [];
  for (let i = 0; i < prefix; i++) ops.push({ kind: "equal", line: a[i]! });
  const aMid = a.slice(prefix, a.length - suffix);
  const bMid = b.slice(prefix, b.length - suffix);
  if (aMid.length * bMid.length <= MAX_DIFF_LCS_CELLS) {
    ops.push(...lcsOps(aMid, bMid));
  } else {
    // Pathological huge replacement: still accurate, just not minimal.
    for (const line of aMid) ops.push({ kind: "delete", line });
    for (const line of bMid) ops.push({ kind: "insert", line });
  }
  for (let i = a.length - suffix; i < a.length; i++) ops.push({ kind: "equal", line: a[i]! });
  return ops;
}

/**
 * Produces a proper context unified diff (LCS-based, bounded output) for modified config
 * previews. Every emitted line is control-stripped and secret-redacted before inclusion.
 */
export function unifiedDiff(path: string, before: string, after: string): string {
  const a = before.split(/\r?\n/);
  const b = after.split(/\r?\n/);
  const ops = computeOps(a, b);
  const safePath = sanitizeInline(path);
  const header = [`--- a${safePath}`, `+++ b${safePath}`];

  interface IndexedOp extends DiffOp {
    readonly oldPos: number;
    readonly newPos: number;
  }
  const indexed: IndexedOp[] = [];
  let oldPos = 0;
  let newPos = 0;
  for (const op of ops) {
    indexed.push({ ...op, oldPos, newPos });
    if (op.kind === "equal") {
      oldPos++;
      newPos++;
    } else if (op.kind === "delete") {
      oldPos++;
    } else {
      newPos++;
    }
  }

  const changed: number[] = [];
  for (let i = 0; i < indexed.length; i++) {
    if (indexed[i]!.kind !== "equal") changed.push(i);
  }
  if (changed.length === 0) return header.join("\n");

  const out: string[] = [...header];
  let bodyLines = 0;
  let truncated = false;
  let c = 0;
  while (c < changed.length) {
    if (bodyLines >= MAX_DIFF_OUTPUT_LINES) {
      truncated = true;
      break;
    }
    const start = Math.max(0, changed[c]! - DIFF_CONTEXT);
    let end = Math.min(indexed.length - 1, changed[c]! + DIFF_CONTEXT);
    let next = c + 1;
    while (next < changed.length && changed[next]! - DIFF_CONTEXT <= end + 1) {
      end = Math.min(indexed.length - 1, changed[next]! + DIFF_CONTEXT);
      next++;
    }

    const slice = indexed.slice(start, end + 1);
    const first = slice[0]!;
    const hunkLines: string[] = [];
    let emittedOld = 0;
    let emittedNew = 0;
    let cut = false;
    for (const op of slice) {
      if (bodyLines >= MAX_DIFF_OUTPUT_LINES) {
        truncated = true;
        cut = true;
        break;
      }
      const prefix = op.kind === "equal" ? " " : op.kind === "delete" ? "-" : "+";
      hunkLines.push(`${prefix}${sanitizeLine(op.line)}`);
      bodyLines++;
      if (op.kind !== "insert") emittedOld++;
      if (op.kind !== "delete") emittedNew++;
    }
    // Keep hunk header counts accurate for the lines actually emitted (important when truncated).
    const oldStart = emittedOld === 0 ? first.oldPos : first.oldPos + 1;
    const newStart = emittedNew === 0 ? first.newPos : first.newPos + 1;
    out.push(`@@ -${oldStart},${emittedOld} +${newStart},${emittedNew} @@`, ...hunkLines);
    if (cut) break;
    c = next;
  }
  if (truncated) out.push("... (diff truncated)");
  return out.join("\n");
}

function sanitizeFileEntry(f: FileEntry): FileEntry {
  // Deliberately never copies textPreview into PointDiff output.
  return {
    path: sanitizeInline(f.path),
    size: f.size,
    mode: sanitizeInline(f.mode),
    sha256: sanitizeInline(f.sha256),
  };
}

function sanitizePackage(p: PackageEntry): PackageEntry {
  return { manager: p.manager, name: sanitizeInline(p.name), version: sanitizeInline(p.version) };
}

function sanitizeProcess(p: ProcessEntry): ProcessEntry {
  const exe = p.exe !== undefined ? sanitizeInline(p.exe) : undefined;
  return {
    pid: p.pid,
    name: sanitizeInline(p.name),
    uid: sanitizeInline(p.uid),
    rssKb: p.rssKb,
    cmdline: sanitizeInline(p.cmdline),
    ...(exe ? { exe } : {}),
  };
}

function sanitizePort(p: ListeningPort): ListeningPort {
  return { protocol: p.protocol, address: sanitizeInline(p.address), port: p.port };
}

function portKey(p: ListeningPort): string {
  return `${p.protocol}:${p.address}:${p.port}`;
}

function procKey(p: ProcessEntry): string {
  // Match processes by name + cmdline (PIDs naturally change on clone boot).
  return `${p.name}|${p.cmdline}`;
}

function allEnvKeys(state: CollectedState): Set<string> {
  const set = new Set<string>();
  for (const e of state.envKeys) {
    for (const k of e.keys) set.add(k);
  }
  return set;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function normalizeSelfHost(path: string, text: string, hostname: string): string {
  if (!hostname || hostname === "unknown") return text;
  if (path === "/etc/hostname" || path === "/etc/hosts") {
    // Match only standalone hostname tokens so short hostnames never mask edits to substrings
    // such as `app-db.internal` in `/etc/hosts`.
    const re = new RegExp(`(?<![A-Za-z0-9_.-])${escapeRegExp(hostname)}(?![A-Za-z0-9_.-])`, "g");
    return text.replace(re, "<CLONE_HOST>");
  }
  return text;
}

export function diffPoints(baseline: CollectedState, target: CollectedState): PointDiffResult {
  // Files
  const baseFiles = new Map(baseline.files.map((f) => [f.path, f]));
  const tgtFiles = new Map(target.files.map((f) => [f.path, f]));
  const filesAdded: FileEntry[] = [];
  const filesRemoved: FileEntry[] = [];
  const filesModified: ModifiedFile[] = [];

  for (const [path, f] of tgtFiles) {
    const prev = baseFiles.get(path);
    if (!prev) {
      filesAdded.push(sanitizeFileEntry(f));
    } else if (prev.sha256 !== f.sha256 || prev.mode !== f.mode || prev.size !== f.size) {
      // Ignore Virtax's automatic per-clone hostname rewrite in /etc/hostname and /etc/hosts
      // while still flagging any real changes to either file.
      if (
        prev.mode === f.mode &&
        prev.textPreview !== undefined &&
        f.textPreview !== undefined &&
        normalizeSelfHost(path, prev.textPreview, baseline.hostname) ===
          normalizeSelfHost(path, f.textPreview, target.hostname)
      ) {
        continue;
      }
      const diff =
        prev.textPreview !== undefined && f.textPreview !== undefined && prev.textPreview !== f.textPreview
          ? unifiedDiff(path, prev.textPreview, f.textPreview)
          : undefined;
      filesModified.push({
        path: sanitizeInline(path),
        beforeSha256: sanitizeInline(prev.sha256),
        afterSha256: sanitizeInline(f.sha256),
        beforeSize: prev.size,
        afterSize: f.size,
        beforeMode: sanitizeInline(prev.mode),
        afterMode: sanitizeInline(f.mode),
        ...(diff ? { unifiedDiff: sanitizeBlock(diff) } : {}),
      });
    }
  }
  for (const [path, f] of baseFiles) {
    if (!tgtFiles.has(path)) filesRemoved.push(sanitizeFileEntry(f));
  }

  // Packages
  const basePkgs = new Map(baseline.packages.map((p) => [`${p.manager}:${p.name}`, p]));
  const tgtPkgs = new Map(target.packages.map((p) => [`${p.manager}:${p.name}`, p]));
  const pkgsAdded: PackageEntry[] = [];
  const pkgsRemoved: PackageEntry[] = [];
  const pkgsUpgraded: PackageChange[] = [];

  for (const [k, p] of tgtPkgs) {
    const prev = basePkgs.get(k);
    if (!prev) {
      pkgsAdded.push(sanitizePackage(p));
    } else if (prev.version !== p.version) {
      pkgsUpgraded.push({
        name: sanitizeInline(p.name),
        manager: p.manager,
        ...(prev.version ? { beforeVersion: sanitizeInline(prev.version) } : {}),
        ...(p.version ? { afterVersion: sanitizeInline(p.version) } : {}),
      });
    }
  }
  for (const [k, p] of basePkgs) {
    if (!tgtPkgs.has(k)) pkgsRemoved.push(sanitizePackage(p));
  }

  // Processes (redact cmdline before exposing in diff results)
  const baseProcs = new Map(baseline.processes.map((p) => [procKey(p), p]));
  const tgtProcs = new Map(target.processes.map((p) => [procKey(p), p]));
  const procsAdded = [...tgtProcs.entries()]
    .filter(([k]) => !baseProcs.has(k))
    .map(([, p]) => sanitizeProcess(p));
  const procsRemoved = [...baseProcs.entries()]
    .filter(([k]) => !tgtProcs.has(k))
    .map(([, p]) => sanitizeProcess(p));

  // Listening ports
  const basePorts = new Map(baseline.listeningPorts.map((p) => [portKey(p), p]));
  const tgtPorts = new Map(target.listeningPorts.map((p) => [portKey(p), p]));
  const portsAdded = [...tgtPorts.entries()]
    .filter(([k]) => !basePorts.has(k))
    .map(([, p]) => sanitizePort(p));
  const portsRemoved = [...basePorts.entries()]
    .filter(([k]) => !tgtPorts.has(k))
    .map(([, p]) => sanitizePort(p));

  // SUID & Cron
  const baseSuid = new Set(baseline.suidFiles);
  const tgtSuid = new Set(target.suidFiles);
  const suidAdded = [...tgtSuid].filter((s) => !baseSuid.has(s)).map(sanitizeInline).sort();
  const suidRemoved = [...baseSuid].filter((s) => !tgtSuid.has(s)).map(sanitizeInline).sort();

  const baseCron = new Set(baseline.cronFiles);
  const tgtCron = new Set(target.cronFiles);
  const cronAdded = [...tgtCron].filter((c) => !baseCron.has(c)).map(sanitizeInline).sort();
  const cronRemoved = [...baseCron].filter((c) => !tgtCron.has(c)).map(sanitizeInline).sort();

  // Env keys
  const baseEnv = allEnvKeys(baseline);
  const tgtEnv = allEnvKeys(target);
  const envAdded = [...tgtEnv].filter((k) => !baseEnv.has(k)).map(sanitizeInline).sort();
  const envRemoved = [...baseEnv].filter((k) => !tgtEnv.has(k)).map(sanitizeInline).sort();

  const authorizedKeysDelta = target.authorizedKeysCount - baseline.authorizedKeysCount;
  const totalChanges =
    filesAdded.length +
    filesRemoved.length +
    filesModified.length +
    pkgsAdded.length +
    pkgsRemoved.length +
    pkgsUpgraded.length +
    procsAdded.length +
    procsRemoved.length +
    portsAdded.length +
    portsRemoved.length +
    suidAdded.length +
    suidRemoved.length +
    cronAdded.length +
    cronRemoved.length +
    envAdded.length +
    envRemoved.length +
    (authorizedKeysDelta !== 0 ? 1 : 0);

  const reasons: string[] = [];
  if (portsAdded.length > 0) reasons.push(`${portsAdded.length} new listening port(s)`);
  if (suidAdded.length > 0) reasons.push(`${suidAdded.length} new SUID/SGID binary(ies)`);
  if (authorizedKeysDelta > 0) reasons.push(`+${authorizedKeysDelta} SSH authorized_keys entry(ies)`);
  if (cronAdded.length > 0) reasons.push(`${cronAdded.length} new cron file(s)`);

  return {
    baselinePointId: sanitizeInline(baseline.pointId),
    targetPointId: sanitizeInline(target.pointId),
    osChanged: baseline.os !== target.os,
    kernelChanged: baseline.kernel !== target.kernel,
    files: { added: filesAdded, removed: filesRemoved, modified: filesModified },
    packages: { added: pkgsAdded, removed: pkgsRemoved, upgraded: pkgsUpgraded },
    processes: { added: procsAdded, removed: procsRemoved },
    listeningPorts: { added: portsAdded, removed: portsRemoved },
    suid: { added: suidAdded, removed: suidRemoved },
    cron: { added: cronAdded, removed: cronRemoved },
    authorizedKeysDelta,
    envKeys: { added: envAdded, removed: envRemoved },
    summary: {
      totalChanges,
      hasRiskyDrift: reasons.length > 0,
      reasons,
    },
  };
}

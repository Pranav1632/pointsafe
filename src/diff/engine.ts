import type {
  CollectedState,
  FileEntry,
  ListeningPort,
  PackageEntry,
  ProcessEntry,
} from "../collector/types.js";
import { redactText } from "../scan/redact.js";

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

/** Small deterministic line-based diff for modified non-secret config files (redacted). */
function simpleUnifiedDiff(path: string, before: string, after: string): string {
  const a = before.split(/\r?\n/);
  const b = after.split(/\r?\n/);
  const out: string[] = [`--- a${path}`, `+++ b${path}`];
  const max = Math.max(a.length, b.length);
  let shown = 0;
  for (let i = 0; i < max && shown < 40; i++) {
    const left = a[i];
    const right = b[i];
    if (left === right) continue;
    if (left !== undefined) {
      out.push(`- ${i + 1}: ${redactText(left)}`);
      shown++;
    }
    if (right !== undefined) {
      out.push(`+ ${i + 1}: ${redactText(right)}`);
      shown++;
    }
  }
  if (shown >= 40) out.push("... (diff truncated)");
  return out.join("\n");
}

function sanitizeProcess(p: ProcessEntry): ProcessEntry {
  return { ...p, cmdline: redactText(p.cmdline) };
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

function normalizeSelfHost(path: string, text: string, hostname: string): string {
  if (!hostname || hostname === "unknown") return text;
  if (path === "/etc/hostname" || path === "/etc/hosts") {
    return text.replaceAll(hostname, "<CLONE_HOST>");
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
      filesAdded.push(f);
    } else if (prev.sha256 !== f.sha256 || prev.mode !== f.mode || prev.size !== f.size) {
      // Ignore Virtax's automatic per-clone hostname rewrite in /etc/hostname and /etc/hosts
      // while still flagging any real changes to either file.
      if (
        prev.textPreview !== undefined &&
        f.textPreview !== undefined &&
        normalizeSelfHost(path, prev.textPreview, baseline.hostname) ===
          normalizeSelfHost(path, f.textPreview, target.hostname)
      ) {
        continue;
      }
      const unifiedDiff =
        prev.textPreview !== undefined && f.textPreview !== undefined && prev.textPreview !== f.textPreview
          ? simpleUnifiedDiff(path, prev.textPreview, f.textPreview)
          : undefined;
      filesModified.push({
        path,
        beforeSha256: prev.sha256,
        afterSha256: f.sha256,
        beforeSize: prev.size,
        afterSize: f.size,
        beforeMode: prev.mode,
        afterMode: f.mode,
        ...(unifiedDiff ? { unifiedDiff } : {}),
      });
    }
  }
  for (const [path, f] of baseFiles) {
    if (!tgtFiles.has(path)) filesRemoved.push(f);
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
      pkgsAdded.push(p);
    } else if (prev.version !== p.version) {
      pkgsUpgraded.push({
        name: p.name,
        manager: p.manager,
        beforeVersion: prev.version,
        afterVersion: p.version,
      });
    }
  }
  for (const [k, p] of basePkgs) {
    if (!tgtPkgs.has(k)) pkgsRemoved.push(p);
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
  const portsAdded = [...tgtPorts.entries()].filter(([k]) => !basePorts.has(k)).map(([, p]) => p);
  const portsRemoved = [...basePorts.entries()].filter(([k]) => !tgtPorts.has(k)).map(([, p]) => p);

  // SUID & Cron
  const baseSuid = new Set(baseline.suidFiles);
  const tgtSuid = new Set(target.suidFiles);
  const suidAdded = [...tgtSuid].filter((s) => !baseSuid.has(s)).sort();
  const suidRemoved = [...baseSuid].filter((s) => !tgtSuid.has(s)).sort();

  const baseCron = new Set(baseline.cronFiles);
  const tgtCron = new Set(target.cronFiles);
  const cronAdded = [...tgtCron].filter((c) => !baseCron.has(c)).sort();
  const cronRemoved = [...baseCron].filter((c) => !tgtCron.has(c)).sort();

  // Env keys
  const baseEnv = allEnvKeys(baseline);
  const tgtEnv = allEnvKeys(target);
  const envAdded = [...tgtEnv].filter((k) => !baseEnv.has(k)).sort();
  const envRemoved = [...baseEnv].filter((k) => !tgtEnv.has(k)).sort();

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
    baselinePointId: baseline.pointId,
    targetPointId: target.pointId,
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

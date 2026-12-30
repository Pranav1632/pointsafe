import type { Client, OciMachine } from "virtax";
import type { PointSafeConfig } from "../config.js";
import { buildCollectorScript } from "./script.js";
import type {
  CollectedState,
  EnvKeySummary,
  FileEntry,
  ListeningPort,
  PackageEntry,
  ProcessEntry,
  RawSecretCandidate,
} from "./types.js";

export interface CollectionResult {
  readonly state: CollectedState;
  readonly candidates: readonly RawSecretCandidate[];
  readonly durationMs: number;
}

function decodeB64(input: string): string {
  if (!input) return "";
  try {
    return Buffer.from(input, "base64").toString("utf8");
  } catch {
    return "";
  }
}

function decodeProcNetAddr(hexAddr: string, isV6: boolean): { address: string; port: number } | undefined {
  const parts = hexAddr.split(":");
  if (parts.length !== 2) return undefined;
  const port = Number.parseInt(parts[1]!, 16);
  if (!Number.isFinite(port)) return undefined;

  if (!isV6 && parts[0]!.length === 8) {
    const raw = parts[0]!;
    const octets = [raw.slice(6, 8), raw.slice(4, 6), raw.slice(2, 4), raw.slice(0, 2)].map((h) =>
      Number.parseInt(h, 16),
    );
    return { address: octets.join("."), port };
  }
  return { address: isV6 ? "::" : parts[0]!, port };
}

/** Parses tagged `PS|...` output produced by `buildCollectorScript`. */
export function parseCollectorOutput(pointId: string, rawStdout: string): {
  state: CollectedState;
  candidates: RawSecretCandidate[];
} {
  let hostname = "unknown";
  let os = "unknown";
  let kernel = "unknown";
  let arch = "unknown";
  let dnsBlocked: boolean | undefined;
  let outboundBlocked: boolean | undefined;
  let authorizedKeysCount = 0;

  const files: FileEntry[] = [];
  const packages: PackageEntry[] = [];
  const processes: ProcessEntry[] = [];
  const listeningPorts: ListeningPort[] = [];
  const suidFiles: string[] = [];
  const cronFiles: string[] = [];
  const envKeys: EnvKeySummary[] = [];
  const candidates: RawSecretCandidate[] = [];
  const warnings: string[] = [];
  let sawDone = false;

  const lines = rawStdout.split(/\r?\n/);
  for (const line of lines) {
    if (!line.startsWith("PS|")) continue;
    const parts = line.split("|");
    const kind = parts[1];

    switch (kind) {
      case "HOST":
        hostname = parts[2] ?? hostname;
        break;
      case "OS":
        os = parts[2] ?? os;
        break;
      case "KERNEL":
        kernel = parts[2] ?? kernel;
        break;
      case "ARCH":
        arch = parts[2] ?? arch;
        break;
      case "AIRGAP":
        if (parts[2] === "true" || parts[2] === "false") dnsBlocked = parts[2] === "true";
        if (parts[3] === "true" || parts[3] === "false") outboundBlocked = parts[3] === "true";
        break;
      case "PKG": {
        const manager = parts[2] as PackageEntry["manager"];
        if (parts[3] && (manager === "dpkg" || manager === "apk" || manager === "rpm")) {
          packages.push({ manager, name: parts[3], version: parts[4] ?? "" });
        }
        break;
      }
      case "PROC": {
        const pid = Number.parseInt(parts[2] ?? "", 10);
        const name = parts[3] ?? "";
        const uid = parts[4] ?? "0";
        const rssKb = Number.parseInt(parts[5] ?? "0", 10) || 0;
        const exe = parts[6] || undefined;
        const cmdline = decodeB64(parts[7] ?? "").trim();
        if (Number.isFinite(pid) && name) {
          processes.push({ pid, name, uid, rssKb, cmdline, ...(exe ? { exe } : {}) });
          if (cmdline) {
            candidates.push({
              source: "proc-cmdline",
              location: `proc:pid=${pid}(${name})/cmdline`,
              content: cmdline,
            });
          }
        }
        break;
      }
      case "PORT": {
        const proto = parts[2] as ListeningPort["protocol"];
        if (proto === "tcp" || proto === "tcp6" || proto === "udp" || proto === "udp6") {
          const parsed = decodeProcNetAddr(parts[3] ?? "", proto.endsWith("6"));
          if (parsed) {
            listeningPorts.push({ protocol: proto, address: parsed.address, port: parsed.port });
          }
        }
        break;
      }
      case "FILE": {
        const path = parts[2];
        const size = Number.parseInt(parts[3] ?? "0", 10) || 0;
        const mode = parts[4] ?? "unknown";
        const sha256 = parts[5] ?? "unavailable";
        if (path) {
          files.push({ path, size, mode, sha256 });
        }
        break;
      }
      case "SECCAND": {
        const sourceKind = parts[2];
        if (sourceKind === "proc-environ") {
          const loc = parts[3] ?? "pid=?";
          const rawEnv = decodeB64(parts[4] ?? "");
          const pidMatch = /^pid=(\d+):(.*)$/.exec(loc);
          const pid = pidMatch ? Number.parseInt(pidMatch[1]!, 10) : 0;
          const procName = pidMatch ? pidMatch[2]! : "unknown";
          const keys: string[] = [];
          for (const kv of rawEnv.split("\0")) {
            if (!kv) continue;
            const eq = kv.indexOf("=");
            if (eq <= 0) continue;
            const key = kv.slice(0, eq);
            const value = kv.slice(eq + 1);
            keys.push(key);
            candidates.push({
              source: "proc-environ",
              location: `proc:pid=${pid}(${procName})/environ:${key}`,
              keyName: key,
              content: `${key}=${value}`,
            });
          }
          if (keys.length > 0) {
            envKeys.push({ pid, procName, keys: keys.sort() });
          }
        } else if (sourceKind === "file") {
          const path = parts[3] ?? "";
          const fileMode = parts[4];
          const text = decodeB64(parts[5] ?? "");
          if (path && text) {
            candidates.push({
              source: "file",
              location: `file:${path}`,
              content: text,
              ...(fileMode ? { fileMode } : {}),
            });
            // Keep small, safe non-secret config preview only for /etc/*.conf|.ini|.cfg|.hosts
            if (
              text.length <= 8192 &&
              (path.startsWith("/etc/") || path.endsWith(".conf") || path.endsWith(".cfg") || path.endsWith(".ini"))
            ) {
              const idx = files.findIndex((f) => f.path === path);
              if (idx >= 0) {
                files[idx] = { ...files[idx]!, textPreview: text };
              }
            }
          }
        }
        break;
      }
      case "SUID":
        if (parts[2]) suidFiles.push(parts[2]);
        break;
      case "AUTHKEYS":
        authorizedKeysCount = Number.parseInt(parts[2] ?? "0", 10) || 0;
        break;
      case "CRON":
        if (parts[2]) cronFiles.push(parts[2]);
        break;
      case "DONE":
        sawDone = true;
        break;
    }
  }

  if (!sawDone) {
    warnings.push("Collector output did not contain PS|DONE|OK sentinel (output may be truncated).");
  }

  return {
    state: {
      pointId,
      collectedAt: new Date().toISOString(),
      hostname,
      os,
      kernel,
      arch,
      files,
      packages,
      processes,
      listeningPorts,
      suidFiles,
      authorizedKeysCount,
      cronFiles,
      envKeys,
      ...(dnsBlocked !== undefined && outboundBlocked !== undefined
        ? { airGap: { dnsBlocked, outboundBlocked } }
        : {}),
      warnings,
    },
    candidates,
  };
}

/** Uploads and executes the collector inside an air-gapped clone via `machine.exec`. */
export async function collectFromClone(
  client: Client,
  machine: OciMachine,
  pointId: string,
  config: PointSafeConfig,
): Promise<CollectionResult> {
  const started = performance.now();
  const script = buildCollectorScript(config);
  const scriptPath = "/tmp/.pointsafe-collect.sh";

  await client.machine.fs.write(machine, scriptPath, script, { user: "0" });
  const ran = await client.machine.exec(machine, ["sh", scriptPath], {
    user: "0",
    timeout: config.execTimeoutSeconds,
  });

  if (ran.code !== 0) {
    const stderr = new TextDecoder().decode(ran.errors).trim();
    throw new Error(
      `Collector failed inside clone ${machine.id} (exit ${ran.code})${stderr ? `: ${stderr}` : ""}`,
    );
  }

  const stdout = new TextDecoder().decode(ran.output);
  const parsed = parseCollectorOutput(pointId, stdout);
  const durationMs = Math.round(performance.now() - started);

  // Best-effort script cleanup inside clone (clone itself is removed in finally).
  await client.machine.exec(machine, ["rm", "-f", scriptPath], { user: "0" }).catch(() => {});

  return {
    state: parsed.state,
    candidates: parsed.candidates,
    durationMs,
  };
}

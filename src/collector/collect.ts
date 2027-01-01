import type { Client, OciMachine } from "virtax";
import type { PointSafeConfig } from "../config.js";
import { sanitizeBlock, sanitizeInline } from "../scan/redact.js";
import { OFFLINE_TARGET_MOUNT } from "../virtax/runner.js";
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

function decodeB64Payload(input: string): string {
  if (!input) return "";
  try {
    return Buffer.from(input, "base64").toString("utf8");
  } catch {
    return "";
  }
}

function decodeHex(input: string): string {
  if (input.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(input)) return "";
  try {
    return Buffer.from(input, "hex").toString("utf8");
  } catch {
    return "";
  }
}

/**
 * Decodes a collector metadata field (`b64:`/`hex:` prefixed) or a legacy plain field.
 * Values are never interpreted as record delimiters because encoding removes `|` and newlines.
 */
function decodeField(input: string): string {
  if (input.startsWith("b64:")) return decodeB64Payload(input.slice(4));
  if (input.startsWith("hex:")) return decodeHex(input.slice(4));
  return input;
}

/**
 * Decodes a candidate payload blob (`b64:`/`hex:` prefixed). Legacy fixtures that emitted raw
 * base64 without a prefix are still accepted for backwards compatibility.
 */
function decodeBlob(input: string): string {
  if (input.startsWith("b64:")) return decodeB64Payload(input.slice(4));
  if (input.startsWith("hex:")) return decodeHex(input.slice(4));
  return decodeB64Payload(input);
}

function formatIpv6(raw: string): string | undefined {
  const hex = raw.toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(hex)) return undefined;
  // /proc/net/tcp6 prints each 32-bit word in host byte order (little-endian on x86_64/arm64).
  const groups: string[] = [];
  for (let i = 0; i < 32; i += 8) {
    const word = hex.slice(i, i + 8);
    const bytes = [word.slice(6, 8), word.slice(4, 6), word.slice(2, 4), word.slice(0, 2)].join("");
    groups.push(bytes.slice(0, 4), bytes.slice(4, 8));
  }
  const hextets = groups.map((h) => h.replace(/^0+(?=.)/, ""));
  // Render IPv4-mapped addresses (::ffff:a.b.c.d) in the conventional dotted form.
  if (hextets.slice(0, 5).every((h) => h === "0") && hextets[5] === "ffff") {
    const hi = Number.parseInt(hextets[6]!, 16);
    const lo = Number.parseInt(hextets[7]!, 16);
    return `::ffff:${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
  }
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (hextets[i] === "0") {
      let j = i;
      while (j < 8 && hextets[j] === "0") j++;
      if (j - i > bestLen) {
        bestStart = i;
        bestLen = j - i;
      }
      i = j;
    } else {
      i++;
    }
  }
  if (bestLen < 2) return hextets.join(":");
  const left = hextets.slice(0, bestStart).join(":");
  const right = hextets.slice(bestStart + bestLen).join(":");
  return `${left}::${right}`;
}

export function decodeProcNetAddr(
  hexAddr: string,
  isV6: boolean,
): { address: string; port: number } | undefined {
  const parts = hexAddr.trim().split(":");
  if (parts.length !== 2) return undefined;
  const rawAddr = parts[0]!;
  const rawPort = parts[1]!;
  if (!/^[0-9a-fA-F]{1,4}$/.test(rawPort)) return undefined;
  const port = Number.parseInt(rawPort, 16);
  if (!Number.isFinite(port) || port < 0 || port > 65535) return undefined;

  if (!isV6) {
    if (!/^[0-9a-fA-F]{8}$/.test(rawAddr)) return undefined;
    const octets = [rawAddr.slice(6, 8), rawAddr.slice(4, 6), rawAddr.slice(2, 4), rawAddr.slice(0, 2)].map((h) =>
      Number.parseInt(h, 16),
    );
    return { address: octets.join("."), port };
  }
  const address = formatIpv6(rawAddr);
  if (!address) return undefined;
  return { address, port };
}

function splitApkPackage(name: string, version: string): { name: string; version: string } {
  // New collector records already split name/version. Legacy `apk info -v` lines emitted
  // `pkg-version-release` as the name with version `installed`, so split those here too.
  if ((version === "" || version === "installed") && name.includes("-")) {
    const release = /^(.*)-([^-]+-r\d+)$/.exec(name);
    if (release) return { name: release[1]!, version: release[2]! };
    const idx = name.lastIndexOf("-");
    if (idx > 0) return { name: name.slice(0, idx), version: name.slice(idx + 1) };
  }
  return { name, version };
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
  const fileIndexByPath = new Map<string, number>();
  const packages: PackageEntry[] = [];
  const processes: ProcessEntry[] = [];
  const listeningPorts: ListeningPort[] = [];
  const suidFiles: string[] = [];
  const cronFiles: string[] = [];
  const envKeys: EnvKeySummary[] = [];
  const candidates: RawSecretCandidate[] = [];
  const warnings: string[] = [];
  let sawDone = false;

  const addEnvCandidate = (pid: number, procName: string, rawEnv: string) => {
    const keys = new Set<string>();
    for (const kv of rawEnv.split("\0")) {
      if (!kv) continue;
      const eq = kv.indexOf("=");
      if (eq <= 0) continue;
      const key = kv.slice(0, eq);
      const value = kv.slice(eq + 1);
      const safeKey = sanitizeInline(key);
      if (!safeKey) continue;
      keys.add(safeKey);
      candidates.push({
        source: "proc-environ",
        location: `proc:pid=${pid}(${procName})/environ:${safeKey}`,
        keyName: safeKey,
        content: `${key}=${value}`,
      });
    }
    if (keys.size > 0) {
      envKeys.push({ pid, procName, keys: [...keys].sort() });
    }
  };

  const lines = rawStdout.split(/\r?\n/);
  for (const line of lines) {
    if (!line.startsWith("PS|")) continue;
    const parts = line.split("|");
    const kind = parts[1];

    switch (kind) {
      case "HOST": {
        const value = sanitizeInline(decodeField(parts[2] ?? ""));
        if (value) hostname = value;
        break;
      }
      case "OS": {
        const value = sanitizeInline(decodeField(parts[2] ?? ""));
        if (value) os = value;
        break;
      }
      case "KERNEL": {
        const value = sanitizeInline(decodeField(parts[2] ?? ""));
        if (value) kernel = value;
        break;
      }
      case "ARCH": {
        const value = sanitizeInline(decodeField(parts[2] ?? ""));
        if (value) arch = value;
        break;
      }
      case "AIRGAP":
        if (parts[2] === "true" || parts[2] === "false") dnsBlocked = parts[2] === "true";
        if (parts[3] === "true" || parts[3] === "false") outboundBlocked = parts[3] === "true";
        break;
      case "PKG": {
        const manager = parts[2] as PackageEntry["manager"];
        if (manager === "dpkg" || manager === "apk" || manager === "rpm") {
          const rawName = sanitizeInline(decodeField(parts[3] ?? ""));
          const rawVersion = sanitizeInline(decodeField(parts[4] ?? ""));
          if (!rawName) break;
          const split = manager === "apk" ? splitApkPackage(rawName, rawVersion) : { name: rawName, version: rawVersion };
          packages.push({ manager, name: split.name, version: split.version });
        }
        break;
      }
      case "PROC": {
        const pid = Number.parseInt(parts[2] ?? "", 10);
        const name = sanitizeInline(decodeField(parts[3] ?? ""));
        const uid = sanitizeInline(parts[4] ?? "0") || "0";
        const rssKb = Math.max(0, Number.parseInt(parts[5] ?? "0", 10) || 0);
        const exe = sanitizeInline(decodeField(parts[6] ?? "")) || undefined;
        const rawCmdline = decodeBlob(parts[7] ?? "");
        const cmdline = sanitizeInline(rawCmdline);
        if (Number.isFinite(pid) && pid > 0 && name) {
          processes.push({ pid, name, uid, rssKb, cmdline, ...(exe ? { exe } : {}) });
          if (rawCmdline) {
            candidates.push({
              source: "proc-cmdline",
              location: `proc:pid=${pid}(${name})/cmdline`,
              content: rawCmdline,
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
        const path = sanitizeInline(decodeField(parts[2] ?? ""));
        const size = Math.max(0, Number.parseInt(parts[3] ?? "0", 10) || 0);
        const mode = sanitizeInline(decodeField(parts[4] ?? "")) || "unknown";
        const sha256 = sanitizeInline(decodeField(parts[5] ?? "")) || "unavailable";
        if (path) {
          if (!fileIndexByPath.has(path)) {
            fileIndexByPath.set(path, files.length);
          }
          files.push({ path, size, mode, sha256 });
        }
        break;
      }
      case "SECCAND": {
        const sourceKind = parts[2];
        if (sourceKind === "proc-environ") {
          if ((parts[3] ?? "").startsWith("pid=")) {
            // Legacy format: pid=<pid>:<name> in one positional field.
            const legacy = /^pid=(\d+):(.*)$/.exec(parts[3] ?? "");
            const pid = legacy ? Number.parseInt(legacy[1]!, 10) : 0;
            const procName = sanitizeInline(legacy ? legacy[2]! : "unknown") || "unknown";
            addEnvCandidate(pid, procName, decodeBlob(parts[4] ?? ""));
          } else {
            const parsedPid = Number.parseInt(parts[3] ?? "", 10);
            const pid = Number.isFinite(parsedPid) ? parsedPid : 0;
            const procName = sanitizeInline(decodeField(parts[4] ?? "")) || "unknown";
            addEnvCandidate(pid, procName, decodeBlob(parts[5] ?? ""));
          }
        } else if (sourceKind === "proc-mem") {
          const parsedPid = Number.parseInt(parts[3] ?? "", 10);
          const pid = Number.isFinite(parsedPid) ? parsedPid : 0;
          const procName = sanitizeInline(decodeField(parts[4] ?? "")) || "unknown";
          const region = sanitizeInline(decodeField(parts[5] ?? "")) || "mem";
          const text = decodeBlob(parts[6] ?? "");
          if (pid > 0 && text) {
            candidates.push({
              source: "proc-mem",
              location: `proc:pid=${pid}(${procName})/mem:${region}`,
              content: text,
            });
          }
        } else if (sourceKind === "file") {
          const path = sanitizeInline(decodeField(parts[3] ?? ""));
          const fileMode = sanitizeInline(decodeField(parts[4] ?? "")) || undefined;
          const text = decodeBlob(parts[5] ?? "");
          if (path && text) {
            candidates.push({
              source: "file",
              location: `file:${path}`,
              content: text,
              ...(fileMode ? { fileMode } : {}),
            });
            // Keep a small, sanitized, secret-redacted config preview for /etc/*.conf|.ini|.cfg|.hosts
            if (
              text.length <= 8192 &&
              (path.startsWith("/etc/") || path.endsWith(".conf") || path.endsWith(".cfg") || path.endsWith(".ini"))
            ) {
              const idx = fileIndexByPath.get(path);
              if (idx !== undefined) {
                files[idx] = { ...files[idx]!, textPreview: sanitizeBlock(text) };
              }
            }
          }
        }
        break;
      }
      case "SUID": {
        const path = sanitizeInline(decodeField(parts[2] ?? ""));
        if (path) suidFiles.push(path);
        break;
      }
      case "AUTHKEYS":
        authorizedKeysCount = Math.max(0, Number.parseInt(parts[2] ?? "0", 10) || 0);
        break;
      case "CRON": {
        const path = sanitizeInline(decodeField(parts[2] ?? ""));
        if (path) cronFiles.push(path);
        break;
      }
      case "MODE": {
        if (parts[2] === "offline-disk") {
          warnings.push(
            "Offline-disk mode inspected the copied Point disk from a separate trusted inspector VM; live /proc, environ, cmdline, ports, and /proc/PID/mem were not collected.",
          );
        }
        break;
      }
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
      pointId: sanitizeInline(pointId) || "unknown",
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

/** Uploads and executes the collector inside an air-gapped clone (or trusted offline inspector VM) via `machine.exec`. */
export async function collectFromClone(
  client: Client,
  machine: OciMachine,
  pointId: string,
  config: PointSafeConfig,
  signal?: AbortSignal,
  options: { offlineDisk?: boolean } = {},
): Promise<CollectionResult> {
  const started = performance.now();
  const offlineDisk = Boolean(options.offlineDisk);
  const script = buildCollectorScript(config, offlineDisk ? { offlineTargetRoot: OFFLINE_TARGET_MOUNT } : {});
  const scriptPath = "/tmp/.pointsafe-collect.sh";

  await client.machine.fs.write(machine, scriptPath, script, { user: "0" });
  try {
    const cmd = offlineDisk
      ? ["env", "-i", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "sh", scriptPath]
      : ["sh", scriptPath];
    const ran = await client.machine.exec(machine, cmd, {
      user: "0",
      timeout: config.execTimeoutSeconds,
      ...(signal ? { signal } : {}),
    });

    if (ran.code !== 0) {
      const stderr = sanitizeInline(new TextDecoder().decode(ran.errors)).slice(0, 500);
      throw new Error(
        `Collector failed inside clone ${sanitizeInline(machine.id)} (exit ${ran.code})${stderr ? `: ${stderr}` : ""}`,
      );
    }

    const stdout = new TextDecoder().decode(ran.output);
    const parsed = parseCollectorOutput(pointId, stdout);
    const durationMs = Math.round(performance.now() - started);

    return {
      state: parsed.state,
      candidates: parsed.candidates,
      durationMs,
    };
  } finally {
    // Best-effort script cleanup inside clone even when execution fails/aborts
    // (the clone itself is removed by the caller).
    await client.machine.exec(machine, ["rm", "-f", scriptPath], { user: "0", timeout: 10 }).catch(() => {});
  }
}

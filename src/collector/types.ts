export interface FileEntry {
  readonly path: string;
  readonly size: number;
  readonly mode: string;
  readonly sha256: string;
  /**
   * Optional small, already-redacted text snapshot ONLY for safe config diffs.
   * Raw file contents never enter CollectedState; diff output also strips textPreview.
   */
  readonly textPreview?: string;
}

export interface PackageEntry {
  readonly manager: "dpkg" | "apk" | "rpm";
  readonly name: string;
  readonly version: string;
}

export interface ProcessEntry {
  readonly pid: number;
  readonly name: string;
  readonly uid: string;
  readonly rssKb: number;
  readonly cmdline: string;
  readonly exe?: string;
}

export interface ListeningPort {
  readonly protocol: "tcp" | "tcp6" | "udp" | "udp6";
  readonly address: string;
  readonly port: number;
}

export interface EnvKeySummary {
  readonly pid: number;
  readonly procName: string;
  readonly keys: readonly string[];
}

export interface CollectedState {
  readonly pointId: string;
  readonly collectedAt: string;
  readonly hostname: string;
  readonly os: string;
  readonly kernel: string;
  readonly arch: string;
  readonly files: readonly FileEntry[];
  readonly packages: readonly PackageEntry[];
  readonly processes: readonly ProcessEntry[];
  readonly listeningPorts: readonly ListeningPort[];
  readonly suidFiles: readonly string[];
  readonly authorizedKeysCount: number;
  readonly cronFiles: readonly string[];
  readonly envKeys: readonly EnvKeySummary[];
  readonly airGap?: {
    readonly dnsBlocked: boolean;
    readonly outboundBlocked: boolean;
  };
  readonly warnings: readonly string[];
}

/**
 * Ephemeral raw candidate held ONLY in memory during scan/engine.ts execution.
 * NEVER serialized into reports, logs, or CollectedState.
 */
export interface RawSecretCandidate {
  readonly source: "file" | "proc-environ" | "proc-cmdline" | "proc-mem";
  readonly location: string;
  readonly line?: number;
  readonly keyName?: string;
  readonly content: string;
  readonly fileMode?: string;
}

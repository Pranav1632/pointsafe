export const TOOL_VERSION = "0.1.0";

export type Severity = "low" | "medium" | "high" | "critical";
export type OutputFormat = "text" | "json" | "markdown" | "html" | "sarif";

export const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export interface PointSafeConfig {
  readonly scanPaths: readonly string[];
  readonly maxFileBytes: number;
  readonly maxFiles: number;
  /** Total raw bytes of candidate file contents captured per clone (bounds guest output size). */
  readonly maxTotalCandidateBytes: number;
  /** Best-effort bounded scan of readable `/proc/PID/mem` heap, stack, and anonymous mappings. */
  readonly includeProcMem: boolean;
  /** Maximum raw bytes read from a single `/proc/PID/mem` region. */
  readonly maxProcMemRegionBytes: number;
  /** Maximum total raw bytes read across all `/proc/PID/mem` regions per clone. */
  readonly maxTotalProcMemBytes: number;
  readonly execTimeoutSeconds: number;
  readonly ignoreGlobs: readonly string[];
  readonly failOn?: Severity;
  readonly failOnNewPort: boolean;
  readonly failOnNewSuid: boolean;
  readonly keep: boolean;
  /** Inspect copied Point disk read-only from a separate clean trusted inspector VM (never boots untrusted Point code). */
  readonly offlineDisk: boolean;
  /** Clean OCI image reference used for the trusted inspector VM when `offlineDisk` is enabled. */
  readonly inspectorImage: string;
  readonly inspectNetworkName: string;
}

export const DEFAULT_CONFIG: PointSafeConfig = {
  scanPaths: ["/etc", "/app", "/opt", "/usr/local", "/root", "/home"],
  maxFileBytes: 128 * 1024,
  maxFiles: 2500,
  maxTotalCandidateBytes: 4 * 1024 * 1024,
  includeProcMem: false,
  maxProcMemRegionBytes: 256 * 1024,
  maxTotalProcMemBytes: 8 * 1024 * 1024,
  execTimeoutSeconds: 60,
  ignoreGlobs: [
    "/proc/*",
    "/sys/*",
    "/dev/*",
    "*/node_modules/*",
    "*/.git/objects/*",
    "/var/cache/*",
    "/tmp/*",
  ],
  failOnNewPort: false,
  failOnNewSuid: false,
  keep: false,
  offlineDisk: false,
  inspectorImage: "docker.io/library/alpine:3.21",
  inspectNetworkName: "pointsafe-airgap",
};

export function meetsSeverity(actual: Severity, threshold: Severity): boolean {
  return SEVERITY_RANK[actual] >= SEVERITY_RANK[threshold];
}

import { mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";
import type { Readable, Writable } from "node:stream";
import { connect, type Client } from "virtax";
import { askReportAgent, type AgentProvider } from "../agent/assistant.js";
import { VALID_BOXD_HARNESSES, type BoxdHarness } from "../agent/boxd.js";
import {
  AgentStore,
  DEFAULT_AGENT_DB_PATH,
  VALID_TRIAGE_STATUSES,
  type FindingTriageStatus,
} from "../agent/store.js";
import { formatReport, runPointSafe } from "../cli.js";
import { TOOL_VERSION, type OutputFormat, type Severity } from "../config.js";
import {
  buildOfflineExplain,
  explainReport,
  formatExplain,
  loadReportFromFile,
  type ExplainProvider,
} from "../explain/engine.js";
import type { SecurityFinding } from "../scan/engine.js";
import { sanitizeInline } from "../scan/redact.js";

export const SUPPORTED_PROTOCOL_VERSIONS = ["2025-03-26", "2024-11-05"] as const;
const MAX_MESSAGE_BYTES = 16 * 1024 * 1024;
const VALID_SEVERITIES = new Set<Severity>(["low", "medium", "high", "critical"]);
const VALID_SOURCES = new Set<SecurityFinding["source"]>(["file", "proc-environ", "proc-cmdline", "proc-mem", "artifact"]);
const VALID_OUTPUT_FORMATS = new Set<OutputFormat>(["text", "json", "markdown", "html", "sarif"]);
const VALID_PROVIDERS = new Set<ExplainProvider>(["auto", "openai", "anthropic", "ollama"]);
const VALID_AGENT_PROVIDERS = new Set<AgentProvider>(["auto", "openai", "anthropic", "ollama", "boxd-codex"]);

export interface JsonRpcRequest {
  readonly jsonrpc: "2.0";
  readonly id?: string | number | null;
  readonly method: string;
  readonly params?: unknown;
}

export interface JsonRpcResponse {
  readonly jsonrpc: "2.0";
  readonly id: string | number | null;
  readonly result?: unknown;
  readonly error?: { readonly code: number; readonly message: string; readonly data?: unknown };
}

export interface McpToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
  readonly annotations: {
    readonly readOnlyHint: boolean;
    readonly destructiveHint: boolean;
    readonly idempotentHint: boolean;
    readonly openWorldHint: boolean;
  };
}

export interface McpServerOptions {
  /** Optional root directory restricting all report read/write file paths (symlink-checked). */
  readonly allowedRoot?: string;
  /** Optional SQLite DB path for persistent contextual agent tools. */
  readonly agentDbPath?: string;
  /** Disables outbound LLM calls in explain and agent tools (default: allowed only when caller sets `llm: true`). */
  readonly allowLlm?: boolean;
  /** Injectable Virtax client factory for tests. */
  readonly createClient?: () => Promise<Client>;
  /** Injectable fetch implementation for LLM explain tests. */
  readonly fetchImpl?: typeof fetch;
  /** Injectable env map for LLM explain tests. */
  readonly env?: Readonly<Record<string, string | undefined>>;
}

export const MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "pointsafe_explain_report",
    description:
      "Generate prioritized, redacted security triage and remediation steps from an existing PointSafe JSON report. Runs offline deterministically by default; opt in with llm=true to call OpenAI/Anthropic using only masked previews and SHA-256 fingerprints.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["report_path"],
      properties: {
        report_path: { type: "string", description: "Path to a PointSafe JSON report file." },
        response_format: {
          type: "string",
          enum: ["markdown", "json"],
          description: "Output format (default: markdown).",
        },
        llm: { type: "boolean", description: "Opt in to sending the redacted report JSON to an LLM (default: false)." },
        provider: {
          type: "string",
          enum: ["auto", "openai", "anthropic", "ollama"],
          description: "LLM provider when llm=true (default: auto; ollama is keyless localhost).",
        },
        model: { type: "string", description: "Optional model override when llm=true." },
        base_url: { type: "string", description: "Optional HTTPS (or localhost HTTP) API base URL when llm=true." },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "pointsafe_list_findings",
    description:
      "Filter and paginate redacted PointScan findings inside an existing PointSafe JSON report by severity, source (file, proc-environ, proc-cmdline, proc-mem, artifact), or substring query.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["report_path"],
      properties: {
        report_path: { type: "string", description: "Path to a PointSafe JSON report file." },
        severity: { type: "string", enum: ["low", "medium", "high", "critical"], description: "Filter by exact severity." },
        source: {
          type: "string",
          enum: ["file", "proc-environ", "proc-cmdline", "proc-mem", "artifact"],
          description: "Filter by finding source.",
        },
        query: { type: "string", description: "Case-insensitive substring filter over rule, location, title, or fingerprint." },
        limit: { type: "integer", minimum: 1, maximum: 100, description: "Max items to return (default: 20)." },
        offset: { type: "integer", minimum: 0, description: "Pagination offset (default: 0)." },
        response_format: { type: "string", enum: ["markdown", "json"], description: "Output format (default: markdown)." },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "pointsafe_scan_point",
    description:
      "Boot an ephemeral air-gapped (egress: false) clone of a Virtax OCI Point, scan disk and live /proc state (plus optional heap/RAM via include_proc_mem) for exposed secrets, clean up the clone, and return redacted findings.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["point_id"],
      properties: {
        point_id: { type: "string", description: "Virtax Point ID to scan (e.g. pnt_...)." },
        include_proc_mem: {
          type: "boolean",
          description: "Scan bounded live /proc/*/mem heap, stack, and anonymous regions (default: false).",
        },
        fail_on: {
          type: "string",
          enum: ["low", "medium", "high", "critical"],
          description: "Policy gate severity threshold.",
        },
        inspect_network_name: { type: "string", description: "Optional dedicated air-gapped inspection network name." },
        response_format: { type: "string", enum: ["markdown", "json"], description: "Output format (default: markdown)." },
      },
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: "pointsafe_diff_points",
    description:
      "Compare two Virtax OCI Points inside air-gapped ephemeral clones to detect file, package, process, listening port, SUID/SGID, cron, SSH key, and env key drift, then clean up both clones.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["baseline_point_id", "target_point_id"],
      properties: {
        baseline_point_id: { type: "string", description: "Approved baseline Virtax Point ID." },
        target_point_id: { type: "string", description: "Candidate target Virtax Point ID." },
        fail_on_new_port: { type: "boolean", description: "Fail policy if a new listening port appears." },
        fail_on_new_suid: { type: "boolean", description: "Fail policy if a new SUID/SGID binary appears." },
        inspect_network_name: { type: "string", description: "Optional dedicated air-gapped inspection network name." },
        response_format: { type: "string", enum: ["markdown", "json"], description: "Output format (default: markdown)." },
      },
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: "pointsafe_inspect_point",
    description:
      "Run combined PointScan (+ optional PointDiff against baseline_point_id) in air-gapped Virtax clones, optionally attach offline triage and write a full report file (html/sarif/json/markdown/text), then clean up.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["target_point_id"],
      properties: {
        target_point_id: { type: "string", description: "Candidate target Virtax Point ID." },
        baseline_point_id: { type: "string", description: "Optional baseline Virtax Point ID for PointDiff." },
        include_proc_mem: { type: "boolean", description: "Scan bounded live /proc/*/mem regions (default: false)." },
        fail_on: { type: "string", enum: ["low", "medium", "high", "critical"], description: "Policy gate severity threshold." },
        fail_on_new_port: { type: "boolean", description: "Fail policy on new listening ports." },
        fail_on_new_suid: { type: "boolean", description: "Fail policy on new SUID/SGID binaries." },
        inspect_network_name: { type: "string", description: "Optional dedicated air-gapped inspection network name." },
        include_explain: { type: "boolean", description: "Include deterministic offline triage summary (default: true)." },
        report_out: { type: "string", description: "Optional file path to write the full report." },
        report_format: {
          type: "string",
          enum: ["text", "json", "markdown", "html", "sarif"],
          description: "Format for report_out when provided (default: json).",
        },
        response_format: { type: "string", enum: ["markdown", "json"], description: "Tool output format (default: markdown)." },
      },
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: "pointsafe_agent_ask",
    description:
      "Ask PointSafe's persistent, SQLite-backed contextual report agent a question about a redacted report. Remembers multi-turn conversation context, cross-scan fingerprint history, and triage statuses. Offline by default.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["question"],
      properties: {
        question: { type: "string", description: "Security/triage question or command (e.g. 'mark PSF-009 as rotating')." },
        report_path: { type: "string", description: "Optional report JSON path (relative to --root or absolute) to ingest before answering." },
        report_id: { type: "string", description: "Optional already-ingested report ID or target point ID." },
        session_id: { type: "string", description: "Optional persistent conversation session ID." },
        llm: { type: "boolean", description: "Opt in to sending redacted context to an LLM (default: false)." },
        provider: {
          type: "string",
          enum: ["auto", "openai", "anthropic", "ollama", "boxd-codex"],
          description: "LLM provider (default: auto; ollama/boxd-codex require no API key).",
        },
        model: { type: "string", description: "Optional model override when llm=true." },
        base_url: { type: "string", description: "Optional HTTPS (or localhost HTTP) API base URL." },
        boxd_machine: { type: "string", description: "Optional Boxd machine name/ID when provider=boxd-codex." },
        boxd_session: { type: "string", description: "Optional open Boxd agent session ID when provider=boxd-codex." },
        boxd_harness: {
          type: "string",
          enum: ["codex", "claude-code", "antigravity"],
          description: "Optional Boxd agent harness when provider=boxd-codex (default: codex).",
        },
        response_format: { type: "string", enum: ["markdown", "json"], description: "Output format (default: markdown)." },
      },
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "pointsafe_agent_history",
    description:
      "Inspect persistent SQLite agent memory: stored reports, conversation sessions, messages for a session, or cross-scan history for a credential fingerprint.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        session_id: { type: "string", description: "Optional session ID to fetch conversation history." },
        fingerprint: { type: "string", description: "Optional SHA-256 fingerprint to inspect across all stored reports." },
        response_format: { type: "string", enum: ["markdown", "json"], description: "Output format (default: markdown)." },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "pointsafe_agent_mark_finding",
    description:
      "Persistently update a credential fingerprint's triage status (open, rotating, accepted, or resolved) and optional note in SQLite so future scans and agent turns remember it.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["fingerprint", "status"],
      properties: {
        fingerprint: { type: "string", description: "16-hex SHA-256 credential fingerprint." },
        status: { type: "string", enum: ["open", "rotating", "accepted", "resolved"], description: "Triage status." },
        note: { type: "string", description: "Optional short operator note (e.g. ticket ID)." },
      },
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function requiredString(args: Record<string, unknown>, key: string): string {
  const val = args[key];
  if (typeof val !== "string" || !val.trim()) {
    throw new Error(`Parameter "${key}" must be a non-empty string.`);
  }
  return val.trim();
}

function optionalString(args: Record<string, unknown>, key: string): string | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (typeof val !== "string" || !val.trim()) {
    throw new Error(`Parameter "${key}" must be a non-empty string when provided.`);
  }
  return val.trim();
}

function optionalBool(args: Record<string, unknown>, key: string, fallback = false): boolean {
  const val = args[key];
  if (val === undefined) return fallback;
  if (typeof val !== "boolean") throw new Error(`Parameter "${key}" must be a boolean.`);
  return val;
}

function optionalInt(args: Record<string, unknown>, key: string, min: number, max: number, fallback: number): number {
  const val = args[key];
  if (val === undefined) return fallback;
  if (typeof val !== "number" || !Number.isInteger(val) || val < min || val > max) {
    throw new Error(`Parameter "${key}" must be an integer between ${min} and ${max}.`);
  }
  return val;
}

function optionalResponseFormat(args: Record<string, unknown>): "markdown" | "json" {
  const val = args["response_format"];
  if (val === undefined || val === "markdown") return "markdown";
  if (val === "json") return "json";
  throw new Error('Parameter "response_format" must be "markdown" or "json".');
}

function optionalSeverity(args: Record<string, unknown>, key: string): Severity | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (typeof val !== "string" || !VALID_SEVERITIES.has(val as Severity)) {
    throw new Error(`Parameter "${key}" must be low, medium, high, or critical.`);
  }
  return val as Severity;
}

function rejectUnknownKeys(args: Record<string, unknown>, allowed: readonly string[]): void {
  const set = new Set(allowed);
  for (const key of Object.keys(args)) {
    if (!set.has(key)) {
      throw new Error(`Unknown parameter "${sanitizeInline(key)}".`);
    }
  }
}

function resolveOutputPath(filePath: string, allowedRoot?: string): string {
  const trimmed = filePath.trim();
  if (!trimmed || trimmed.includes("\0")) throw new Error("Invalid report_out path.");
  const abs = allowedRoot && !isAbsolute(trimmed) ? resolve(allowedRoot, trimmed) : resolve(trimmed);
  if (allowedRoot) {
    const realRoot = realpathSync(resolve(allowedRoot));
    const norm = (p: string) => (process.platform === "win32" ? p.toLowerCase() : p);
    const nr = norm(realRoot);
    const rootPrefix = nr.endsWith(sep) ? nr : nr + sep;
    // Walk up to the deepest existing directory so symlinked roots and parent dirs are handled accurately.
    let probe = dirname(abs);
    let verified = false;
    while (true) {
      try {
        const realProbe = realpathSync(probe);
        const np = norm(realProbe);
        if (np !== nr && !np.startsWith(rootPrefix)) {
          throw new Error(`report_out resolves outside the allowed root directory: ${sanitizeInline(filePath)}`);
        }
        verified = true;
        break;
      } catch (err) {
        if (err instanceof Error && err.message.includes("outside the allowed root")) throw err;
        const parent = dirname(probe);
        if (parent === probe) break;
        probe = parent;
      }
    }
    if (!verified) {
      throw new Error(`report_out parent directory could not be verified under allowed root: ${sanitizeInline(filePath)}`);
    }
  }
  return abs;
}

function toolSuccess(text: string, structuredContent: Record<string, unknown>) {
  return {
    content: [{ type: "text", text }],
    structuredContent,
  };
}

function toolError(message: string) {
  return {
    isError: true,
    content: [{ type: "text", text: `Error: ${sanitizeInline(message)}` }],
  };
}

function formatFindingsMarkdown(
  reportPath: string,
  page: {
    total_count: number;
    count: number;
    offset: number;
    has_more: boolean;
    next_offset: number | null;
    items: readonly SecurityFinding[];
  },
): string {
  const lines = [
    `## PointSafe Findings (${page.count} shown of ${page.total_count}, offset=${page.offset})`,
    "",
    `- **Report:** \`${sanitizeInline(reportPath)}\``,
  ];
  if (page.items.length === 0) {
    lines.push("", "_No findings matched your filters._");
    return lines.join("\n");
  }
  lines.push(
    "",
    "| ID | Severity | Rule | Source | Location | Redacted Preview | Fingerprint |",
    "| --- | --- | --- | --- | --- | --- | --- |",
  );
  const cell = (v: unknown) => `\`${sanitizeInline(v).replace(/`/g, "'").replace(/\|/g, "\\|")}\``;
  for (const f of page.items) {
    const loc = f.line !== undefined ? `${f.location}:${f.line}` : f.location;
    lines.push(
      `| ${cell(f.id)} | **${sanitizeInline(f.severity)}** | ${cell(f.ruleId)} | ${cell(f.source)} | ${cell(loc)} | ${cell(f.redactedPreview)} | ${cell(f.fingerprint)} |`,
    );
  }
  if (page.has_more && page.next_offset !== null) {
    lines.push("", `_More results available — call again with \`offset: ${page.next_offset}\`._`);
  }
  return lines.join("\n");
}

async function handleToolCall(
  name: string,
  rawArgs: unknown,
  options: McpServerOptions,
): Promise<ReturnType<typeof toolSuccess> | ReturnType<typeof toolError>> {
  const args = rawArgs === undefined ? {} : rawArgs;
  if (!isRecord(args)) {
    return toolError("Tool arguments must be a JSON object.");
  }

  const createClient = options.createClient ?? (() => connect());
  try {
    if (name === "pointsafe_explain_report") {
      rejectUnknownKeys(args, ["report_path", "response_format", "llm", "provider", "model", "base_url"]);
      const reportPath = requiredString(args, "report_path");
      const fmt = optionalResponseFormat(args);
      const llm = optionalBool(args, "llm", false);
      if (llm && options.allowLlm === false) {
        return toolError("LLM mode is disabled on this MCP server (--disable-llm). Re-run with llm=false for offline triage.");
      }
      const providerRaw = optionalString(args, "provider") ?? "auto";
      if (!VALID_PROVIDERS.has(providerRaw as ExplainProvider)) {
        return toolError('Parameter "provider" must be auto, openai, anthropic, or ollama.');
      }
      const model = optionalString(args, "model");
      const baseUrl = optionalString(args, "base_url");
      const report = loadReportFromFile(reportPath, options.allowedRoot);
      const result = await explainReport(report, {
        llm,
        provider: providerRaw as ExplainProvider,
        ...(model ? { model } : {}),
        ...(baseUrl ? { baseUrl } : {}),
        ...(options.fetchImpl ? { fetchImpl: options.fetchImpl } : {}),
        ...(options.env ? { env: options.env } : {}),
      });
      return toolSuccess(formatExplain(result, fmt), result as unknown as Record<string, unknown>);
    }

    if (name === "pointsafe_list_findings") {
      rejectUnknownKeys(args, ["report_path", "severity", "source", "query", "limit", "offset", "response_format"]);
      const reportPath = requiredString(args, "report_path");
      const severity = optionalSeverity(args, "severity");
      const sourceRaw = optionalString(args, "source");
      if (sourceRaw && !VALID_SOURCES.has(sourceRaw as SecurityFinding["source"])) {
        return toolError('Parameter "source" must be file, proc-environ, proc-cmdline, proc-mem, or artifact.');
      }
      const query = optionalString(args, "query")?.toLowerCase();
      const limit = optionalInt(args, "limit", 1, 100, 20);
      const offset = optionalInt(args, "offset", 0, 100_000, 0);
      const fmt = optionalResponseFormat(args);

      const report = loadReportFromFile(reportPath, options.allowedRoot);
      const filtered = (report.scan?.findings ?? []).filter((f) => {
        if (severity && f.severity !== severity) return false;
        if (sourceRaw && f.source !== sourceRaw) return false;
        if (query) {
          const hay = `${f.id} ${f.ruleId} ${f.title} ${f.source} ${f.location} ${f.fingerprint} ${f.redactedPreview}`.toLowerCase();
          if (!hay.includes(query)) return false;
        }
        return true;
      });
      const items = filtered.slice(offset, offset + limit);
      const nextOffset = offset + items.length < filtered.length ? offset + items.length : null;
      const payload = {
        total_count: filtered.length,
        count: items.length,
        offset,
        has_more: nextOffset !== null,
        next_offset: nextOffset,
        items,
      };
      const text = fmt === "json" ? JSON.stringify(payload, null, 2) : formatFindingsMarkdown(reportPath, payload);
      return toolSuccess(text, payload);
    }

    if (name === "pointsafe_scan_point") {
      rejectUnknownKeys(args, ["point_id", "include_proc_mem", "fail_on", "inspect_network_name", "response_format"]);
      const pointId = requiredString(args, "point_id");
      const includeProcMem = optionalBool(args, "include_proc_mem", false);
      const failOn = optionalSeverity(args, "fail_on");
      const inspectNetworkName = optionalString(args, "inspect_network_name");
      const fmt = optionalResponseFormat(args);

      const client = await createClient();
      try {
        const report = await runPointSafe(client, {
          mode: "scan",
          targetPointId: pointId,
          config: {
            includeProcMem,
            ...(failOn ? { failOn } : {}),
            ...(inspectNetworkName ? { inspectNetworkName } : {}),
          },
        });
        const rendered = formatReport(report, fmt);
        return toolSuccess(rendered, JSON.parse(formatReport(report, "json")) as Record<string, unknown>);
      } finally {
        await client.close();
      }
    }

    if (name === "pointsafe_diff_points") {
      rejectUnknownKeys(args, [
        "baseline_point_id",
        "target_point_id",
        "fail_on_new_port",
        "fail_on_new_suid",
        "inspect_network_name",
        "response_format",
      ]);
      const baselinePointId = requiredString(args, "baseline_point_id");
      const targetPointId = requiredString(args, "target_point_id");
      const failOnNewPort = optionalBool(args, "fail_on_new_port", false);
      const failOnNewSuid = optionalBool(args, "fail_on_new_suid", false);
      const inspectNetworkName = optionalString(args, "inspect_network_name");
      const fmt = optionalResponseFormat(args);

      const client = await createClient();
      try {
        const report = await runPointSafe(client, {
          mode: "diff",
          baselinePointId,
          targetPointId,
          config: {
            failOnNewPort,
            failOnNewSuid,
            ...(inspectNetworkName ? { inspectNetworkName } : {}),
          },
        });
        const rendered = formatReport(report, fmt);
        return toolSuccess(rendered, JSON.parse(formatReport(report, "json")) as Record<string, unknown>);
      } finally {
        await client.close();
      }
    }

    if (name === "pointsafe_inspect_point") {
      rejectUnknownKeys(args, [
        "target_point_id",
        "baseline_point_id",
        "include_proc_mem",
        "fail_on",
        "fail_on_new_port",
        "fail_on_new_suid",
        "inspect_network_name",
        "include_explain",
        "report_out",
        "report_format",
        "response_format",
      ]);
      const targetPointId = requiredString(args, "target_point_id");
      const baselinePointId = optionalString(args, "baseline_point_id");
      const includeProcMem = optionalBool(args, "include_proc_mem", false);
      const failOn = optionalSeverity(args, "fail_on");
      const failOnNewPort = optionalBool(args, "fail_on_new_port", false);
      const failOnNewSuid = optionalBool(args, "fail_on_new_suid", false);
      const inspectNetworkName = optionalString(args, "inspect_network_name");
      const includeExplain = optionalBool(args, "include_explain", true);
      const reportOut = optionalString(args, "report_out");
      const reportFormatRaw = optionalString(args, "report_format") ?? "json";
      if (!VALID_OUTPUT_FORMATS.has(reportFormatRaw as OutputFormat)) {
        return toolError('Parameter "report_format" must be text, json, markdown, html, or sarif.');
      }
      const reportFormat = reportFormatRaw as OutputFormat;
      const fmt = optionalResponseFormat(args);
      const safeOutPath = reportOut ? resolveOutputPath(reportOut, options.allowedRoot) : undefined;

      const client = await createClient();
      try {
        const report = await runPointSafe(client, {
          mode: "inspect",
          targetPointId,
          ...(baselinePointId ? { baselinePointId } : {}),
          config: {
            includeProcMem,
            failOnNewPort,
            failOnNewSuid,
            ...(failOn ? { failOn } : {}),
            ...(inspectNetworkName ? { inspectNetworkName } : {}),
          },
        });
        if (safeOutPath) {
          mkdirSync(dirname(safeOutPath), { recursive: true });
          writeFileSync(safeOutPath, formatReport(report, reportFormat), "utf8");
        }
        const safeReportObj = JSON.parse(formatReport(report, "json")) as Record<string, unknown>;
        const explain = includeExplain ? buildOfflineExplain(report) : undefined;
        const structured: Record<string, unknown> = {
          report: safeReportObj,
          ...(explain ? { explain } : {}),
          ...(safeOutPath ? { report_out: safeOutPath, report_format: reportFormat } : {}),
        };
        const text =
          fmt === "json"
            ? JSON.stringify(structured, null, 2)
            : [
                formatReport(report, "markdown"),
                ...(explain ? ["", formatExplain(explain, "markdown")] : []),
                ...(safeOutPath ? ["", `> Saved ${reportFormat} report to \`${sanitizeInline(safeOutPath)}\`.`] : []),
              ].join("\n");
        return toolSuccess(text, structured);
      } finally {
        await client.close();
      }
    }

    if (name === "pointsafe_agent_ask") {
      rejectUnknownKeys(args, [
        "question",
        "report_path",
        "report_id",
        "session_id",
        "llm",
        "provider",
        "model",
        "base_url",
        "boxd_machine",
        "boxd_session",
        "boxd_harness",
        "response_format",
      ]);
      const question = requiredString(args, "question");
      const reportPath = optionalString(args, "report_path");
      const reportId = optionalString(args, "report_id");
      const sessionId = optionalString(args, "session_id");
      const llm = optionalBool(args, "llm", false);
      if (llm && options.allowLlm === false) {
        return toolError("LLM mode is disabled on this MCP server (--disable-llm). Re-run with llm=false for offline agent answers.");
      }
      const providerRaw = optionalString(args, "provider") ?? "auto";
      if (!VALID_AGENT_PROVIDERS.has(providerRaw as AgentProvider)) {
        return toolError('Parameter "provider" must be auto, openai, anthropic, ollama, or boxd-codex.');
      }
      const model = optionalString(args, "model");
      const baseUrl = optionalString(args, "base_url");
      const boxdMachine = optionalString(args, "boxd_machine");
      const boxdSession = optionalString(args, "boxd_session");
      const boxdHarnessRaw = optionalString(args, "boxd_harness");
      if (boxdHarnessRaw && !VALID_BOXD_HARNESSES.has(boxdHarnessRaw as BoxdHarness)) {
        return toolError('Parameter "boxd_harness" must be codex, claude-code, or antigravity.');
      }
      const fmt = optionalResponseFormat(args);
      const dbPath =
        options.agentDbPath ?? (options.allowedRoot ? join(resolve(options.allowedRoot), ".pointsafe", "agent.db") : DEFAULT_AGENT_DB_PATH);
      const store = new AgentStore(dbPath);
      try {
        const report = reportPath ? loadReportFromFile(reportPath, options.allowedRoot) : undefined;
        const result = await askReportAgent(store, {
          question,
          ...(report ? { report } : {}),
          ...(reportId ? { reportId } : {}),
          ...(sessionId ? { sessionId } : {}),
          llm,
          provider: providerRaw as AgentProvider,
          ...(model ? { model } : {}),
          ...(baseUrl ? { baseUrl } : {}),
          ...(boxdMachine ? { boxdMachine } : {}),
          ...(boxdSession ? { boxdSession } : {}),
          ...(boxdHarnessRaw ? { boxdHarness: boxdHarnessRaw as BoxdHarness } : {}),
          ...(options.fetchImpl ? { fetchImpl: options.fetchImpl } : {}),
          ...(options.env ? { env: options.env } : {}),
        });
        const text =
          fmt === "json"
            ? JSON.stringify(result, null, 2)
            : `${result.answer}\n\n_session=\`${result.sessionId}\` mode=\`${result.mode}\` intent=\`${result.intent}\` turns=${result.turnCount}_`;
        return toolSuccess(text, result as unknown as Record<string, unknown>);
      } finally {
        store.close();
      }
    }

    if (name === "pointsafe_agent_history") {
      rejectUnknownKeys(args, ["session_id", "fingerprint", "response_format"]);
      const sessionId = optionalString(args, "session_id");
      const fingerprint = optionalString(args, "fingerprint");
      const fmt = optionalResponseFormat(args);
      const dbPath =
        options.agentDbPath ?? (options.allowedRoot ? join(resolve(options.allowedRoot), ".pointsafe", "agent.db") : DEFAULT_AGENT_DB_PATH);
      const store = new AgentStore(dbPath);
      try {
        const payload = {
          reports: store.listReports(20),
          sessions: store.listSessions(20),
          statuses: store.listFindingStatuses(),
          ...(sessionId ? { messages: store.getSessionMessages(sessionId, 100) } : {}),
          ...(fingerprint ? { fingerprintHistory: store.findHistoryByFingerprint(fingerprint) } : {}),
        };
        const text =
          fmt === "json"
            ? JSON.stringify(payload, null, 2)
            : `## PointSafe Agent Memory\n\n- **Stored reports:** ${payload.reports.length}\n- **Sessions:** ${payload.sessions.length}\n- **Triage statuses:** ${payload.statuses.length}`;
        return toolSuccess(text, payload);
      } finally {
        store.close();
      }
    }

    if (name === "pointsafe_agent_mark_finding") {
      rejectUnknownKeys(args, ["fingerprint", "status", "note"]);
      const fingerprint = requiredString(args, "fingerprint");
      const statusRaw = requiredString(args, "status");
      if (!VALID_TRIAGE_STATUSES.has(statusRaw as FindingTriageStatus)) {
        return toolError('Parameter "status" must be open, rotating, accepted, or resolved.');
      }
      const note = optionalString(args, "note") ?? "";
      const dbPath =
        options.agentDbPath ?? (options.allowedRoot ? join(resolve(options.allowedRoot), ".pointsafe", "agent.db") : DEFAULT_AGENT_DB_PATH);
      const store = new AgentStore(dbPath);
      try {
        const rec = store.setFindingStatus(fingerprint, statusRaw as FindingTriageStatus, note);
        return toolSuccess(
          `Updated \`${rec.fingerprint}\` -> **${rec.status}**${rec.note ? ` (${rec.note})` : ""}`,
          rec as unknown as Record<string, unknown>,
        );
      } finally {
        store.close();
      }
    }

    return toolError(`Unknown tool "${sanitizeInline(name)}". Call tools/list to inspect available tools.`);
  } catch (err) {
    return toolError(err instanceof Error ? err.message : String(err));
  }
}

/** Handles one parsed JSON-RPC 2.0 request. Returns undefined for notifications. */
export async function handleJsonRpcMessage(
  raw: unknown,
  options: McpServerOptions = {},
): Promise<JsonRpcResponse | undefined> {
  if (!isRecord(raw) || raw["jsonrpc"] !== "2.0" || typeof raw["method"] !== "string") {
    const id = isRecord(raw) && ("id" in raw) ? (raw["id"] as string | number | null) : null;
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request." },
    };
  }

  const hasId = Object.prototype.hasOwnProperty.call(raw, "id");
  const id = hasId ? ((raw["id"] as string | number | null) ?? null) : null;
  const method = raw["method"];
  const params = raw["params"];

  // Notifications carry no `id` and never produce a response.
  if (!hasId) {
    return undefined;
  }

  if (method === "initialize") {
    const requested = isRecord(params) && typeof params["protocolVersion"] === "string" ? params["protocolVersion"] : undefined;
    const protocolVersion =
      requested && (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(requested)
        ? requested
        : SUPPORTED_PROTOCOL_VERSIONS[0];
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: "pointsafe-mcp-server",
          version: TOOL_VERSION,
        },
      },
    };
  }

  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
  }

  if (method === "tools/call") {
    if (!isRecord(params) || typeof params["name"] !== "string" || !params["name"].trim()) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: 'Invalid params: "name" must be a non-empty string.' },
      };
    }
    const result = await handleToolCall(params["name"], params["arguments"], options);
    return { jsonrpc: "2.0", id, result };
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${sanitizeInline(method)}` },
  };
}

/**
 * Runs the newline-delimited JSON-RPC 2.0 MCP stdio server.
 * Writes strictly JSON-RPC responses to `output`; callers should send diagnostics to stderr only.
 */
export async function runMcpStdioServer(
  options: McpServerOptions = {},
  input: Readable = process.stdin,
  output: Writable = process.stdout,
): Promise<void> {
  let buffer = "";
  let chain = Promise.resolve();
  let closed = false;

  const writeResponse = (resp: JsonRpcResponse) => {
    if (!closed) {
      output.write(`${JSON.stringify(resp)}\n`);
    }
  };

  const processLine = async (line: string) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      writeResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: invalid JSON." } });
      return;
    }
    if (Array.isArray(parsed)) {
      if (parsed.length === 0) {
        writeResponse({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid empty batch request." } });
        return;
      }
      const replies: JsonRpcResponse[] = [];
      for (const item of parsed) {
        const resp = await handleJsonRpcMessage(item, options);
        if (resp) replies.push(resp);
      }
      if (replies.length > 0 && !closed) {
        output.write(`${JSON.stringify(replies)}\n`);
      }
      return;
    }
    const resp = await handleJsonRpcMessage(parsed, options);
    if (resp) writeResponse(resp);
  };

  await new Promise<void>((resolveDone) => {
    let discardUntilNewline = false;
    const onData = (chunk: Buffer | string) => {
      let text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
      if (discardUntilNewline) {
        const nlSkip = text.indexOf("\n");
        if (nlSkip < 0) return;
        text = text.slice(nlSkip + 1);
        discardUntilNewline = false;
      }
      buffer += text;
      let nl: number;
      while ((nl = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, nl);
        buffer = buffer.slice(nl + 1);
        if (line.length > MAX_MESSAGE_BYTES) {
          writeResponse({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: `Message exceeds ${MAX_MESSAGE_BYTES} byte limit.` },
          });
          continue;
        }
        chain = chain.then(() => processLine(line)).catch((err) => {
          process.stderr.write(`pointsafe-mcp error: ${sanitizeInline(err instanceof Error ? err.message : String(err))}\n`);
        });
      }
      if (buffer.length > MAX_MESSAGE_BYTES) {
        buffer = "";
        discardUntilNewline = true;
        writeResponse({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: `Message exceeds ${MAX_MESSAGE_BYTES} byte limit.` },
        });
      }
    };

    const finish = () => {
      if (!discardUntilNewline && buffer.trim()) {
        const tail = buffer;
        buffer = "";
        chain = chain.then(() => processLine(tail)).catch(() => {});
      }
      void chain.finally(() => {
        closed = true;
        input.removeListener("data", onData);
        input.removeListener("end", finish);
        input.removeListener("error", finish);
        resolveDone();
      });
    };

    input.on("data", onData);
    input.once("end", finish);
    input.once("error", finish);
  });
}

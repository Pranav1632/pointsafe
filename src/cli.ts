import { mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { connect, type Client } from "virtax";
import { askReportAgent, type AgentProvider } from "./agent/assistant.js";
import { VALID_BOXD_HARNESSES, type BoxdHarness } from "./agent/boxd.js";
import {
  AgentStore,
  DEFAULT_AGENT_DB_PATH,
  VALID_TRIAGE_STATUSES,
  type FindingTriageStatus,
} from "./agent/store.js";
import { collectFromClone } from "./collector/collect.js";
import { DEFAULT_CONFIG, type OutputFormat, type PointSafeConfig, type Severity } from "./config.js";
import { diffPoints } from "./diff/engine.js";
import {
  explainReport,
  formatExplain,
  loadReportFromFile,
  type ExplainFormat,
  type ExplainProvider,
} from "./explain/engine.js";
import { runMcpStdioServer } from "./mcp/server.js";
import { renderHtml } from "./report/html.js";
import { renderJson } from "./report/json.js";
import { renderMarkdown } from "./report/markdown.js";
import { buildReport, type PointSafeReport, type PointTiming } from "./report/model.js";
import { renderSarif } from "./report/sarif.js";
import { renderText } from "./report/text.js";
import { scanPointState } from "./scan/engine.js";
import { sanitizeInline } from "./scan/redact.js";
import { createPerCloneNetwork, removeInspectionNetworkIfEmpty } from "./virtax/network.js";
import { bootAirGappedClone, bootTrustedOfflineInspector, cleanupCloneWithSweep } from "./virtax/runner.js";

export interface RunOptions {
  readonly mode: "diff" | "scan" | "inspect";
  readonly targetPointId: string;
  readonly baselinePointId?: string;
  readonly config?: Partial<PointSafeConfig>;
  readonly signal?: AbortSignal;
}

async function inspectOnePoint(
  client: Client,
  pointId: string,
  role: "baseline" | "target",
  networkName: string,
  config: PointSafeConfig,
  signal?: AbortSignal,
) {
  // Isolate every clone on its own private Virtax network so parallel baseline and target clones
  // can never reach each other even if the target Point contains hostile software.
  const { network, created: createdNet } = await createPerCloneNetwork(client, networkName, role);
  let clone: Awaited<ReturnType<typeof bootAirGappedClone>> | undefined;
  let collectMs = 0;
  try {
    clone = config.offlineDisk
      ? await bootTrustedOfflineInspector(client, pointId, network, {
          label: role,
          inspectorImage: config.inspectorImage,
          ...(signal ? { signal } : {}),
        })
      : await bootAirGappedClone(client, pointId, network, {
          label: role,
          ...(signal ? { signal } : {}),
        });
    const collected = await collectFromClone(client, clone.machine, clone.point.id, config, signal, {
      offlineDisk: Boolean(clone.offlineDisk),
    });
    collectMs = collected.durationMs;
    const timing: PointTiming = {
      pointId: clone.point.id,
      role,
      bootMs: clone.bootDurationMs,
      collectMs,
      airGap: {
        ...clone.airGap,
        ...(collected.state.airGap ?? {}),
      },
      cleanup: config.keep
        ? { machineRemoved: false, disksRemoved: 0, disksLeft: clone.copiedDiskIds }
        : await cleanupCloneWithSweep(client, clone),
    };
    return { collected, timing };
  } catch (err) {
    if (clone && !config.keep) {
      await cleanupCloneWithSweep(client, clone).catch(() => {});
    }
    throw err;
  } finally {
    if (createdNet && !config.keep) {
      await removeInspectionNetworkIfEmpty(client, network);
    }
  }
}

export async function runPointSafe(client: Client, opts: RunOptions): Promise<PointSafeReport> {
  if (opts.signal?.aborted) {
    throw new Error("Inspection aborted before start.");
  }
  if (opts.mode === "diff" && !opts.baselinePointId) {
    throw new Error("Diff mode requires a baseline Point.");
  }
  const config: PointSafeConfig = { ...DEFAULT_CONFIG, ...opts.config };
  const started = performance.now();
  const warnings: string[] = [];

  const internal = new AbortController();
  const onExternalAbort = () => internal.abort(opts.signal?.reason ?? new Error("Inspection aborted."));
  if (opts.signal) {
    if (opts.signal.aborted) internal.abort(opts.signal.reason);
    else opts.signal.addEventListener("abort", onExternalAbort, { once: true });
  }
  const signal = internal.signal;

  try {
    const needBaseline = opts.mode === "diff" || (opts.mode === "inspect" && opts.baselinePointId !== undefined);
    const guarded = async (
      pointId: string,
      role: "baseline" | "target",
    ): Promise<Awaited<ReturnType<typeof inspectOnePoint>>> => {
      try {
        return await inspectOnePoint(client, pointId, role, config.inspectNetworkName, config, signal);
      } catch (err) {
        // Abort the sibling clone so it cleans up immediately instead of lingering.
        internal.abort(err);
        throw err;
      }
    };

    const baselineTask =
      needBaseline && opts.baselinePointId ? guarded(opts.baselinePointId, "baseline") : Promise.resolve(undefined);
    const targetTask = guarded(opts.targetPointId, "target");

    // Wait for BOTH clones to finish and clean up before throwing a failure.
    const settled = await Promise.allSettled([baselineTask, targetTask]);
    const [baselineSettled, targetSettled] = settled;
    if (baselineSettled.status === "rejected") throw baselineSettled.reason;
    if (targetSettled.status === "rejected") throw targetSettled.reason;
    const baselineRes = baselineSettled.value;
    const targetRes = targetSettled.value;

    const timings: PointTiming[] = [];
    if (baselineRes) {
      timings.push(baselineRes.timing);
      warnings.push(...baselineRes.collected.state.warnings);
    }
    timings.push(targetRes.timing);
    warnings.push(...targetRes.collected.state.warnings);

    const scan =
      opts.mode === "scan" || opts.mode === "inspect"
        ? scanPointState(targetRes.collected.state, targetRes.collected.candidates)
        : undefined;

    const diff =
      baselineRes && (opts.mode === "diff" || opts.mode === "inspect")
        ? diffPoints(baselineRes.collected.state, targetRes.collected.state)
        : undefined;

    return buildReport({
      mode: opts.mode,
      targetPointId: targetRes.collected.state.pointId,
      baselinePointId: baselineRes?.collected.state.pointId,
      timings,
      totalWallMs: Math.round(performance.now() - started),
      warnings,
      scan,
      diff,
      failOn: config.failOn,
      failOnNewPort: config.failOnNewPort,
      failOnNewSuid: config.failOnNewSuid,
    });
  } finally {
    if (opts.signal) opts.signal.removeEventListener("abort", onExternalAbort);
  }
}

export function formatReport(report: PointSafeReport, format: OutputFormat): string {
  switch (format) {
    case "json":
      return renderJson(report);
    case "markdown":
      return renderMarkdown(report);
    case "html":
      return renderHtml(report);
    case "sarif":
      return renderSarif(report);
    case "text":
    default:
      return renderText(report);
  }
}

function usage(): string {
  return `PointSafe 0.1.0 — Security & live state inspection for Virtax Points

Usage:
  pointsafe diff <baseline-point> <target-point> [options]
  pointsafe scan <point-id> [options]
  pointsafe inspect <target-point> [--baseline <baseline-point>] [options]
  pointsafe explain <report.json> [--format text|markdown|json] [--llm] [options]
  pointsafe agent ingest <report.json> [--db <path>]
  pointsafe agent ask <question> [--report <report.json|id>] [--session <id>] [--db <path>] [--llm] [--format text|json]
  pointsafe agent history [--session <id>] [--db <path>] [--format text|json]
  pointsafe agent status <fingerprint> <open|rotating|accepted|resolved> [--note <text>] [--db <path>]
  pointsafe mcp [--root <dir>] [--db <path>] [--disable-llm]

Options:
  --format <text|json|markdown|html|sarif>   Output format (default: text)
  --out <path>                               Write report to file instead of stdout
  --fail-on <low|medium|high|critical>       Exit 1 if findings meet threshold
  --fail-on-new-port                         Exit 1 if PointDiff sees new listening port
  --fail-on-new-suid                         Exit 1 if PointDiff sees new SUID/SGID binary
  --include-proc-mem                         Scan bounded live /proc/*/mem regions (heap, stack, anon)
  --offline-disk                             Inspect copied Point disk read-only from a separate clean inspector VM
  --inspector-image <ref>                    Trusted OCI image for --offline-disk (default: docker.io/library/alpine:3.21)
  --network <name>                           Inspection network name (default: pointsafe-airgap)
  --keep                                     Keep temporary clone VM for manual inspection
  --llm                                      (explain/agent) Send redacted report JSON to configured LLM
  --provider <auto|openai|anthropic|ollama|boxd-codex>  (explain/agent) LLM provider (default: auto; ollama/boxd-codex need no API key)
  --model <name>                             (explain/agent) Override LLM model name
  --base-url <url>                           (explain/agent) Override HTTPS (or localhost HTTP) API base URL
  --boxd-machine <name>                      (agent --provider boxd-codex) Boxd machine running authenticated agent
  --boxd-session <id>                        (agent --provider boxd-codex) Optional open Boxd agent session ID
  --boxd-harness <codex|claude-code|antigravity>  (agent --provider boxd-codex) Harness on Boxd machine (default: codex)
  --db <path>                                (agent/mcp) SQLite database path (default: .pointsafe/agent.db)
  --report <path|id>                         (agent) Report JSON file or stored report ID
  --session <id>                             (agent) Persistent conversation session ID
  --note <text>                              (agent status) Optional triage note
  --root <dir>                               (mcp) Restrict report read/write paths to this directory
  --disable-llm                              (mcp) Disallow llm=true calls in explain/agent tools
  --help                                     Show help

Environment:
  VIRTAX_API         Virtax cluster control API URL
  VIRTAX_API_KEY     Virtax API key
  OPENAI_API_KEY     Optional key for \`pointsafe explain --llm\`
  ANTHROPIC_API_KEY  Optional key for \`pointsafe explain --llm\``;
}

export interface ParsedArgs {
  command?: string;
  positionals: string[];
  baseline?: string;
  format: OutputFormat;
  out?: string;
  failOn?: Severity;
  failOnNewPort: boolean;
  failOnNewSuid: boolean;
  includeProcMem: boolean;
  offlineDisk: boolean;
  inspectorImage?: string;
  network?: string;
  keep: boolean;
  llm: boolean;
  provider: AgentProvider;
  model?: string;
  baseUrl?: string;
  boxdMachine?: string;
  boxdSession?: string;
  boxdHarness?: BoxdHarness;
  root?: string;
  dbPath?: string;
  reportRef?: string;
  sessionId?: string;
  note?: string;
  disableLlm: boolean;
  help: boolean;
}

function takeValue(argv: readonly string[], index: number, flag: string): { value: string; next: number } {
  const arg = argv[index]!;
  if (arg.startsWith(`${flag}=`)) {
    const value = arg.slice(flag.length + 1);
    if (!value) throw new Error(`Missing value for ${flag}. Run with --help for usage.`);
    return { value, next: index };
  }
  const value = argv[index + 1];
  if (value === undefined || value === "" || value.startsWith("-")) {
    throw new Error(`Missing value for ${flag}. Run with --help for usage.`);
  }
  return { value, next: index + 1 };
}

export function parseArgs(argv: readonly string[]): ParsedArgs {
  const positionals: string[] = [];
  let command: string | undefined;
  let baseline: string | undefined;
  let format: OutputFormat = "text";
  let out: string | undefined;
  let failOn: Severity | undefined;
  let failOnNewPort = false;
  let failOnNewSuid = false;
  let includeProcMem = false;
  let offlineDisk = false;
  let inspectorImage: string | undefined;
  let network: string | undefined;
  let keep = false;
  let llm = false;
  let provider: AgentProvider = "auto";
  let model: string | undefined;
  let baseUrl: string | undefined;
  let boxdMachine: string | undefined;
  let boxdSession: string | undefined;
  let boxdHarness: BoxdHarness | undefined;
  let root: string | undefined;
  let dbPath: string | undefined;
  let reportRef: string | undefined;
  let sessionId: string | undefined;
  let note: string | undefined;
  let disableLlm = false;
  let help = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--help" || arg === "-h") {
      help = true;
    } else if (arg === "--baseline" || arg.startsWith("--baseline=")) {
      const taken = takeValue(argv, i, "--baseline");
      baseline = taken.value;
      i = taken.next;
    } else if (arg === "--format" || arg.startsWith("--format=")) {
      const taken = takeValue(argv, i, "--format");
      const f = taken.value;
      if (!["text", "json", "markdown", "html", "sarif"].includes(f)) {
        throw new Error(`Unsupported --format "${sanitizeInline(f)}". Use text, json, markdown, html, or sarif.`);
      }
      format = f as OutputFormat;
      i = taken.next;
    } else if (arg === "--out" || arg.startsWith("--out=")) {
      const taken = takeValue(argv, i, "--out");
      out = taken.value;
      i = taken.next;
    } else if (arg === "--fail-on" || arg.startsWith("--fail-on=")) {
      const taken = takeValue(argv, i, "--fail-on");
      const s = taken.value;
      if (!["low", "medium", "high", "critical"].includes(s)) {
        throw new Error(`Invalid --fail-on severity "${sanitizeInline(s)}". Use low, medium, high, or critical.`);
      }
      failOn = s as Severity;
      i = taken.next;
    } else if (arg === "--fail-on-new-port") {
      failOnNewPort = true;
    } else if (arg === "--fail-on-new-suid") {
      failOnNewSuid = true;
    } else if (arg === "--include-proc-mem") {
      includeProcMem = true;
    } else if (arg === "--offline-disk") {
      offlineDisk = true;
    } else if (arg === "--inspector-image" || arg.startsWith("--inspector-image=")) {
      const taken = takeValue(argv, i, "--inspector-image");
      inspectorImage = taken.value;
      i = taken.next;
    } else if (arg === "--network" || arg.startsWith("--network=")) {
      const taken = takeValue(argv, i, "--network");
      network = taken.value;
      i = taken.next;
    } else if (arg === "--keep") {
      keep = true;
    } else if (arg === "--llm") {
      llm = true;
    } else if (arg === "--provider" || arg.startsWith("--provider=")) {
      const taken = takeValue(argv, i, "--provider");
      const p = taken.value;
      if (!["auto", "openai", "anthropic", "ollama", "boxd-codex"].includes(p)) {
        throw new Error(`Invalid --provider "${sanitizeInline(p)}". Use auto, openai, anthropic, ollama, or boxd-codex.`);
      }
      provider = p as AgentProvider;
      i = taken.next;
    } else if (arg === "--boxd-machine" || arg.startsWith("--boxd-machine=")) {
      const taken = takeValue(argv, i, "--boxd-machine");
      boxdMachine = taken.value;
      i = taken.next;
    } else if (arg === "--boxd-session" || arg.startsWith("--boxd-session=")) {
      const taken = takeValue(argv, i, "--boxd-session");
      boxdSession = taken.value;
      i = taken.next;
    } else if (arg === "--boxd-harness" || arg.startsWith("--boxd-harness=")) {
      const taken = takeValue(argv, i, "--boxd-harness");
      const h = taken.value;
      if (!VALID_BOXD_HARNESSES.has(h as BoxdHarness)) {
        throw new Error(`Invalid --boxd-harness "${sanitizeInline(h)}". Use codex, claude-code, or antigravity.`);
      }
      boxdHarness = h as BoxdHarness;
      i = taken.next;
    } else if (arg === "--model" || arg.startsWith("--model=")) {
      const taken = takeValue(argv, i, "--model");
      model = taken.value;
      i = taken.next;
    } else if (arg === "--base-url" || arg.startsWith("--base-url=")) {
      const taken = takeValue(argv, i, "--base-url");
      baseUrl = taken.value;
      i = taken.next;
    } else if (arg === "--root" || arg.startsWith("--root=")) {
      const taken = takeValue(argv, i, "--root");
      root = taken.value;
      i = taken.next;
    } else if (arg === "--db" || arg.startsWith("--db=")) {
      const taken = takeValue(argv, i, "--db");
      dbPath = taken.value;
      i = taken.next;
    } else if (arg === "--report" || arg.startsWith("--report=")) {
      const taken = takeValue(argv, i, "--report");
      reportRef = taken.value;
      i = taken.next;
    } else if (arg === "--session" || arg.startsWith("--session=")) {
      const taken = takeValue(argv, i, "--session");
      sessionId = taken.value;
      i = taken.next;
    } else if (arg === "--note" || arg.startsWith("--note=")) {
      const taken = takeValue(argv, i, "--note");
      note = taken.value;
      i = taken.next;
    } else if (arg === "--disable-llm") {
      disableLlm = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag "${sanitizeInline(arg)}". Run with --help for usage.`);
    } else if (!command) {
      command = arg;
    } else {
      positionals.push(arg);
    }
  }

  return {
    command,
    positionals,
    baseline,
    format,
    out,
    failOn,
    failOnNewPort,
    failOnNewSuid,
    includeProcMem,
    offlineDisk,
    inspectorImage,
    network,
    keep,
    llm,
    provider,
    model,
    baseUrl,
    boxdMachine,
    boxdSession,
    boxdHarness,
    root,
    dbPath,
    reportRef,
    sessionId,
    note,
    disableLlm,
    help,
  };
}

function normalizePathForCompare(p: string): string {
  const normalized = p.replace(/\\/g, "/");
  return process.platform === "win32" ? normalized.toLowerCase() : normalized;
}

/**
 * Robust entrypoint check that works with tsx (`src/cli.ts`), compiled `dist/cli.js`,
 * Windows paths, and `npm link` / pnpm symlinked bin shims. Never matches unrelated scripts
 * merely because they end in `cli.ts`/`cli.js`.
 */
export function isEntrypoint(
  argv1: string | undefined = process.argv[1],
  moduleUrl: string = import.meta.url,
): boolean {
  if (!argv1 || !moduleUrl.startsWith("file:")) return false;
  try {
    const realArgv = realpathSync(argv1);
    const modulePath = realpathSync(fileURLToPath(moduleUrl));
    if (normalizePathForCompare(realArgv) === normalizePathForCompare(modulePath)) return true;
  } catch {
    // Fall through to direct URL comparison when realpath cannot resolve a virtual path.
  }
  try {
    const url = pathToFileURL(argv1).href;
    const norm = (u: string) => (process.platform === "win32" ? u.toLowerCase() : u);
    return norm(url) === norm(moduleUrl);
  } catch {
    return false;
  }
}

export interface Invocation {
  readonly mode: RunOptions["mode"];
  readonly targetPointId: string;
  readonly baselinePointId?: string;
}

export function resolveInvocation(parsed: ParsedArgs): Invocation {
  if (parsed.command === "diff") {
    const baselinePointId = parsed.positionals[0];
    const targetPointId = parsed.positionals[1];
    if (!baselinePointId || !targetPointId || parsed.positionals.length !== 2) {
      throw new Error("Usage: pointsafe diff <baseline-point> <target-point>");
    }
    return { mode: "diff", targetPointId, baselinePointId };
  }
  if (parsed.command === "scan") {
    const targetPointId = parsed.positionals[0];
    if (!targetPointId || parsed.positionals.length !== 1) {
      throw new Error("Usage: pointsafe scan <point-id>");
    }
    return { mode: "scan", targetPointId };
  }
  if (parsed.command === "inspect") {
    const targetPointId = parsed.positionals[0];
    if (!targetPointId || parsed.positionals.length !== 1) {
      throw new Error("Usage: pointsafe inspect <target-point> [--baseline <baseline-point>]");
    }
    return {
      mode: "inspect",
      targetPointId,
      ...(parsed.baseline ? { baselinePointId: parsed.baseline } : {}),
    };
  }
  if (parsed.command === "explain") {
    const reportPath = parsed.positionals[0];
    if (!reportPath || parsed.positionals.length !== 1) {
      throw new Error("Usage: pointsafe explain <report.json> [--format text|markdown|json] [--llm]");
    }
    throw new Error("Use runExplainCommand for explain invocations.");
  }
  throw new Error(`Unknown command "${sanitizeInline(parsed.command ?? "")}". Expected diff, scan, inspect, explain, agent, or mcp.`);
}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.help || !parsed.command) {
    console.log(usage());
    process.exit(parsed.help ? 0 : 2);
    return;
  }

  if (parsed.command === "mcp") {
    if (parsed.positionals.length !== 0) {
      throw new Error("Usage: pointsafe mcp [--root <dir>] [--db <path>] [--disable-llm]");
    }
    process.stderr.write("pointsafe-mcp-server ready on stdio\n");
    await runMcpStdioServer({
      ...(parsed.root ? { allowedRoot: parsed.root } : {}),
      ...(parsed.dbPath ? { agentDbPath: parsed.dbPath } : {}),
      allowLlm: !parsed.disableLlm,
    });
    return;
  }

  if (parsed.command === "agent") {
    const sub = parsed.positionals[0];
    const store = new AgentStore(parsed.dbPath ?? DEFAULT_AGENT_DB_PATH);
    try {
      if (sub === "ingest") {
        const reportPath = parsed.positionals[1];
        if (!reportPath || parsed.positionals.length !== 2) {
          throw new Error("Usage: pointsafe agent ingest <report.json> [--db <path>]");
        }
        const report = loadReportFromFile(reportPath);
        const res = store.ingestReport(report);
        if (parsed.format === "json") {
          console.log(JSON.stringify(res.summary, null, 2));
        } else {
          console.log(`${res.inserted ? "Ingested" : "Already stored"} ${res.summary.id}: ${res.summary.summary}`);
        }
        return;
      }
      if (sub === "status") {
        const fp = parsed.positionals[1];
        const status = parsed.positionals[2] as FindingTriageStatus | undefined;
        if (!fp || !status || !VALID_TRIAGE_STATUSES.has(status) || parsed.positionals.length !== 3) {
          throw new Error("Usage: pointsafe agent status <fingerprint> <open|rotating|accepted|resolved> [--note <text>] [--db <path>]");
        }
        const rec = store.setFindingStatus(fp, status, parsed.note ?? "");
        console.log(
          parsed.format === "json"
            ? JSON.stringify(rec, null, 2)
            : `Updated ${rec.fingerprint} -> ${rec.status}${rec.note ? ` (${rec.note})` : ""}`,
        );
        return;
      }
      if (sub === "history") {
        if (parsed.sessionId) {
          const messages = store.getSessionMessages(parsed.sessionId, 100);
          if (parsed.format === "json") {
            console.log(JSON.stringify({ sessionId: parsed.sessionId, messages }, null, 2));
          } else {
            for (const m of messages) console.log(`[${m.role.toUpperCase()} ${m.createdAt}] ${m.content}\n`);
          }
          return;
        }
        const reports = store.listReports(20);
        const sessions = store.listSessions(20);
        const statuses = store.listFindingStatuses();
        if (parsed.format === "json") {
          console.log(JSON.stringify({ reports, sessions, statuses }, null, 2));
        } else {
          console.log(`Stored reports (${reports.length}):`);
          for (const r of reports) console.log(`  - ${r.id}: ${r.summary}`);
          console.log(`Sessions (${sessions.length}):`);
          for (const s of sessions) console.log(`  - ${s.id}: ${s.title} (updated ${s.updatedAt})`);
          console.log(`Triage statuses (${statuses.length}):`);
          for (const st of statuses) console.log(`  - ${st.fingerprint}: ${st.status}${st.note ? ` (${st.note})` : ""}`);
        }
        return;
      }
      if (sub === "ask") {
        const question = parsed.positionals.slice(1).join(" ").trim();
        if (!question) {
          throw new Error("Usage: pointsafe agent ask <question> [--report <report.json|id>] [--session <id>] [--db <path>] [--llm]");
        }
        let report: PointSafeReport | undefined;
        let reportId: string | undefined;
        if (parsed.reportRef) {
          if (parsed.reportRef.endsWith(".json") || parsed.reportRef.includes("/") || parsed.reportRef.includes("\\")) {
            report = loadReportFromFile(parsed.reportRef);
          } else {
            reportId = parsed.reportRef;
          }
        }
        const ans = await askReportAgent(store, {
          question,
          ...(parsed.sessionId ? { sessionId: parsed.sessionId } : {}),
          ...(report ? { report } : {}),
          ...(reportId ? { reportId } : {}),
          llm: parsed.llm,
          provider: parsed.provider,
          ...(parsed.model ? { model: parsed.model } : {}),
          ...(parsed.baseUrl ? { baseUrl: parsed.baseUrl } : {}),
          ...(parsed.boxdMachine ? { boxdMachine: parsed.boxdMachine } : {}),
          ...(parsed.boxdSession ? { boxdSession: parsed.boxdSession } : {}),
          ...(parsed.boxdHarness ? { boxdHarness: parsed.boxdHarness } : {}),
        });
        console.log(parsed.format === "json" ? JSON.stringify(ans, null, 2) : `${ans.answer}\n\n[session=${ans.sessionId} mode=${ans.mode} intent=${ans.intent} turns=${ans.turnCount}]`);
        return;
      }
      throw new Error("Usage: pointsafe agent <ingest|ask|history|status> [args]");
    } finally {
      store.close();
    }
  }

  if (parsed.command === "explain") {
    const reportPath = parsed.positionals[0];
    if (!reportPath || parsed.positionals.length !== 1) {
      throw new Error("Usage: pointsafe explain <report.json> [--format text|markdown|json] [--llm]");
    }
    if (!["text", "markdown", "json"].includes(parsed.format)) {
      throw new Error(`Unsupported explain --format "${sanitizeInline(parsed.format)}". Use text, markdown, or json.`);
    }
    const controller = new AbortController();
    const onExplainSignal = () => {
      process.exitCode = 130;
      controller.abort(new Error("Interrupted."));
    };
    process.once("SIGINT", onExplainSignal);
    process.once("SIGTERM", onExplainSignal);
    if (parsed.provider === "boxd-codex") {
      throw new Error("Use `pointsafe agent ask --llm --provider boxd-codex --boxd-machine <name>` for Boxd agent triage.");
    }
    try {
      const report = loadReportFromFile(reportPath);
      const explained = await explainReport(report, {
        llm: parsed.llm,
        provider: parsed.provider as ExplainProvider,
        ...(parsed.model ? { model: parsed.model } : {}),
        ...(parsed.baseUrl ? { baseUrl: parsed.baseUrl } : {}),
        signal: controller.signal,
      });
      const rendered = formatExplain(explained, parsed.format as ExplainFormat);
      if (parsed.out) {
        mkdirSync(dirname(parsed.out), { recursive: true });
        writeFileSync(parsed.out, rendered, "utf8");
        console.log(`Wrote ${parsed.format} triage report to ${sanitizeInline(parsed.out)}`);
      } else {
        console.log(rendered);
      }
    } finally {
      process.removeListener("SIGINT", onExplainSignal);
      process.removeListener("SIGTERM", onExplainSignal);
    }
    return;
  }

  const { mode, targetPointId, baselinePointId } = resolveInvocation(parsed);

  const controller = new AbortController();
  let signalCount = 0;
  const onSignal = (signal: NodeJS.Signals) => {
    signalCount++;
    if (signalCount === 1) {
      process.exitCode = 130;
      controller.abort(new Error(`Interrupted by ${signal}; cleaning up ephemeral clones...`));
    } else {
      // Second signal: user insists on immediate exit.
      process.exit(130);
    }
  };
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);

  const client = await connect();
  try {
    const report = await runPointSafe(client, {
      mode,
      targetPointId,
      baselinePointId,
      config: {
        ...(parsed.failOn ? { failOn: parsed.failOn } : {}),
        failOnNewPort: parsed.failOnNewPort,
        failOnNewSuid: parsed.failOnNewSuid,
        includeProcMem: parsed.includeProcMem,
        offlineDisk: parsed.offlineDisk,
        ...(parsed.inspectorImage ? { inspectorImage: parsed.inspectorImage } : {}),
        keep: parsed.keep,
        ...(parsed.network ? { inspectNetworkName: parsed.network } : {}),
      },
      signal: controller.signal,
    });
    const rendered = formatReport(report, parsed.format);
    if (parsed.out) {
      mkdirSync(dirname(parsed.out), { recursive: true });
      writeFileSync(parsed.out, rendered, "utf8");
      console.log(`Wrote ${parsed.format} report to ${sanitizeInline(parsed.out)}`);
    } else {
      console.log(rendered);
    }
    if (!report.policyPassed && !process.exitCode) process.exitCode = 1;
  } finally {
    process.removeListener("SIGINT", onSignal);
    process.removeListener("SIGTERM", onSignal);
    await client.close();
  }
}

if (isEntrypoint()) {
  main().catch((err) => {
    const message = sanitizeInline(err instanceof Error ? err.message : String(err));
    console.error(`pointsafe error: ${message}`);
    if (!process.exitCode) process.exitCode = 1;
  });
}

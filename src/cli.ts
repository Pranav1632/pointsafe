import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { connect, type Client } from "virtax";
import { collectFromClone } from "./collector/collect.js";
import { DEFAULT_CONFIG, type OutputFormat, type PointSafeConfig, type Severity } from "./config.js";
import { diffPoints } from "./diff/engine.js";
import { renderHtml } from "./report/html.js";
import { renderJson } from "./report/json.js";
import { renderMarkdown } from "./report/markdown.js";
import { buildReport, type PointSafeReport, type PointTiming } from "./report/model.js";
import { renderSarif } from "./report/sarif.js";
import { renderText } from "./report/text.js";
import { scanPointState } from "./scan/engine.js";
import { ensureInspectionNetwork, removeInspectionNetworkIfEmpty } from "./virtax/network.js";
import { bootAirGappedClone, cleanupClone } from "./virtax/runner.js";

export interface RunOptions {
  readonly mode: "diff" | "scan" | "inspect";
  readonly targetPointId: string;
  readonly baselinePointId?: string;
  readonly config?: Partial<PointSafeConfig>;
}

async function inspectOnePoint(
  client: Client,
  pointId: string,
  role: "baseline" | "target",
  network: Awaited<ReturnType<typeof ensureInspectionNetwork>>["network"],
  config: PointSafeConfig,
) {
  const clone = await bootAirGappedClone(client, pointId, network, { label: role });
  let collectMs = 0;
  try {
    const collected = await collectFromClone(client, clone.machine, clone.point.id, config);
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
        : await cleanupClone(client, clone.machine, clone.copiedDiskIds),
    };
    return { collected, timing };
  } catch (err) {
    if (!config.keep) {
      await cleanupClone(client, clone.machine, clone.copiedDiskIds);
    }
    throw err;
  }
}

export async function runPointSafe(client: Client, opts: RunOptions): Promise<PointSafeReport> {
  const config: PointSafeConfig = { ...DEFAULT_CONFIG, ...opts.config };
  const started = performance.now();
  const warnings: string[] = [];
  const { network, created: createdNet } = await ensureInspectionNetwork(client, config.inspectNetworkName);

  try {
    const needBaseline = opts.mode === "diff" || (opts.mode === "inspect" && opts.baselinePointId !== undefined);
    const [baselineRes, targetRes] = await Promise.all([
      needBaseline && opts.baselinePointId
        ? inspectOnePoint(client, opts.baselinePointId, "baseline", network, config)
        : Promise.resolve(undefined),
      inspectOnePoint(client, opts.targetPointId, "target", network, config),
    ]);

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
    if (createdNet && !config.keep) {
      await removeInspectionNetworkIfEmpty(client, network);
    }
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

Options:
  --format <text|json|markdown|html|sarif>   Output format (default: text)
  --out <path>                               Write report to file instead of stdout
  --fail-on <low|medium|high|critical>       Exit 1 if findings meet threshold
  --fail-on-new-port                         Exit 1 if PointDiff sees new listening port
  --fail-on-new-suid                         Exit 1 if PointDiff sees new SUID/SGID binary
  --network <name>                           Inspection network name (default: pointsafe-airgap)
  --keep                                     Keep temporary clone VM for manual inspection
  --help                                     Show help

Environment:
  VIRTAX_API       Virtax cluster control API URL
  VIRTAX_API_KEY   Virtax API key`;
}

function parseArgs(argv: readonly string[]): {
  command?: string;
  positionals: string[];
  baseline?: string;
  format: OutputFormat;
  out?: string;
  failOn?: Severity;
  failOnNewPort: boolean;
  failOnNewSuid: boolean;
  network?: string;
  keep: boolean;
  help: boolean;
} {
  const positionals: string[] = [];
  let command: string | undefined;
  let baseline: string | undefined;
  let format: OutputFormat = "text";
  let out: string | undefined;
  let failOn: Severity | undefined;
  let failOnNewPort = false;
  let failOnNewSuid = false;
  let network: string | undefined;
  let keep = false;
  let help = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--help" || arg === "-h") {
      help = true;
    } else if (arg === "--baseline") {
      baseline = argv[++i];
    } else if (arg === "--format") {
      const f = argv[++i] as OutputFormat;
      if (!["text", "json", "markdown", "html", "sarif"].includes(f)) {
        throw new Error(`Unsupported --format "${f}". Use text, json, markdown, html, or sarif.`);
      }
      format = f;
    } else if (arg === "--out") {
      out = argv[++i];
    } else if (arg === "--fail-on") {
      const s = argv[++i] as Severity;
      if (!["low", "medium", "high", "critical"].includes(s)) {
        throw new Error(`Invalid --fail-on severity "${s}". Use low, medium, high, or critical.`);
      }
      failOn = s;
    } else if (arg === "--fail-on-new-port") {
      failOnNewPort = true;
    } else if (arg === "--fail-on-new-suid") {
      failOnNewSuid = true;
    } else if (arg === "--network") {
      network = argv[++i];
    } else if (arg === "--keep") {
      keep = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag "${arg}". Run with --help for usage.`);
    } else if (!command) {
      command = arg;
    } else {
      positionals.push(arg);
    }
  }

  return { command, positionals, baseline, format, out, failOn, failOnNewPort, failOnNewSuid, network, keep, help };
}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.help || !parsed.command) {
    console.log(usage());
    process.exit(parsed.help ? 0 : 2);
  }

  let mode: RunOptions["mode"];
  let targetPointId: string | undefined;
  let baselinePointId: string | undefined;

  if (parsed.command === "diff") {
    mode = "diff";
    baselinePointId = parsed.positionals[0];
    targetPointId = parsed.positionals[1];
    if (!baselinePointId || !targetPointId) {
      throw new Error("Usage: pointsafe diff <baseline-point> <target-point>");
    }
  } else if (parsed.command === "scan") {
    mode = "scan";
    targetPointId = parsed.positionals[0];
    if (!targetPointId) {
      throw new Error("Usage: pointsafe scan <point-id>");
    }
  } else if (parsed.command === "inspect") {
    mode = "inspect";
    targetPointId = parsed.positionals[0];
    baselinePointId = parsed.baseline;
    if (!targetPointId) {
      throw new Error("Usage: pointsafe inspect <target-point> [--baseline <baseline-point>]");
    }
  } else {
    throw new Error(`Unknown command "${parsed.command}". Expected diff, scan, or inspect.`);
  }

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
        keep: parsed.keep,
        ...(parsed.network ? { inspectNetworkName: parsed.network } : {}),
      },
    });
    const rendered = formatReport(report, parsed.format);
    if (parsed.out) {
      mkdirSync(dirname(parsed.out), { recursive: true });
      writeFileSync(parsed.out, rendered, "utf8");
      console.log(`Wrote ${parsed.format} report to ${parsed.out}`);
    } else {
      console.log(rendered);
    }
    if (!report.policyPassed) process.exitCode = 1;
  } finally {
    await client.close();
  }
}

const isEntrypoint = process.argv[1]?.endsWith("cli.ts") || process.argv[1]?.endsWith("cli.js");
if (isEntrypoint) {
  main().catch((err) => {
    console.error(`pointsafe error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}

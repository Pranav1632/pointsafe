import { spawn, type ChildProcess } from "node:child_process";
import { sanitizeBlock, sanitizeInline } from "../scan/redact.js";

export type BoxdHarness = "codex" | "claude-code" | "antigravity";
export const VALID_BOXD_HARNESSES = new Set<BoxdHarness>(["codex", "claude-code", "antigravity"]);

const SAFE_MACHINE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SAFE_SESSION_RE = /^[0-9a-fA-F-]{8,64}$/;
const SAFE_MODEL_RE = /^[A-Za-z0-9._:/-]{1,64}$/;
const MAX_OUTPUT_BYTES = 2 * 1024 * 1024;

export const BOXD_READ_ONLY_INSTRUCTIONS =
  "Read-only PointSafe security triage reply. Do not run shell commands, do not read or modify files, and do not access external URLs. Answer concisely using only the redacted context provided on stdin. Never claim a passing scan guarantees complete security and never ask for raw secrets.";

export type BoxdSpawnFn = (
  command: string,
  args: readonly string[],
  options: { shell: false; stdio: ["pipe", "pipe", "pipe"] },
) => ChildProcess;

export interface BoxdAgentOptions {
  readonly machine: string;
  readonly harness?: BoxdHarness;
  readonly session?: string;
  readonly model?: string;
  readonly prompt: string;
  readonly timeoutMs?: number;
  readonly maxSteps?: number;
  readonly signal?: AbortSignal;
  readonly spawnImpl?: BoxdSpawnFn;
}

export interface BoxdAgentResult {
  readonly harness: BoxdHarness;
  readonly model: string;
  readonly sessionId?: string;
  readonly text: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Validates machine name/ID against flag injection and shell metacharacters. */
export function validateBoxdMachine(raw: string): string {
  const val = raw.trim();
  if (!SAFE_MACHINE_RE.test(val)) {
    throw new Error(`Invalid --boxd-machine "${sanitizeInline(raw)}". Use letters, digits, ".", "_", or "-".`);
  }
  return val;
}

/** Validates an optional existing Boxd agent session ID. */
export function validateBoxdSession(raw: string): string {
  const val = raw.trim();
  if (!SAFE_SESSION_RE.test(val)) {
    throw new Error(`Invalid --boxd-session "${sanitizeInline(raw)}". Expected hex/UUID session ID.`);
  }
  return val;
}

/** Validates an optional model name passed to `boxd agent run --model`. */
export function validateBoxdModel(raw: string): string {
  const val = raw.trim();
  if (!SAFE_MODEL_RE.test(val)) {
    throw new Error(`Invalid --model "${sanitizeInline(raw)}" for boxd-codex.`);
  }
  return val;
}

/** Builds a safe argv array for `boxd agent run` with prompt strictly delivered over stdin (`-`). */
export function buildBoxdRunArgs(options: BoxdAgentOptions): string[] {
  const machine = validateBoxdMachine(options.machine);
  const harness = options.harness ?? "codex";
  if (!VALID_BOXD_HARNESSES.has(harness)) {
    throw new Error(`Invalid --boxd-harness "${sanitizeInline(harness)}". Use codex, claude-code, or antigravity.`);
  }
  const timeoutSec = Math.max(10, Math.min(300, Math.ceil((options.timeoutMs ?? 90_000) / 1000)));
  const maxSteps = Math.max(1, Math.min(5, Math.floor(options.maxSteps ?? 1)));
  const args = [
    "agent",
    "run",
    machine,
    harness,
    "-",
    "--json",
    "--max-steps",
    String(maxSteps),
    "--timeout",
    String(timeoutSec),
    "--instructions",
    BOXD_READ_ONLY_INSTRUCTIONS,
  ];
  if (options.session) args.push("--session", validateBoxdSession(options.session));
  if (options.model) args.push("--model", validateBoxdModel(options.model));
  return args;
}

/** Parses `boxd agent run --json` output across known response shapes and sanitizes the reply text. */
export function parseBoxdJsonOutput(
  stdout: string,
  harness: BoxdHarness,
  requestedModel?: string,
): BoxdAgentResult {
  const trimmed = stdout.trim();
  if (!trimmed) {
    throw new Error("boxd agent returned empty output.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new Error(`boxd agent returned non-JSON output: ${sanitizeInline(trimmed).slice(0, 200)}`);
  }
  if (!isRecord(parsed)) {
    throw new Error("boxd agent JSON response must be an object.");
  }
  const sessionObj = isRecord(parsed["session"]) ? parsed["session"] : undefined;
  const status = typeof parsed["status"] === "string" ? parsed["status"].toLowerCase() : typeof parsed["state"] === "string" ? parsed["state"].toLowerCase() : undefined;
  if (status && ["failed", "error", "interrupted", "cancelled", "canceled"].includes(status)) {
    const errText =
      typeof parsed["error"] === "string" ? parsed["error"] : typeof parsed["message"] === "string" ? parsed["message"] : status;
    throw new Error(`boxd agent turn ended with "${sanitizeInline(status)}": ${sanitizeInline(errText).slice(0, 240)}`);
  }

  const candidateFields = [
    parsed["reply"],
    parsed["text"],
    parsed["output"],
    parsed["message"],
    isRecord(parsed["result"]) ? parsed["result"]["reply"] : undefined,
    isRecord(parsed["result"]) ? parsed["result"]["text"] : undefined,
  ];
  const rawReply = candidateFields.find((v): v is string => typeof v === "string" && v.trim().length > 0);
  if (!rawReply) {
    throw new Error("boxd agent JSON response did not include reply text.");
  }

  const sessionId =
    typeof parsed["session_id"] === "string"
      ? parsed["session_id"]
      : typeof parsed["sessionId"] === "string"
        ? parsed["sessionId"]
        : typeof sessionObj?.["id"] === "string"
          ? sessionObj["id"]
          : undefined;
  const model =
    (typeof parsed["model"] === "string" && parsed["model"].trim()) ||
    (typeof sessionObj?.["model"] === "string" && sessionObj["model"].trim()) ||
    requestedModel?.trim() ||
    `${harness}-default`;

  return {
    harness,
    model: sanitizeInline(model),
    ...(sessionId ? { sessionId: sanitizeInline(sessionId) } : {}),
    text: sanitizeBlock(rawReply).trim(),
  };
}

/**
 * Invokes an existing authenticated Boxd agent (default: `codex`) as an opt-in triage responder.
 * Runs with `shell: false`, strict flag validation, stdin-only redacted prompt, and `--max-steps 1`.
 */
export async function runBoxdAgent(options: BoxdAgentOptions): Promise<BoxdAgentResult> {
  const harness = options.harness ?? "codex";
  const args = buildBoxdRunArgs(options);
  const timeoutMs = Math.max(10_000, Math.min(300_000, options.timeoutMs ?? 90_000));
  const spawnFn: BoxdSpawnFn = options.spawnImpl ?? ((cmd, argv, opts) => spawn(cmd, [...argv], opts));

  return await new Promise<BoxdAgentResult>((resolve, reject) => {
    if (options.signal?.aborted) {
      reject(new Error("boxd agent call aborted before start."));
      return;
    }

    let settled = false;
    let stdout = "";
    let stderr = "";
    const finish = (err?: Error, value?: BoxdAgentResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      options.signal?.removeEventListener("abort", onAbort);
      if (err) reject(err);
      else resolve(value!);
    };

    let child: ChildProcess;
    try {
      child = spawnFn("boxd", args, { shell: false, stdio: ["pipe", "pipe", "pipe"] });
    } catch (err) {
      finish(new Error(`Failed to invoke boxd CLI: ${sanitizeInline(err instanceof Error ? err.message : String(err))}`));
      return;
    }

    const onAbort = () => {
      try {
        child.kill();
      } catch {
        // Ignore kill race.
      }
      finish(new Error("boxd agent call aborted."));
    };
    const timeoutSec = Math.max(10, Math.min(300, Math.ceil(timeoutMs / 1000)));
    const timer = setTimeout(() => {
      try {
        child.kill();
      } catch {
        // Ignore kill race.
      }
      finish(new Error(`boxd agent timed out after ${timeoutSec}s.`));
    }, timeoutSec * 1000 + 5_000);
    options.signal?.addEventListener("abort", onAbort, { once: true });

    child.stdout?.on("data", (chunk: Buffer | string) => {
      if (stdout.length < MAX_OUTPUT_BYTES) stdout += String(chunk);
    });
    child.stderr?.on("data", (chunk: Buffer | string) => {
      if (stderr.length < MAX_OUTPUT_BYTES) stderr += String(chunk);
    });
    child.once("error", (err: Error) => {
      finish(new Error(`boxd CLI error (is boxd installed and signed in?): ${sanitizeInline(err.message)}`));
    });
    child.once("close", (code: number | null) => {
      if (code !== 0) {
        const detail = sanitizeInline(stderr || stdout).slice(0, 240) || `exit ${code}`;
        finish(new Error(`boxd agent failed (exit ${code}): ${detail}`));
        return;
      }
      try {
        finish(undefined, parseBoxdJsonOutput(stdout, harness, options.model));
      } catch (err) {
        finish(err instanceof Error ? err : new Error(String(err)));
      }
    });

    child.stdin?.on("error", () => {
      // Ignore EPIPE when boxd exits before draining stdin; close handler reports the real exit error.
    });
    try {
      child.stdin?.end(sanitizeBlock(options.prompt), "utf8");
    } catch (err) {
      finish(new Error(`Failed sending redacted prompt to boxd stdin: ${sanitizeInline(err instanceof Error ? err.message : String(err))}`));
    }
  });
}

import { sanitizeBlock, sanitizeInline } from "../scan/redact.js";
import type { PointSafeReport } from "./model.js";

/**
 * Defense-in-depth JSON renderer: even if a caller constructs or mutates a report object
 * directly (bypassing scan/diff/model sanitization), no raw secret or control character can
 * be serialized. Multi-line fields such as unified diffs keep their newlines.
 */
function sanitizeForJson(key: string, value: unknown): unknown {
  if (typeof value !== "string") return value;
  if (key === "unifiedDiff" || key === "textPreview") return sanitizeBlock(value);
  return sanitizeInline(value);
}

export function renderJson(report: PointSafeReport): string {
  return JSON.stringify(report, sanitizeForJson, 2);
}

import type { PointSafeReport } from "./model.js";

export function renderJson(report: PointSafeReport): string {
  return JSON.stringify(report, null, 2);
}

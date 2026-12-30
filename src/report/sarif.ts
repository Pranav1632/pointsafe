import type { Severity } from "../config.js";
import type { PointSafeReport } from "./model.js";

function toSarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

/** Emits a SARIF 2.1.0 document compatible with GitHub Code Scanning. */
export function renderSarif(report: PointSafeReport): string {
  const findings = report.scan?.findings ?? [];
  const ruleMap = new Map<string, { id: string; name: string; shortDescription: { text: string } }>();

  const results = findings.map((f) => {
    if (!ruleMap.has(f.ruleId)) {
      ruleMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.title,
        shortDescription: { text: f.description },
      });
    }
    const uri = f.location.replace(/^file:/, "");
    return {
      ruleId: f.ruleId,
      level: toSarifLevel(f.severity),
      message: {
        text: `${f.title} (${f.source}): redacted=${f.redactedPreview} sha256=${f.fingerprint}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            ...(f.line !== undefined ? { region: { startLine: f.line } } : {}),
          },
        },
      ],
      properties: {
        source: f.source,
        severity: f.severity,
        fingerprint: f.fingerprint,
        pointId: report.targetPointId,
      },
    };
  });

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "PointSafe",
            version: report.toolVersion,
            informationUri: "https://virtax.dev",
            rules: [...ruleMap.values()],
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

import type { Severity } from "../config.js";
import { sanitizeInline } from "../scan/redact.js";
import type { PointSafeReport } from "./model.js";

function toSarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

/** Percent-encodes each path segment while preserving `/` as the URI separator. */
function fileUri(path: string): string {
  return path
    .split("/")
    .map((segment) => encodeURIComponent(segment))
    .join("/");
}

/** Emits a SARIF 2.1.0 document compatible with GitHub Code Scanning. */
export function renderSarif(report: PointSafeReport): string {
  const findings = report.scan?.findings ?? [];
  const ruleMap = new Map<
    string,
    {
      id: string;
      name: string;
      shortDescription: { text: string };
      fullDescription: { text: string };
      properties: { severity: Severity };
    }
  >();

  for (const f of findings) {
    const ruleId = sanitizeInline(f.ruleId);
    if (!ruleMap.has(ruleId)) {
      ruleMap.set(ruleId, {
        id: ruleId,
        name: ruleId,
        shortDescription: { text: sanitizeInline(f.title) },
        fullDescription: { text: sanitizeInline(f.description) },
        properties: { severity: f.severity },
      });
    }
  }
  const rules = [...ruleMap.values()];
  const ruleIndex = new Map(rules.map((rule, index) => [rule.id, index]));

  const results = findings.map((f) => {
    const ruleId = sanitizeInline(f.ruleId);
    const source = sanitizeInline(f.source);
    const fingerprint = sanitizeInline(f.fingerprint);
    const location = sanitizeInline(f.location);
    const isFile = (f.source === "file" || f.source === "artifact") && location.startsWith("file:");
    const sarifLocation = isFile
      ? {
          physicalLocation: {
            artifactLocation: { uri: fileUri(location.slice("file:".length)) },
            ...(f.line !== undefined ? { region: { startLine: Math.max(1, f.line) } } : {}),
          },
        }
      : {
          logicalLocations: [
            {
              name: location,
              fullyQualifiedName: location,
              kind: source,
            },
          ],
        };
    return {
      ruleId,
      ruleIndex: ruleIndex.get(ruleId),
      level: toSarifLevel(f.severity),
      message: {
        text: `${sanitizeInline(f.title)} (${source}): redacted=${sanitizeInline(f.redactedPreview)} sha256=${fingerprint}`,
      },
      locations: [sarifLocation],
      partialFingerprints: {
        "pointsafeSha256/v1": fingerprint,
      },
      properties: {
        source,
        severity: f.severity,
        fingerprint,
        location,
        ...(f.line !== undefined ? { line: f.line } : {}),
        pointId: sanitizeInline(report.targetPointId),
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
            rules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

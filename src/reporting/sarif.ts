import { createHash } from "node:crypto";
import type { FileFinding, ScanReport } from "../scanner";
import { TOOL_NAME, TOOL_VERSION } from "../version.js";

/**
 * SARIF 2.1.0 output for GitHub Code Scanning integration.
 *
 * Generation is kept separate from scanning: this module only shapes
 * ScanReport data into the SARIF format. Rules referenced in results are
 * derived from the engine-provided finding ids and the rule descriptions
 * supplied by the caller.
 */

export interface SarifOptions {
  /** id -> description, taken from the rule registry at scan time. */
  ruleDescriptions: Map<string, string>;
}

const SEVERITY_TO_SARIF_LEVEL: Record<string, string> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

export function toSarifLog(
  report: ScanReport,
  options: SarifOptions,
): Record<string, unknown> {
  // One rule entry per finding id, in first-seen order.
  const rulesById = new Map<string, SarifRule>();
  for (const finding of report.findings) {
    if (rulesById.has(finding.id)) continue;
    const description =
      options.ruleDescriptions.get(finding.id) ?? finding.id;
    rulesById.set(finding.id, {
      id: finding.id,
      name: finding.id,
      shortDescription: { text: description },
      fullDescription: { text: description },
      ...(finding.remediation !== undefined
        ? { help: { text: finding.remediation } }
        : {}),
      defaultConfiguration: {
        level: SEVERITY_TO_SARIF_LEVEL[finding.severity] ?? "warning",
      },
      properties: {
        tags: ["security", "soroban", "auditpulse"],
        // GitHub Code Scanning ranks alerts by this 0.0-10.0 score.
        "security-severity": SEVERITY_TO_SCORE[finding.severity] ?? "5.0",
        precision: finding.confidence === "high" ? "high" : "medium",
      },
    });
  }
  const rules = [...rulesById.values()];

  const results = report.findings.map((finding) => ({
    ruleId: finding.id,
    // Stable identity so Code Scanning de-duplicates the same alert
    // across CI runs instead of re-opening it on every upload. The line
    // number is deliberately excluded: moving code up/down a file must
    // not mint a "new" alert. Rule + file + function + message identify
    // the finding; identical findings in one file share a fingerprint,
    // which is the de-duplication Code Scanning wants.
    partialFingerprints: {
      "auditpulse/v1": fingerprint(finding),
    },
    level: SEVERITY_TO_SARIF_LEVEL[finding.severity] ?? "warning",
    message: { text: finding.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: finding.file.replace(/\\/g, "/") },
          region: {
            startLine: finding.location.line,
            ...(finding.location.column !== undefined
              ? { startColumn: finding.location.column }
              : {}),
          },
        },
      },
    ],
    ...(finding.remediation !== undefined
      ? { properties: { remediation: finding.remediation } }
      : {}),
  }));

  return {
    $schema:
      "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        columnKind: "utf16CodeUnits",
        tool: {
          driver: {
            name: TOOL_NAME,
            version: TOOL_VERSION,
            informationUri: "https://github.com/Emmanuel-Ugochukwu1/auditpulse-core",
            rules,
          },
        },
        results,
      },
    ],
  };
}

interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help?: { text: string };
  defaultConfiguration: { level: string };
  properties: {
    tags: string[];
    "security-severity": string;
    precision: string;
  };
}

const SEVERITY_TO_SCORE: Record<string, string> = {
  critical: "9.0",
  high: "7.0",
  medium: "5.0",
  low: "3.0",
};

function fingerprint(finding: FileFinding): string {
  const identity = [
    finding.id,
    finding.file.replace(/\\/g, "/"),
    finding.location.function ?? "",
    finding.message,
  ].join("\n");
  return createHash("sha256").update(identity).digest("hex");
}

export function renderSarif(
  report: ScanReport,
  options: SarifOptions,
): string {
  return `${JSON.stringify(toSarifLog(report, options), null, 2)}\n`;
}

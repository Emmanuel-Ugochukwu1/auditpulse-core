import { createHash } from "crypto";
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

const INFORMATION_URI = "https://github.com/Emmanuel-Ugochukwu1/auditpulse-core";

export interface SarifOptions {
  /** id -> description, taken from the rule registry at scan time. */
  ruleDescriptions: Map<string, string>;
  /** Optional id -> help documentation URI override; defaults to repo README anchors. */
  ruleHelpUris?: Map<string, string>;
  /** Optional id -> SARIF rule tags override. */
  ruleTags?: Map<string, string[]>;
  /** Optional run automationDetails.id override; defaults to "<tool>/<version>". */
  automationId?: string;
}

const SEVERITY_TO_SARIF_LEVEL: Record<string, string> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

const CONFIDENCE_TO_PRECISION: Record<string, string> = {
  high: "high",
  medium: "medium",
  low: "low",
};

const DEFAULT_RULE_TAGS = ["security", "soroban"];

function defaultHelpUri(ruleId: string): string {
  return `${INFORMATION_URI}#${encodeURIComponent(ruleId.toLowerCase())}`;
}

function primaryLocationLineHash(
  uri: string,
  ruleId: string,
  message: string,
): string {
  return createHash("sha256")
    .update(`${uri}\0${ruleId}\0${message}`)
    .digest("hex")
    .slice(0, 16);
}

interface SarifRuleEntry {
  id: string;
  shortDescription: { text: string };
  helpUri: string;
  defaultConfiguration: { level: string };
  properties: {
    tags: string[];
    precision?: string;
  };
}

export function toSarifLog(
  report: ScanReport,
  options: SarifOptions,
): Record<string, unknown> {
  // One rule entry per finding id, in first-seen order.
  const rulesById = new Map<string, SarifRuleEntry>();
  for (const finding of report.findings) {
    if (rulesById.has(finding.id)) continue;
    const precision = finding.confidence
      ? CONFIDENCE_TO_PRECISION[finding.confidence]
      : undefined;
    const tags = options.ruleTags?.get(finding.id) ?? [
      ...DEFAULT_RULE_TAGS,
      finding.id.toLowerCase(),
    ];
    rulesById.set(finding.id, {
      id: finding.id,
      shortDescription: {
        text: options.ruleDescriptions.get(finding.id) ?? finding.id,
      },
      helpUri: options.ruleHelpUris?.get(finding.id) ?? defaultHelpUri(finding.id),
      defaultConfiguration: {
        level: SEVERITY_TO_SARIF_LEVEL[finding.severity] ?? "warning",
      },
      properties: {
        tags,
        ...(precision !== undefined ? { precision } : {}),
      },
    });
  }
  const rules = [...rulesById.values()];

  const results = report.findings.map((finding) => {
    const uri = finding.file.replace(/\\/g, "/");
    const precision = finding.confidence
      ? CONFIDENCE_TO_PRECISION[finding.confidence]
      : undefined;
    const properties: Record<string, string> = {};
    if (finding.remediation !== undefined) {
      properties.remediation = finding.remediation;
    }
    if (precision !== undefined) {
      properties.precision = precision;
    }

    return {
      ruleId: finding.id,
      level: SEVERITY_TO_SARIF_LEVEL[finding.severity] ?? "warning",
      message: { text: finding.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: {
              startLine: finding.location.line,
              ...(finding.location.column !== undefined
                ? { startColumn: finding.location.column }
                : {}),
            },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: primaryLocationLineHash(
          uri,
          finding.id,
          finding.message,
        ),
      },
      ...(Object.keys(properties).length > 0 ? { properties } : {}),
    };
  });

  return {
    $schema:
      "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: TOOL_VERSION,
            informationUri: INFORMATION_URI,
            rules,
          },
        },
        automationDetails: {
          id: options.automationId ?? `${TOOL_NAME}/${TOOL_VERSION}`,
        },
        results,
      },
    ],
  };
}

export function renderSarif(
  report: ScanReport,
  options: SarifOptions,
): string {
  return `${JSON.stringify(toSarifLog(report, options), null, 2)}\n`;
}

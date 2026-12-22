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
 *
 * CI-specific hardening:
 * - artifact URIs are always relative and forward-slashed. The scanner
 *   reports an absolute display path when the target lives outside the
 *   working directory (the common case on a CI runner scanning an absolute
 *   checkout path from another cwd); GitHub Code Scanning cannot resolve
 *   absolute URIs to repository files and the runner path leaks into the
 *   uploaded log, so absolute paths are rebased onto the scan target.
 * - every result carries a stable partialFingerprint so GitHub can track
 *   the same alert across runs instead of closing/reopening it.
 * - rules carry the `security-severity` property GitHub uses to bucket
 *   alerts (critical/high/medium/low) plus a precision hint.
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

/** GitHub Code Scanning buckets alerts by this 0.0-10.0 score. */
const SEVERITY_TO_SECURITY_SEVERITY: Record<string, string> = {
  critical: "9.0",
  high: "7.0",
  medium: "4.0",
  low: "2.0",
};

function toPosix(p: string): string {
  return p.replace(/\\/g, "/");
}

/**
 * Repository-relative artifact URI for a finding file.
 *
 * Relative paths pass through (minus a leading "./"). Absolute paths are
 * rebased: if the scan target is a prefix of the file path, the remainder
 * is used; otherwise the target's path segments are located inside the
 * file path (absolute runner path + relative target); as a last resort
 * only the trailing segments are kept so the URI stays relative.
 */
export function artifactUri(file: string, target: string): string {
  const posixFile = toPosix(file).replace(/^\.\//, "");
  const isAbsolute = posixFile.startsWith("/") || /^[A-Za-z]:\//.test(posixFile);
  if (!isAbsolute) {
    return encodeSegments(posixFile);
  }

  const posixTarget = toPosix(target).replace(/\/$/, "");
  if (posixTarget && posixFile.startsWith(`${posixTarget}/`)) {
    return encodeSegments(posixFile.slice(posixTarget.length + 1));
  }
  if (posixTarget && posixFile === posixTarget) {
    return encodeSegments(posixFile.split("/").pop() ?? posixFile);
  }

  const fileSegments = posixFile.split("/").filter(Boolean);
  const targetSegments = posixTarget
    .split("/")
    .filter((s) => s && s !== "." && s !== "..");
  if (targetSegments.length > 0 && !posixTarget.endsWith(".rs")) {
    const at = indexOfSegments(fileSegments, targetSegments);
    if (at >= 0) {
      return encodeSegments(fileSegments.slice(at).join("/"));
    }
  }

  return encodeSegments(fileSegments.slice(-2).join("/"));
}

function indexOfSegments(haystack: string[], needle: string[]): number {
  for (let i = haystack.length - needle.length; i >= 0; i--) {
    if (needle.every((segment, j) => haystack[i + j] === segment)) {
      return i;
    }
  }
  return -1;
}

function encodeSegments(uri: string): string {
  return uri.split("/").map(encodeURIComponent).join("/");
}

function fingerprint(finding: FileFinding, uri: string): string {
  return createHash("sha256")
    .update(
      [finding.id, uri, String(finding.location.line), finding.message].join(
        "\n",
      ),
    )
    .digest("hex")
    .slice(0, 32);
}

export function toSarifLog(
  report: ScanReport,
  options: SarifOptions,
): Record<string, unknown> {
  // One rule entry per finding id, in first-seen order.
  const rulesById = new Map<string, Record<string, unknown>>();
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
        tags: ["security"],
        "security-severity":
          SEVERITY_TO_SECURITY_SEVERITY[finding.severity] ?? "4.0",
        ...(finding.confidence !== undefined
          ? { precision: finding.confidence }
          : {}),
      },
    });
  }
  const rules = [...rulesById.values()];

  const results = report.findings.map((finding) => {
    const uri = artifactUri(finding.file, report.target);
    const startLine = Math.max(1, Math.floor(finding.location.line) || 1);
    const startColumn =
      finding.location.column !== undefined && finding.location.column >= 1
        ? Math.floor(finding.location.column)
        : undefined;
    return {
      ruleId: finding.id,
      level: SEVERITY_TO_SARIF_LEVEL[finding.severity] ?? "warning",
      message: { text: finding.message },
      partialFingerprints: {
        "auditpulse/v1": fingerprint(finding, uri),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: {
              startLine,
              ...(startColumn !== undefined ? { startColumn } : {}),
            },
          },
        },
      ],
      properties: {
        severity: finding.severity,
        ...(finding.confidence !== undefined
          ? { confidence: finding.confidence }
          : {}),
        ...(finding.location.function !== undefined
          ? { function: finding.location.function }
          : {}),
        ...(finding.remediation !== undefined
          ? { remediation: finding.remediation }
          : {}),
      },
    };
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: TOOL_VERSION,
            informationUri:
              "https://github.com/Emmanuel-Ugochukwu1/auditpulse-core",
            rules,
          },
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

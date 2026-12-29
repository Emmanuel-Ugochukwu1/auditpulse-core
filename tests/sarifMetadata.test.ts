import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { spawnSync } from "child_process";
import { renderSarif, toSarifLog } from "../src/reporting/sarif";
import type { FileFinding, ScanReport } from "../src/scanner";
import { TOOL_NAME, TOOL_VERSION } from "../src/version";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "dist", "cli.js");
const CONTRACT = path.join(ROOT, "contracts", "SarifTtlEdgeVault.rs");

function makeFinding(overrides: Partial<FileFinding> & { file: string }): FileFinding {
  return {
    id: "AP-STORAGE-001",
    message: "Ledger entries accessed here are never bumped via extend_ttl.",
    severity: "high",
    confidence: "medium",
    location: { line: 20, function: "record_session" },
    remediation: "Call extend_ttl on temporary and persistent entries.",
    ...overrides,
  };
}

function makeReport(findings: FileFinding[]): ScanReport {
  return {
    target: "contracts/SarifTtlEdgeVault.rs",
    findings,
    filesScanned: 1,
  };
}

describe("SARIF metadata enrichment", () => {
  const ruleDescriptions = new Map([
    ["AP-STORAGE-001", "Missing extend_ttl on ledger storage access."],
    ["AP-AUTH-001", "Missing require_auth before sensitive operation."],
  ]);

  it("emits helpUri anchors, rule tags, precision, and automationDetails", () => {
    const log = toSarifLog(
      makeReport([
        makeFinding({ file: "contracts/SarifTtlEdgeVault.rs" }),
        makeFinding({
          id: "AP-AUTH-001",
          severity: "critical",
          confidence: "high",
          file: "contracts/SarifTtlEdgeVault.rs",
          message: "Missing require_auth in unsafe_set_marker.",
        }),
      ]),
      { ruleDescriptions },
    ) as any;

    const run = log.runs[0];
    expect(run.automationDetails).toEqual({
      id: `${TOOL_NAME}/${TOOL_VERSION}`,
    });

    const [storageRule, authRule] = run.tool.driver.rules;
    expect(storageRule.helpUri).toBe(
      "https://github.com/Emmanuel-Ugochukwu1/auditpulse-core#ap-storage-001",
    );
    expect(storageRule.properties).toEqual({
      tags: ["security", "soroban", "ap-storage-001"],
      precision: "medium",
    });

    expect(authRule.helpUri).toBe(
      "https://github.com/Emmanuel-Ugochukwu1/auditpulse-core#ap-auth-001",
    );
    expect(authRule.properties).toEqual({
      tags: ["security", "soroban", "ap-auth-001"],
      precision: "high",
    });

    expect(run.results[0].properties.precision).toBe("medium");
    expect(run.results[0].properties.remediation).toContain("extend_ttl");
  });

  it("supports custom helpUri, ruleTags, and automationId overrides", () => {
    const log = toSarifLog(
      makeReport([makeFinding({ file: "contracts/SarifTtlEdgeVault.rs" })]),
      {
        ruleDescriptions,
        ruleHelpUris: new Map([["AP-STORAGE-001", "https://example.org/docs/storage"]]),
        ruleTags: new Map([["AP-STORAGE-001", ["storage", "ttl"]]]),
        automationId: "ci/sarif-check",
      },
    ) as any;

    const run = log.runs[0];
    expect(run.automationDetails).toEqual({ id: "ci/sarif-check" });
    expect(run.tool.driver.rules[0].helpUri).toBe("https://example.org/docs/storage");
    expect(run.tool.driver.rules[0].properties.tags).toEqual(["storage", "ttl"]);
  });

  it("computes deterministic partialFingerprints stable across line shifts", () => {
    const first = JSON.parse(
      renderSarif(
        makeReport([
          makeFinding({
            file: "contracts\\SarifTtlEdgeVault.rs",
            location: { line: 12 },
          }),
        ]),
        { ruleDescriptions },
      ),
    ) as any;

    const shifted = JSON.parse(
      renderSarif(
        makeReport([
          makeFinding({
            file: "contracts/SarifTtlEdgeVault.rs",
            location: { line: 48 },
          }),
        ]),
        { ruleDescriptions },
      ),
    ) as any;

    const fp1 = first.runs[0].results[0].partialFingerprints.primaryLocationLineHash;
    const fp2 = shifted.runs[0].results[0].partialFingerprints.primaryLocationLineHash;

    expect(fp1).toMatch(/^[0-9a-f]{16}$/);
    expect(fp1).toBe(fp2);
  });

  it("produces enriched valid SARIF via CLI for SarifTtlEdgeVault.rs", () => {
    expect(fs.existsSync(CONTRACT)).toBe(true);
    const proc = spawnSync(process.execPath, [CLI, "sarif", CONTRACT], {
      cwd: ROOT,
      encoding: "utf-8",
    });

    expect(proc.status).toBe(1);
    const log = JSON.parse(proc.stdout) as any;
    expect(log.version).toBe("2.1.0");
    expect(log.$schema).toBe("https://json.schemastore.org/sarif-2.1.0.json");
    const run = log.runs[0];
    expect(run.automationDetails.id).toBe(`${TOOL_NAME}/${TOOL_VERSION}`);

    const ruleIds = run.tool.driver.rules.map((r: any) => r.id);
    expect(ruleIds).toContain("AP-STORAGE-001");
    expect(ruleIds).toContain("AP-AUTH-001");
    expect(ruleIds).toContain("AP-ERROR-001");

    for (const rule of run.tool.driver.rules) {
      expect(rule.helpUri).toContain("#");
      expect(Array.isArray(rule.properties.tags)).toBe(true);
    }
    for (const result of run.results) {
      expect(result.partialFingerprints.primaryLocationLineHash).toMatch(
        /^[0-9a-f]{16}$/,
      );
      const uri = result.locations[0].physicalLocation.artifactLocation.uri;
      expect(uri).toBe("contracts/SarifTtlEdgeVault.rs");
    }
  }, 30_000);
});

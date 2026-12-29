import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import { renderSarif } from "../src/reporting/sarif";
import type { FileFinding, ScanReport } from "../src/scanner";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

function finding(overrides: Partial<FileFinding> & { file: string }): FileFinding {
  return {
    id: "AP-STORAGE-001",
    message: "Ledger entries are never bumped via extend_ttl.",
    severity: "high",
    confidence: "medium",
    location: { line: 10, function: "put_temporary" },
    remediation: "Call extend_ttl after writing persistent/temporary storage.",
    ...overrides,
  } as FileFinding;
}

function sarif(findings: FileFinding[]): any {
  const report: ScanReport = { target: "contracts", findings, filesScanned: 1 };
  return JSON.parse(
    renderSarif(report, {
      ruleDescriptions: new Map([
        ["AP-STORAGE-001", "Detects storage access without extend_ttl."],
      ]),
    }),
  );
}

describe("SARIF for CI/CD (issue #1)", () => {
  it("emits stable partialFingerprints that ignore line moves", () => {
    const a = sarif([finding({ file: "contracts/V.rs", location: { line: 10, function: "put_temporary" } })]);
    const moved = sarif([finding({ file: "contracts/V.rs", location: { line: 99, function: "put_temporary" } })]);
    const otherFn = sarif([finding({ file: "contracts/V.rs", location: { line: 10, function: "put_persistent" } })]);

    const fp = (log: any) => log.runs[0].results[0].partialFingerprints["auditpulse/v1"];
    expect(fp(a)).toMatch(/^[0-9a-f]{64}$/);
    expect(fp(moved)).toBe(fp(a)); // same alert across CI runs / line moves
    expect(fp(otherFn)).not.toBe(fp(a));
  });

  it("carries Code Scanning rule metadata: help, tags, security-severity", () => {
    const rule = sarif([finding({ file: "contracts/V.rs" })]).runs[0].tool.driver.rules[0];
    expect(rule.name).toBe("AP-STORAGE-001");
    expect(rule.fullDescription.text).toContain("extend_ttl");
    expect(rule.help.text).toContain("extend_ttl");
    expect(rule.properties.tags).toContain("security");
    expect(Number(rule.properties["security-severity"])).toBeGreaterThan(0);
    expect(Number(rule.properties["security-severity"])).toBeLessThanOrEqual(10);
  });

  it("declares columnKind and keeps results uploadable with zero findings", () => {
    const log = sarif([]);
    expect(log.runs[0].columnKind).toBe("utf16CodeUnits");
    expect(log.runs[0].results).toEqual([]);
    expect(log.runs[0].tool.driver.rules).toEqual([]);
  });

  it("sample contract scans clean; unextended variant yields a SARIF result", () => {
    const code = fs.readFileSync(path.join(ROOT, "contracts/SarifCiVault.rs"), "utf-8");
    const engine = new AuditEngine(createDefaultRegistry());
    expect(engine.run(code).filter((f) => f.id === "AP-STORAGE-001")).toEqual([]);

    const unextended = code.replace(/\.extend_ttl\([^)]*\)/gs, "");
    const findings = engine
      .run(unextended)
      .filter((f) => f.id === "AP-STORAGE-001")
      .map((f) => ({ ...f, file: "contracts/SarifCiVault.rs" })) as FileFinding[];
    expect(findings.length).toBeGreaterThan(0);
    const result = sarif(findings).runs[0].results[0];
    expect(result.ruleId).toBe("AP-STORAGE-001");
    expect(result.partialFingerprints["auditpulse/v1"]).toMatch(/^[0-9a-f]{64}$/);
  });

  it("ships a Code Scanning workflow that uploads SARIF", () => {
    const wf = fs.readFileSync(
      path.join(ROOT, ".github/workflows/auditpulse-sarif.yml"),
      "utf-8",
    );
    expect(wf).toContain("security-events: write");
    expect(wf).toContain("upload-sarif");
    expect(wf).toContain("sarif contracts");
  });
});

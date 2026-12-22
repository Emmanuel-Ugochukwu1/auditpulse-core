import { describe, it, expect } from "vitest";
import { artifactUri, renderSarif } from "../src/reporting/sarif";
import type { FileFinding, ScanReport } from "../src/scanner";

const ruleDescriptions = new Map([
  ["AP-AUTH-001", "Detects authorization-sensitive operations without require_auth."],
]);

function finding(overrides: Partial<FileFinding> & { file: string }): FileFinding {
  return {
    id: "AP-AUTH-001",
    message: "Authorization-sensitive operations are not gated.",
    severity: "critical",
    confidence: "high",
    location: { line: 7, function: "withdraw" },
    remediation: "Add env.require_auth(&account).",
    ...overrides,
  } as FileFinding;
}

function report(findings: FileFinding[], target = "contracts"): ScanReport {
  return { target, findings, filesScanned: 1 };
}

describe("SARIF artifact URIs on CI runners", () => {
  it("rebases absolute paths onto an absolute scan target", () => {
    expect(
      artifactUri(
        "/home/runner/work/repo/contracts/vault.rs",
        "/home/runner/work/repo/contracts",
      ),
    ).toBe("vault.rs");
  });

  it("locates a relative target inside an absolute runner path", () => {
    expect(
      artifactUri("/home/runner/work/repo/contracts/vault.rs", "contracts"),
    ).toBe("contracts/vault.rs");
  });

  it("never emits an absolute URI, even with an unrelated target", () => {
    const uri = artifactUri("C:\\ci\\work\\src\\vault.rs", "contracts");
    expect(uri.startsWith("/")).toBe(false);
    expect(uri).not.toContain("\\");
    expect(uri).not.toContain(":");
  });

  it("keeps relative paths and strips a leading ./", () => {
    expect(artifactUri("./contracts/vault.rs", "contracts")).toBe(
      "contracts/vault.rs",
    );
  });

  it("percent-encodes characters that would break the URI", () => {
    expect(artifactUri("contracts/my vault#1.rs", "contracts")).toBe(
      "contracts/my%20vault%231.rs",
    );
  });
});

describe("SARIF GitHub Code Scanning metadata", () => {
  it("adds security-severity and precision to rules", () => {
    const log = JSON.parse(
      renderSarif(report([finding({ file: "a.rs" })]), { ruleDescriptions }),
    ) as any;
    const rule = log.runs[0].tool.driver.rules[0];
    expect(rule.properties["security-severity"]).toBe("9.0");
    expect(rule.properties.precision).toBe("high");
    expect(rule.properties.tags).toContain("security");
    expect(rule.help.text).toContain("require_auth");
  });

  it("emits stable partialFingerprints that differ per location", () => {
    const findings = [
      finding({ file: "a.rs", location: { line: 7 } }),
      finding({ file: "a.rs", location: { line: 8 } }),
    ];
    const once = JSON.parse(
      renderSarif(report(findings), { ruleDescriptions }),
    ) as any;
    const twice = JSON.parse(
      renderSarif(report(findings), { ruleDescriptions }),
    ) as any;
    const prints = once.runs[0].results.map(
      (r: any) => r.partialFingerprints["auditpulse/v1"],
    );
    expect(prints[0]).toMatch(/^[0-9a-f]{32}$/);
    expect(prints[0]).not.toBe(prints[1]);
    expect(
      twice.runs[0].results.map(
        (r: any) => r.partialFingerprints["auditpulse/v1"],
      ),
    ).toEqual(prints);
  });

  it("clamps invalid regions to SARIF-valid values", () => {
    const log = JSON.parse(
      renderSarif(
        report([finding({ file: "a.rs", location: { line: 0, column: 0 } })]),
        { ruleDescriptions },
      ),
    ) as any;
    const region =
      log.runs[0].results[0].locations[0].physicalLocation.region;
    expect(region.startLine).toBe(1);
    expect(region.startColumn).toBeUndefined();
  });

  it("uploads repo-relative URIs when scanning an absolute CI path", () => {
    const log = JSON.parse(
      renderSarif(
        report(
          [finding({ file: "/home/runner/work/repo/contracts/vault.rs" })],
          "/home/runner/work/repo/contracts",
        ),
        { ruleDescriptions },
      ),
    ) as any;
    const uri =
      log.runs[0].results[0].locations[0].physicalLocation.artifactLocation
        .uri;
    expect(uri).toBe("vault.rs");
  });
});

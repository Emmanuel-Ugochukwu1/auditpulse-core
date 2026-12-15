import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import type { Vulnerability } from "../src/types";

/**
 * TTL-specific fixture coverage (issue #3).
 *
 * AP-STORAGE-001 is a file-level rule: it reports at most one finding per
 * file, on the first storage access, and only when the file never calls one
 * of the documented bump primitives (`extend_ttl`, `extend_ttl_to_threshold`,
 * `get_extended`). These tests pin that contract down for every storage
 * flavour and for the edge cases that make the textual check fragile:
 * bumps that only exist inside comments or string literals must not count.
 */

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const FIXTURES_ROOT = path.join(ROOT, "fixtures");

function scanFile(absPath: string): Vulnerability[] {
  const code = fs.readFileSync(absPath, "utf-8");
  return new AuditEngine(createDefaultRegistry()).run(code);
}

function scanFixture(relPath: string): Vulnerability[] {
  return scanFile(path.join(FIXTURES_ROOT, relPath));
}

function storageFindings(findings: Vulnerability[]): Vulnerability[] {
  return findings.filter((f) => f.id === "AP-STORAGE-001");
}

describe("contracts/TtlEdgeCases.rs (clean sample contract)", () => {
  it("performs storage access in all three namespaces but keeps AP-STORAGE-001 silent", () => {
    const findings = scanFile(path.join(ROOT, "contracts", "TtlEdgeCases.rs"));

    // The file touches instance, persistent and temporary storage...
    const source = fs.readFileSync(
      path.join(ROOT, "contracts", "TtlEdgeCases.rs"),
      "utf-8",
    );
    expect(source).toContain(".instance()");
    expect(source).toContain(".persistent()");
    expect(source).toContain(".temporary()");

    // ...yet every flavour is paired with a recognised bump primitive, so the
    // missing-TTL rule must not fire.
    expect(storageFindings(findings)).toHaveLength(0);
    expect(source).toContain(".extend_ttl(");
    expect(source).toContain(".extend_ttl_to_threshold(");
    expect(source).toContain(".get_extended(");
  });
});

describe("fixtures/edge-cases/ttl_* (missing bumps by storage flavour)", () => {
  it("ttl_persistent_no_bump.rs fires AP-STORAGE-001 exactly once", () => {
    const findings = scanFixture("edge-cases/ttl_persistent_no_bump.rs");
    expect(storageFindings(findings)).toHaveLength(1);
  });

  it("ttl_temporary_no_bump.rs fires AP-STORAGE-001 exactly once", () => {
    const findings = scanFixture("edge-cases/ttl_temporary_no_bump.rs");
    expect(storageFindings(findings)).toHaveLength(1);
  });

  it("ttl_instance_no_bump.rs fires AP-STORAGE-001 exactly once", () => {
    const findings = scanFixture("edge-cases/ttl_instance_no_bump.rs");
    expect(storageFindings(findings)).toHaveLength(1);
  });

  it("points the finding at the first storage access line", () => {
    const rel = "edge-cases/ttl_persistent_no_bump.rs";
    const source = fs.readFileSync(path.join(FIXTURES_ROOT, rel), "utf-8");
    const findings = scanFixture(rel);

    expect(findings).toHaveLength(1);
    const expectedLine =
      source.split("\n").findIndex((line) => /storage\s*\(\s*\)\s*\./.test(line)) + 1;
    expect(findings[0]?.location.line).toBe(expectedLine);
    expect(findings[0]?.severity).toBe("high");
    expect(findings[0]?.confidence).toBe("medium");
  });
});

describe("fixtures/edge-cases/ttl_* (alternate bump primitives stay silent)", () => {
  it("ttl_extend_variants.rs uses extend_ttl_to_threshold and get_extended, so no finding", () => {
    const findings = scanFixture("edge-cases/ttl_extend_variants.rs");
    expect(storageFindings(findings)).toHaveLength(0);
  });
});

describe("fixtures/edge-cases/ttl_* (bumps that are not executable)", () => {
  it("ttl_bump_in_comment.rs still fires because extend_ttl only appears in comments and strings", () => {
    const findings = scanFixture("edge-cases/ttl_bump_in_comment.rs");
    expect(storageFindings(findings)).toHaveLength(1);
  });
});

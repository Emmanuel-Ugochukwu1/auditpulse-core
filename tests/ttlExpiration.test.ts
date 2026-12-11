import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";
import type { Vulnerability } from "../src/types";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

function scanContract(relPath: string): Vulnerability[] {
  const code = fs.readFileSync(path.join(ROOT, relPath), "utf-8");
  return new AuditEngine(createDefaultRegistry()).run(code);
}

const ttlOnly = (findings: Vulnerability[]) =>
  findings.filter((f) => f.id === "AP-STORAGE-001");

describe("AP-STORAGE-001 on contracts/TtlEdgeCases.rs", () => {
  it("reports one file-level finding anchored at the first storage access", () => {
    const findings = ttlOnly(scanContract("contracts/TtlEdgeCases.rs"));

    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("high");
    expect(findings[0]?.confidence).toBe("medium");
    expect(findings[0]?.message).toContain("extend_ttl");
    expect(findings[0]?.remediation).toContain("extend_ttl");
    // First storage access is the persistent write in save_balance; the
    // column is the position of the enclosing `fn` keyword (1-based).
    expect(findings[0]?.location).toEqual({
      line: 26,
      column: 9,
      function: "save_balance",
    });
  });

  it("still reports no TTL bump for temporary and instance access", () => {
    // Same file: the temporary().set and instance().set calls are covered by
    // the single file-level finding, not one finding each.
    const findings = ttlOnly(scanContract("contracts/TtlEdgeCases.rs"));

    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.function).toBe("save_balance");
  });
});

describe("temporary vs persistent TTL edge cases", () => {
  const scan = (lines: string[]) => MissingExtendTtlPlugin.scan(lines.join("\n"));

  it("flags temporary-only access without a TTL bump", () => {
    const findings = scan([
      "fn save_nonce(env: Env) {",
      "  env.storage().temporary().set(&K, &1);",
      "}",
    ]);

    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.line).toBe(2);
  });

  it("flags persistent-only access without a TTL bump", () => {
    const findings = scan([
      "fn save(env: Env) {",
      "  env.storage().persistent().set(&K, &1);",
      "}",
    ]);

    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.line).toBe(2);
  });

  it("does not flag persistent access followed by extend_ttl", () => {
    const findings = scan([
      "fn save(env: Env) {",
      "  env.storage().persistent().set(&K, &1);",
      "  env.storage().persistent().extend_ttl(&K, 100, 200);",
      "}",
    ]);

    expect(findings).toHaveLength(0);
  });

  it("does not flag temporary access followed by extend_ttl", () => {
    const findings = scan([
      "fn save_nonce(env: Env) {",
      "  env.storage().temporary().set(&K, &1);",
      "  env.storage().temporary().extend_ttl(&K, 100, 200);",
      "}",
    ]);

    expect(findings).toHaveLength(0);
  });

  it("does not flag extend_ttl_to_threshold", () => {
    const findings = scan([
      "fn save(env: Env) {",
      "  env.storage().persistent().set(&K, &1);",
      "  env.storage().persistent().extend_ttl_to_threshold(&K, Threshold::Persistent);",
      "}",
    ]);

    expect(findings).toHaveLength(0);
  });

  it("does not flag get_extended", () => {
    const findings = scan([
      "fn load(env: Env) -> u32 {",
      "  env.storage().persistent().get_extended(&K).unwrap_or(0)",
      "}",
    ]);

    expect(findings).toHaveLength(0);
  });

  it("documents file-level behaviour: one bumped entry hides other unbumped ones", () => {
    // Known limitation by design: the rule is file-level, so a single
    // extend_ttl anywhere suppresses the finding for the whole file.
    const findings = scan([
      "fn bumped(env: Env) {",
      "  env.storage().persistent().set(&A, &1);",
      "  env.storage().persistent().extend_ttl(&A, 100, 200);",
      "}",
      "fn unbumped(env: Env) {",
      "  env.storage().temporary().set(&B, &1);",
      "}",
    ]);

    expect(findings).toHaveLength(0);
  });

  it("still flags when the only extend_ttl is commented out", () => {
    const findings = scan([
      "fn save(env: Env) {",
      "  // env.storage().persistent().extend_ttl(&K, 1, 2);",
      "  env.storage().persistent().set(&K, &1);",
      "}",
    ]);

    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.line).toBe(3);
  });
});

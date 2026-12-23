import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";
import { parseRust, extractFunctions } from "../src/parser/rust";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";

const source = readFileSync(
  fileURLToPath(new URL("../contracts/TtlStorageEdges.rs", import.meta.url)),
  "utf8",
);

describe("temporary and persistent storage TTL edges", () => {
  const parsed = parseRust(source);

  it("keeps the sample contract valid Rust syntax with all four cases", () => {
    expect(parsed?.hasError).toBe(false);
    expect(extractFunctions(parsed!.tree).map((fn) => fn.name)).toEqual([
      "save_balance",
      "save_session",
      "save_unextended_session",
      "read_unextended_balance",
    ]);
  });

  it.each(["save_balance", "save_session"])(
    "%s extends the TTL of the storage it touches",
    (name) => {
      const fn = extractFunctions(parsed!.tree).find((item) => item.name === name)!;
      expect(MissingExtendTtlPlugin.scan(fn.body)).toEqual([]);
    },
  );

  it.each(["save_unextended_session", "read_unextended_balance"])(
    "%s reports storage access without a TTL extension",
    (name) => {
      const fn = extractFunctions(parsed!.tree).find((item) => item.name === name)!;
      const findings = MissingExtendTtlPlugin.scan(fn.body);
      expect(findings).toHaveLength(1);
      expect(findings[0]?.id).toBe("AP-STORAGE-001");
      expect(findings[0]?.location.line).toBeGreaterThan(0);
    },
  );

  it("reports both unextended tiers when scanning the complete contract", () => {
    const findings = new AuditEngine(createDefaultRegistry())
      .run(source)
      .filter((finding) => finding.id === "AP-STORAGE-001");

    expect(findings).toHaveLength(2);
    expect(findings.map((finding) => finding.location.function)).toEqual([
      "save_unextended_session",
      "read_unextended_balance",
    ]);
  });

  it("does not let a bump for another key hide an unextended entry", () => {
    const code = `fn save(env: Env) {
      env.storage().persistent().set(&A, &1);
      env.storage().persistent().extend_ttl(&A, 100, 200);
      env.storage().persistent().set(&B, &1);
    }`;
    const findings = MissingExtendTtlPlugin.scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.line).toBe(4);
  });

  it("does not let a persistent bump hide temporary storage", () => {
    const code = `fn save(env: Env) {
      env.storage().persistent().set(&KEY, &1);
      env.storage().persistent().extend_ttl(&KEY, 100, 200);
      env.storage().temporary().set(&KEY, &1);
    }`;
    const findings = MissingExtendTtlPlugin.scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.line).toBe(4);
  });
});

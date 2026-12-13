import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { describe, expect, it } from "vitest";
import { AuditEngine } from "../src/engine.js";
import { createDefaultRegistry } from "../src/registry.js";
import type { Vulnerability } from "../src/types";

/**
 * Edge cases for storage TTL handling (issue #3).
 *
 * The contract under test is contracts/TtlEdgeCases.rs, written so each
 * function isolates one way an entry can be left to expire. The rule is
 * file-level (one finding per file when storage is touched and no extend_ttl
 * appears anywhere), so the assertions pin that boundary.
 */
const CONTRACT = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "contracts",
  "TtlEdgeCases.rs",
);

function scan(source: string): Vulnerability[] {
  return new AuditEngine(createDefaultRegistry()).run(source);
}

const source = fs.readFileSync(CONTRACT, "utf-8");

describe("storage TTL edge cases", () => {
  it("stays quiet for the mixed sample: one bump anywhere clears the file", () => {
    // The rule is file-level, so a contract that mixes "never bumped" and
    // "correctly bumped" functions produces no finding. That is the documented
    // behaviour; the per-function gap is what the finding below pins instead.
    expect(scan(source).filter((f) => f.id === "AP-STORAGE-001")).toHaveLength(0);
  });

  it("flags a contract in which no function bumps, and points at the first storage access", () => {
    const lines = [
      "#[contractimpl]",
      "impl Leaky {",
      "    pub fn a(env: Env) {",
      "        let key = Symbol::new(&env, \"k\");",
      "        env.storage().persistent().set(&key, &1);",
      "    }",
      "    pub fn b(env: Env) {",
      "        env.storage().temporary().set(&Symbol::new(&env, \"j\"), &2);",
      "    }",
      "}",
    ];
    const findings = scan(lines.join(String.fromCharCode(10))).filter((f) => f.id === "AP-STORAGE-001");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("high");
    expect(findings[0]?.location.line).toBe(5);
  });

  it("does not flag a contract that bumps every entry it writes", () => {
    const bumpedOnly = [
      "use soroban_sdk::{contractimpl, Env, Symbol};",
      "#[contractimpl]",
      "impl Bumped {",
      "    pub fn set_and_bump(env: Env, v: i128) {",
      "        let key = Symbol::new(&env, \"k\");",
      "        env.storage().persistent().set(&key, &v);",
      "        env.storage().persistent().extend_ttl(&key, 100, 1000);",
      "    }",
      "}",
      "",
    ].join(String.fromCharCode(10));
    expect(scan(bumpedOnly).filter((f) => f.id === "AP-STORAGE-001")).toHaveLength(0);
  });

  it("accepts extend_ttl_to_threshold and get_extended as bumps", () => {
    const bumps = ["extend_ttl_to_threshold(&key, 100, 1000)", "get_extended(&key)"];
    for (const bump of bumps) {
      const code = [
        "#[contractimpl]",
        "impl Bumped {",
        "    pub fn f(env: Env) {",
        "        let key = Symbol::new(&env, \"k\");",
        "        env.storage().persistent().set(&key, &1);",
        "        env.storage().persistent()." + bump + ";",
        "    }",
        "}",
        "",
      ].join(String.fromCharCode(10));
      expect(scan(code).filter((f) => f.id === "AP-STORAGE-001")).toHaveLength(0);
    }
  });

  it("is not fooled by a bump mentioned only inside a comment", () => {
    const commented = [
      "#[contractimpl]",
      "impl Leaky {",
      "    pub fn f(env: Env) {",
      "        let key = Symbol::new(&env, \"k\");",
      "        // TODO: env.storage().persistent().extend_ttl(&key, 100, 1000)",
      "        env.storage().persistent().set(&key, &1);",
      "    }",
      "}",
      "",
    ].join(String.fromCharCode(10));
    expect(scan(commented).filter((f) => f.id === "AP-STORAGE-001")).toHaveLength(1);
  });

  it("stays silent for a contract that never touches storage", () => {
    const pure = [
      "#[contractimpl]",
      "impl Pure {",
      "    pub fn add(a: i128, b: i128) -> i128 { a + b }",
      "}",
      "",
    ].join(String.fromCharCode(10));
    expect(scan(pure).filter((f) => f.id === "AP-STORAGE-001")).toHaveLength(0);
  });
});

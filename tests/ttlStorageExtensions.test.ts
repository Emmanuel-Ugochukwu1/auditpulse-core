import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";
import { parseRust, extractFunctions } from "../src/parser/rust";

const CONTRACTS_ROOT = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "contracts",
);

function readContract(filename: string): string {
  return fs.readFileSync(path.join(CONTRACTS_ROOT, filename), "utf-8");
}

describe("Temporary vs. persistent storage TTL edge cases (AP-STORAGE-001)", () => {
  describe("contracts/TtlStorageEdgeCases.rs", () => {
    const code = readContract("TtlStorageEdgeCases.rs");

    it("parses cleanly with the Rust AST parser", () => {
      const parsed = parseRust(code);
      if (parsed) {
        expect(parsed.hasError).toBe(false);
        const fns = extractFunctions(parsed.tree);
        expect(fns.map((fn) => fn.name)).toEqual(["cache_quote", "record_stake"]);
      }
    });

    it("flags AP-STORAGE-001 despite commented-out extend_ttl calls", () => {
      const findings = new AuditEngine(createDefaultRegistry()).run(code);
      const storageFindings = findings.filter((f) => f.id === "AP-STORAGE-001");

      expect(storageFindings).toHaveLength(1);
      expect(storageFindings[0]?.severity).toBe("high");
      expect(storageFindings[0]?.confidence).toBe("medium");
      expect(storageFindings[0]?.location.line).toBeGreaterThan(0);
      expect(storageFindings[0]?.location.function).toBe("cache_quote");
      expect(storageFindings[0]?.remediation).toContain("extend_ttl");

      // Auth, arithmetic, and unwrap paths are all safe in this fixture.
      expect(findings.map((f) => f.id)).toEqual(["AP-STORAGE-001"]);
    });
  });

  describe("contracts/TtlStorageManaged.rs", () => {
    const code = readContract("TtlStorageManaged.rs");

    it("parses cleanly and produces zero findings when temporary and persistent TTLs are extended", () => {
      const parsed = parseRust(code);
      if (parsed) {
        expect(parsed.hasError).toBe(false);
        const fns = extractFunctions(parsed.tree);
        expect(fns.map((fn) => fn.name)).toEqual([
          "set_temp_nonce",
          "add_persistent_balance",
        ]);
      }

      const findings = new AuditEngine(createDefaultRegistry()).run(code);
      expect(findings).toEqual([]);
    });
  });

  describe("MissingExtendTtlPlugin edge-case matrix", () => {
    it("flags temporary-only storage writes without extend_ttl", () => {
      const code = `
        pub fn write_temp(env: Env, user: Address, val: u32) {
          user.require_auth();
          env.storage().temporary().set(&user, &val);
        }
      `;
      const findings = MissingExtendTtlPlugin.scan(code);
      expect(findings).toHaveLength(1);
      expect(findings[0]?.id).toBe("AP-STORAGE-001");
    });

    it("flags persistent-only storage writes without extend_ttl", () => {
      const code = `
        pub fn write_persistent(env: Env, user: Address, val: i128) {
          user.require_auth();
          env.storage().persistent().set(&user, &val);
        }
      `;
      const findings = MissingExtendTtlPlugin.scan(code);
      expect(findings).toHaveLength(1);
      expect(findings[0]?.id).toBe("AP-STORAGE-001");
    });

    it("flags multiline chained storage access when extend_ttl is only in comments", () => {
      const code = `
        pub fn read_multiline(env: Env, key: Symbol) -> u32 {
          /* env.storage().temporary().extend_ttl(&key, 10, 50); */
          // env.storage().persistent().extend_ttl_to_threshold(&key, 100);
          env.storage()
            .temporary()
            .get(&key)
            .unwrap_or(0)
        }
      `;
      const findings = MissingExtendTtlPlugin.scan(code);
      expect(findings).toHaveLength(1);
      expect(findings[0]?.id).toBe("AP-STORAGE-001");
    });

    it("does not flag when temporary storage uses extend_ttl", () => {
      const code = `
        pub fn bump_temp(env: Env, key: Symbol, val: u32) {
          env.storage().temporary().set(&key, &val);
          env.storage().temporary().extend_ttl(&key, 50, 200);
        }
      `;
      expect(MissingExtendTtlPlugin.scan(code)).toEqual([]);
    });

    it("does not flag when persistent storage uses extend_ttl_to_threshold or get_extended", () => {
      const withThreshold = `
        pub fn bump_threshold(env: Env, key: Symbol) {
          let _v: Option<i128> = env.storage().persistent().get(&key);
          env.storage().persistent().extend_ttl_to_threshold(&key, 500);
        }
      `;
      const withGetExtended = `
        pub fn read_extended(env: Env, key: Symbol) -> Option<i128> {
          env.storage().persistent().get_extended(&key, 100, 1000)
        }
      `;
      expect(MissingExtendTtlPlugin.scan(withThreshold)).toEqual([]);
      expect(MissingExtendTtlPlugin.scan(withGetExtended)).toEqual([]);
    });
  });
});

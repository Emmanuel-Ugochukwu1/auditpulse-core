import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const EDGE_CASE_CONTRACT_PATH = path.join(ROOT, "contracts", "StorageTtlEdgeCases.rs");
const SAFE_CONTRACT_PATH = path.join(ROOT, "contracts", "SafeStorageTtl.rs");

describe("TTL and storage expiration edge cases (AP-STORAGE-001)", () => {
  describe("sample contracts under contracts/", () => {
    it("StorageTtlEdgeCases.rs flags AP-STORAGE-001 at the first temporary storage access with AST location", () => {
      const code = fs.readFileSync(EDGE_CASE_CONTRACT_PATH, "utf-8");
      const engine = new AuditEngine(createDefaultRegistry());
      const findings = engine.run(code);

      expect(findings.map((f) => f.id)).toEqual(["AP-STORAGE-001"]);
      const finding = findings[0]!;
      expect(finding.severity).toBe("high");
      expect(finding.confidence).toBe("medium");
      expect(finding.location.function).toBe("record_nonce");
      expect(finding.location.line).toBe(32);
      expect(finding.location.column).toBeGreaterThan(0);
      expect(finding.message).toContain("extend_ttl");
      expect(finding.remediation).toContain("extend_ttl");
    });

    it("StorageTtlEdgeCases.rs detects missing TTL via standalone MissingExtendTtlPlugin.scan", () => {
      const code = fs.readFileSync(EDGE_CASE_CONTRACT_PATH, "utf-8");
      const findings = MissingExtendTtlPlugin.scan(code);

      expect(findings).toHaveLength(1);
      expect(findings[0]?.id).toBe("AP-STORAGE-001");
      expect(findings[0]?.location.line).toBe(32);
    });

    it("SafeStorageTtl.rs produces zero findings across all rules", () => {
      const code = fs.readFileSync(SAFE_CONTRACT_PATH, "utf-8");
      const findings = new AuditEngine(createDefaultRegistry()).run(code);

      expect(findings).toEqual([]);
    });
  });

  describe("temporary vs. persistent storage edge cases", () => {
    it("flags temporary storage writes without extend_ttl", () => {
      const code = `
        fn cache_rate(env: Env, key: Symbol, rate: i128) {
          env.storage().temporary().set(&key, &rate);
        }
      `;

      const findings = MissingExtendTtlPlugin.scan(code);
      expect(findings).toHaveLength(1);
      expect(findings[0]?.id).toBe("AP-STORAGE-001");
      expect(findings[0]?.location.line).toBe(3);
    });

    it("flags persistent storage reads without extend_ttl", () => {
      const code = `
        fn read_vault(env: Env, key: Symbol) -> i128 {
          env.storage().persistent().get(&key).unwrap_or(0)
        }
      `;

      const findings = MissingExtendTtlPlugin.scan(code);
      expect(findings).toHaveLength(1);
      expect(findings[0]?.id).toBe("AP-STORAGE-001");
      expect(findings[0]?.location.line).toBe(3);
    });

    it("flags instance storage mutations without extend_ttl", () => {
      const code = `
        fn store_flag(env: Env, key: Symbol, active: bool) {
          env.storage().instance().set(&key, &active);
        }
      `;

      const findings = MissingExtendTtlPlugin.scan(code);
      expect(findings).toHaveLength(1);
      expect(findings[0]?.id).toBe("AP-STORAGE-001");
      expect(findings[0]?.location.line).toBe(3);
    });

    it("reports one file-level finding anchored to the first storage access when both temporary and persistent lack TTL", () => {
      const code = `
        impl MixedStorage {
          fn write_temp(env: Env, key: Symbol, val: i128) {
            env.storage().temporary().set(&key, &val);
          }

          fn write_persistent(env: Env, key: Symbol, val: i128) {
            env.storage().persistent().set(&key, &val);
          }
        }
      `;

      const engine = new AuditEngine(createDefaultRegistry());
      const storageFindings = engine.run(code).filter((f) => f.id === "AP-STORAGE-001");

      expect(storageFindings).toHaveLength(1);
      expect(storageFindings[0]?.location.function).toBe("write_temp");
      expect(storageFindings[0]?.location.line).toBe(4);
    });

    it("accepts temporary storage accompanied by extend_ttl", () => {
      const code = `
        fn cache_rate(env: Env, key: Symbol, rate: i128) {
          env.storage().temporary().set(&key, &rate);
          env.storage().temporary().extend_ttl(&key, 25, 100);
        }
      `;

      expect(MissingExtendTtlPlugin.scan(code)).toEqual([]);
    });

    it("accepts persistent storage accompanied by extend_ttl_to_threshold", () => {
      const code = `
        fn persist_balance(env: Env, key: Symbol, val: i128) {
          env.storage().persistent().set(&key, &val);
          env.storage().persistent().extend_ttl_to_threshold(&key, 500);
        }
      `;

      expect(MissingExtendTtlPlugin.scan(code)).toEqual([]);
    });

    it("accepts storage reads using get_extended helper", () => {
      const code = `
        fn load_entry(env: Env, key: Symbol) -> Option<i128> {
          let store = env.storage().persistent();
          get_extended(&store, &key)
        }
      `;

      expect(MissingExtendTtlPlugin.scan(code)).toEqual([]);
    });

    it("does not allow line or block comments containing extend_ttl to suppress findings", () => {
      const code = `
        fn save(env: Env, key: Symbol, val: i128) {
          // env.storage().temporary().extend_ttl(&key, 10, 20);
          /* env.storage().persistent().extend_ttl_to_threshold(&key, 100); */
          env.storage().temporary().set(&key, &val);
        }
      `;

      const findings = MissingExtendTtlPlugin.scan(code);
      expect(findings).toHaveLength(1);
      expect(findings[0]?.location.line).toBe(5);
    });

    it("handles whitespace variants around storage().temporary()", () => {
      const code = `
        fn spaced(env: Env, key: Symbol, val: i128) {
          env.storage ( ) . temporary().set(&key, &val);
        }
      `;

      const findings = MissingExtendTtlPlugin.scan(code);
      expect(findings).toHaveLength(1);
      expect(findings[0]?.location.line).toBe(3);
    });

    it("satisfies the file-level rule when extend_ttl is present in another function of the same contract", () => {
      const code = `
        impl Vault {
          fn write_temp(env: Env, key: Symbol, val: i128) {
            env.storage().temporary().set(&key, &val);
          }

          fn bump_persistent(env: Env, key: Symbol) {
            env.storage().persistent().extend_ttl(&key, 100, 1000);
          }
        }
      `;

      expect(MissingExtendTtlPlugin.scan(code)).toEqual([]);
    });

    it("falls back to line-only location on malformed Rust syntax", () => {
      const code = "fn broken( {\n  env.storage().temporary().set(&K, &1);\n";
      const findings = MissingExtendTtlPlugin.scan(code);

      expect(findings).toHaveLength(1);
      expect(findings[0]?.location).toEqual({ line: 2 });
    });
  });
});

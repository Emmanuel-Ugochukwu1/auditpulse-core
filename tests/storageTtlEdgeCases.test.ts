import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import { extractRustFunctionsAst } from "../src/parser/rust";

const CONTRACTS_ROOT = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "contracts",
);

function readContract(filename: string): string {
  return fs.readFileSync(path.join(CONTRACTS_ROOT, filename), "utf-8");
}

/** Same engine path as AuditEngine.run, but without other rules. */
function scanWithFunctions(code: string) {
  return MissingExtendTtlPlugin.scanCode(code, extractRustFunctionsAst(code));
}

describe("Storage TTL edge-case contracts (AP-STORAGE-001)", () => {
  it("StorageTtlVulnerable.rs flags exactly the two unextended kinds (persistent + instance) with exact lines and functions", () => {
    const code = readContract("StorageTtlVulnerable.rs");
    const findings = scanWithFunctions(code);

    expect(findings).toHaveLength(2);
    const persistent = findings.find((f) => f.message.includes("Persistent"));
    const instance = findings.find((f) => f.message.includes("Instance"));
    expect(persistent).toBeDefined();
    expect(instance).toBeDefined();
    expect(persistent!.location.line).toBe(32);
    expect(persistent!.location.function).toBe("read_position");
    expect(instance!.location.line).toBe(41);
    expect(instance!.location.function).toBe("label");
    for (const f of findings) {
      expect(f.message).toContain("extend_ttl");
      expect(f.remediation).toContain("extend_ttl");
    }
    // temporary storage is extended, so it must NOT produce a finding.
    expect(findings.some((f) => f.message.includes("Temporary"))).toBe(false);

    const engineFindings = new AuditEngine(createDefaultRegistry()).run(code);
    expect(engineFindings).toHaveLength(2);
    const storage = engineFindings.filter((f) => f.id === "AP-STORAGE-001");
    expect(storage).toHaveLength(2);
    expect(storage.map((f) => f.location.function).sort()).toEqual([
      "label",
      "read_position",
    ]);
  });

  it("StorageTtlExtended.rs produces no AP-STORAGE-001 findings across all kinds", () => {
    const code = readContract("StorageTtlExtended.rs");
    const findings = MissingExtendTtlPlugin.scan(code);

    expect(findings).toHaveLength(0);

    const engineFindings = new AuditEngine(createDefaultRegistry()).run(code);
    expect(engineFindings.filter((f) => f.id === "AP-STORAGE-001")).toHaveLength(0);
  });

  it("temporary-extended does not suppress a persistent finding (and vice versa)", () => {
    const tempExtended = `
      pub fn f(env: Env, key: Symbol) {
        env.storage().temporary().set(&key, &1);
        env.storage().temporary().extend_ttl(&key, 1, 2);
        env.storage().persistent().set(&key, &1);
      }
    `;
    const findings = MissingExtendTtlPlugin.scan(tempExtended);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.message).toContain("Persistent");

    const persistentExtended = `
      pub fn f(env: Env, key: Symbol) {
        env.storage().persistent().set(&key, &1);
        env.storage().persistent().extend_ttl(&key, 1, 2);
        env.storage().temporary().set(&key, &1);
      }
    `;
    const findings2 = MissingExtendTtlPlugin.scan(persistentExtended);
    expect(findings2).toHaveLength(1);
    expect(findings2[0]!.message).toContain("Temporary");
  });

  it("aliased storage handles are tracked per kind", () => {
    const clean = `
      pub fn f(env: Env, key: Symbol) {
        let tmp = env.storage().temporary();
        tmp.set(&key, &1);
        tmp.extend_ttl(&key, 1, 2);
        let perm = env.storage().persistent();
        perm.set(&key, &1);
      }
    `;
    const findings = MissingExtendTtlPlugin.scan(clean);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.message).toContain("Persistent");

    const allExtended = `
      pub fn f(env: Env, key: Symbol) {
        let tmp = env.storage().temporary();
        tmp.set(&key, &1);
        tmp.extend_ttl(&key, 1, 2);
        let perm = env.storage().persistent();
        perm.set(&key, &1);
        perm.extend_ttl(&key, 1, 2);
      }
    `;
    expect(MissingExtendTtlPlugin.scan(allExtended)).toHaveLength(0);
  });

  it("multi-line chains and block-comment line preservation", () => {
    const code = `
      pub fn read_position(env: Env) -> i128 {
        /* persistent().extend_ttl(&key, 100, 200) is intentionally omitted */
        env.storage()
            .persistent()
            .get(&key)
            .unwrap_or(0)
      }
    `;
    const findings = MissingExtendTtlPlugin.scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.message).toContain("Persistent");
    // The finding points at the env.storage() line, not the comment.
    expect(findings[0]!.location.line).toBe(4);
  });

  it("string-literal extend_ttl does not suppress findings", () => {
    const code = `
      pub fn f(env: Env, key: Symbol) {
        let _hint = "env.storage().persistent().extend_ttl(&key, 100, 200)";
        env.storage().temporary().set(&key, &1);
      }
    `;
    const findings = MissingExtendTtlPlugin.scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.message).toContain("Temporary");
  });

  it("get_extended suppresses the finding for its kind", () => {
    const code = `
      pub fn read_persistent(env: Env, key: Symbol) -> Option<i128> {
        env.storage().persistent().get_extended(&key, 100, 200)
      }
    `;
    expect(MissingExtendTtlPlugin.scan(code)).toHaveLength(0);
  });

  it("unattributed extend_ttl_to_threshold falls back to whole-file silence", () => {
    const code = `
      pub fn touch_persistent(env: Env, key: Symbol) {
        let _v: Option<i128> = env.storage().persistent().get(&key);
        extend_ttl_to_threshold(&env, &key, 500);
      }
    `;
    expect(MissingExtendTtlPlugin.scan(code)).toHaveLength(0);
  });

  it("extend_ttl_to_threshold as an in-file helper extends only its own kind", () => {
    const code = `
      pub fn f(env: Env, key: Symbol) {
        env.storage().temporary().set(&key, &1);
      }
      pub fn extend_persistent(env: Env, key: Symbol) {
        env.storage().persistent().set(&key, &1);
        extend_ttl_to_threshold(&env, &key);
      }
      fn extend_ttl_to_threshold(env: &Env, key: &Symbol) {
        env.storage().persistent().extend_ttl(key, 1, 2);
      }
    `;
    const findings = MissingExtendTtlPlugin.scan(code);
    // temporary is unextended; persistent is extended via the helper.
    expect(findings).toHaveLength(1);
    expect(findings[0]!.message).toContain("Temporary");
  });

  it("sorts findings by ascending line number", () => {
    const code = `
      pub fn a(env: Env, key: Symbol) {
        env.storage().instance().set(&key, &1);
      }
      pub fn b(env: Env, key: Symbol) {
        env.storage().persistent().set(&key, &1);
      }
    `;
    const findings = MissingExtendTtlPlugin.scan(code);
    expect(findings).toHaveLength(2);
    expect(findings[0]!.location.line).toBeLessThan(findings[1]!.location.line);
  });

  it("detects temporary storage access without extend_ttl", () => {
    const code = `
      pub fn write_temp(env: Env, key: Symbol, val: u32) {
        env.storage().temporary().set(&key, &val);
      }
    `;
    const findings = MissingExtendTtlPlugin.scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.id).toBe("AP-STORAGE-001");
  });

  it("ignores persistent storage when extend_ttl_to_threshold is chained", () => {
    const code = `
      pub fn save(env: Env, key: Symbol) {
        env.storage().persistent().set(&key, &value);
        env.storage().persistent().extend_ttl_to_threshold(&key, Threshold::Persistent);
      }
    `;
    expect(MissingExtendTtlPlugin.scan(code)).toHaveLength(0);
  });
});

import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";

const CONTRACTS_ROOT = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "contracts",
);

function scanContract(filename: string) {
  const code = fs.readFileSync(path.join(CONTRACTS_ROOT, filename), "utf-8");
  return new AuditEngine(createDefaultRegistry()).run(code);
}

describe("MissingExtendTtlPlugin (AP-STORAGE-001) Edge Cases", () => {
  const plugin = MissingExtendTtlPlugin;

  it("does not flag temporary storage paired with extend_ttl", () => {
    const code = `
      pub fn refresh_temporary(env: Env, key: Symbol) {
        let val: u32 = env.storage().temporary().get(&key).unwrap_or(0);
        env.storage().temporary().set(&key, &(val + 1));
        env.storage().temporary().extend_ttl(&key, 100, 200);
      }
    `;
    expect(plugin.scan(code)).toHaveLength(0);
  });

  it("does not flag persistent storage paired with extend_ttl_to_threshold", () => {
    const code = `
      pub fn refresh_persistent(env: Env, key: Symbol) {
        let val: u32 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().set(&key, &(val + 1));
        env.storage().persistent().extend_ttl_to_threshold(&key, 100);
      }
    `;
    expect(plugin.scan(code)).toHaveLength(0);
  });

  it("does not flag temporary storage read via get_extended", () => {
    const code = `
      pub fn read_extended(env: Env, key: Symbol) -> u32 {
        env.storage().temporary().get_extended(&key).unwrap_or(0)
      }
    `;
    expect(plugin.scan(code)).toHaveLength(0);
  });

  it("flags stale temporary storage access", () => {
    const code = `
      pub fn stale_temporary(env: Env, key: Symbol) {
        let val: u32 = env.storage().temporary().get(&key).unwrap_or(0);
        env.storage().temporary().set(&key, &(val + 1));
      }
    `;
    const findings = plugin.scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
    expect(findings[0]?.severity).toBe("high");
  });

  it("flags stale persistent storage access", () => {
    const code = `
      pub fn stale_persistent(env: Env, key: Symbol) {
        let val: u32 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().set(&key, &(val + 1));
      }
    `;
    const findings = plugin.scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
    expect(findings[0]?.severity).toBe("high");
  });

  it("flags storage access when extend_ttl appears only in a line comment", () => {
    const code = `
      pub fn stale_with_line_comment(env: Env, key: Symbol) {
        // env.storage().temporary().extend_ttl(&key, 100, 200);
        let val: u32 = env.storage().temporary().get(&key).unwrap_or(0);
        env.storage().temporary().set(&key, &(val + 1));
      }
    `;
    const findings = plugin.scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
  });

  it("flags storage access when extend_ttl appears only in a block comment", () => {
    const code = `
      pub fn stale_with_block_comment(env: Env, key: Symbol) {
        /* env.storage().persistent().extend_ttl_to_threshold(&key, 100); */
        let val: u32 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().set(&key, &(val + 1));
      }
    `;
    const findings = plugin.scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
  });
});

describe("Isolated TTL Contract Fixtures", () => {
  it("contracts/TtlManagedSafe.rs scans with zero findings", () => {
    expect(scanContract("TtlManagedSafe.rs")).toEqual([]);
  });

  it("contracts/TtlExpiredVulnerable.rs triggers AP-STORAGE-001", () => {
    const findings = scanContract("TtlExpiredVulnerable.rs");
    const ttlFindings = findings.filter((f) => f.id === "AP-STORAGE-001");
    expect(ttlFindings).toHaveLength(1);
    expect(ttlFindings[0]?.severity).toBe("high");
    expect(ttlFindings[0]?.location.function).toBe("stale_temporary");
  });
});

import { describe, it, expect } from "vitest";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";

describe("MissingExtendTtlPlugin (AP-STORAGE-001) Edge Cases", () => {
  const plugin = MissingExtendTtlPlugin;

  it("should not flag functions that correctly extend TTL", () => {
    const code = `
      pub fn refresh_temporary(env: Env, key: Symbol) {
          let val: u32 = env.storage().temporary().get(&key).unwrap_or(0);
          env.storage().temporary().extend_ttl(&key, 100, 200);
      }
    `;
    const findings = plugin.scan(code);
    expect(findings.length).toBe(0);
  });

  it("should not flag functions that use extend_ttl_to_threshold", () => {
    const code = `
      pub fn refresh_persistent(env: Env, key: Symbol) {
          let val: u32 = env.storage().persistent().get(&key).unwrap_or(0);
          env.storage().persistent().extend_ttl_to_threshold(&key, 100);
      }
    `;
    const findings = plugin.scan(code);
    expect(findings.length).toBe(0);
  });

  it("should flag stale temporary storage access", () => {
    const code = `
      pub fn stale_temporary(env: Env, key: Symbol) {
          let val: u32 = env.storage().temporary().get(&key).unwrap_or(0);
          env.storage().temporary().set(&key, &(val + 1));
      }
    `;
    const findings = plugin.scan(code);
    expect(findings.length).toBe(1);
    expect(findings[0].id).toBe("AP-STORAGE-001");
    expect(findings[0].severity).toBe("high");
  });

  it("should flag stale persistent storage access", () => {
    const code = `
      pub fn stale_persistent(env: Env, key: Symbol) {
          let val: u32 = env.storage().persistent().get(&key).unwrap_or(0);
          env.storage().persistent().set(&key, &(val + 1));
      }
    `;
    const findings = plugin.scan(code);
    expect(findings.length).toBe(1);
    expect(findings[0].id).toBe("AP-STORAGE-001");
  });

  it("should flag storage access even if extension is commented out", () => {
    const code = `
      pub fn stale_with_commented_extension(env: Env, key: Symbol) {
          // env.storage().temporary().extend_ttl(&key, 100, 200);
          let val: u32 = env.storage().temporary().get(&key).unwrap_or(0);
          env.storage().temporary().set(&key, &(val + 1));
      }
    `;
    const findings = plugin.scan(code);
    expect(findings.length).toBe(1);
    expect(findings[0].id).toBe("AP-STORAGE-001");
  });

  it("should not flag a file if at least one extension is present (file-level rule)", () => {
    const code = `
      pub fn good(env: Env) {
          env.storage().temporary().extend_ttl(&Symbol::new(&env, "k"), 100, 200);
      }
      pub fn bad(env: Env) {
          env.storage().temporary().get(&Symbol::new(&env, "k"));
      }
    `;
    const findings = plugin.scan(code);
    expect(findings.length).toBe(0);
  });
});
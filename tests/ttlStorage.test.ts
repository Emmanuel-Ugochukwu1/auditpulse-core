import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

describe("AP-STORAGE-001 temporary vs. persistent TTL expiration edge cases", () => {
  it("flags temporary storage writes that lack extend_ttl", () => {
    const code = `
      fn put_temp(env: Env, user: Address, nonce: u64) {
        env.require_auth(&user);
        env.storage().temporary().set(&user, &nonce);
      }
    `;
    const findings = MissingExtendTtlPlugin.scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
  });

  it("ignores commented-out extend_ttl calls when storage is unbumped", () => {
    const code = `
      fn put_temp(env: Env, user: Address, nonce: u64) {
        env.require_auth(&user);
        env.storage().temporary().set(&user, &nonce);
        // env.storage().temporary().extend_ttl(&user, 50, 100);
      }
    `;
    expect(MissingExtendTtlPlugin.scan(code)).toHaveLength(1);
  });

  it("stays silent when temporary storage uses extend_ttl", () => {
    const code = `
      fn put_temp(env: Env, user: Address, nonce: u64) {
        env.require_auth(&user);
        env.storage().temporary().set(&user, &nonce);
        env.storage().temporary().extend_ttl(&user, 50, 100);
      }
    `;
    expect(MissingExtendTtlPlugin.scan(code)).toEqual([]);
  });

  it("stays silent when persistent storage uses get_extended", () => {
    const code = `
      fn read_pers(env: Env, user: Address) -> i128 {
        env.storage().persistent().get_extended(&user, 100, 200).unwrap_or(0)
      }
    `;
    expect(MissingExtendTtlPlugin.scan(code)).toEqual([]);
  });

  it("scans fixtures edge-cases ttl_storage_expirations.rs and reports AP-STORAGE-001", () => {
    const code = fs.readFileSync(
      path.join(ROOT, "fixtures", "edge-cases", "ttl_storage_expirations.rs"),
      "utf-8",
    );
    const findings = new AuditEngine(createDefaultRegistry()).run(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
    expect(findings[0]?.location.line).toBeGreaterThan(0);
    if (findings[0]?.location.function !== undefined) {
      expect(findings[0].location.function).toBe("set_temp_nonce");
    }
  });

  it("scans fixtures safe ttl_storage_extended.rs cleanly with zero findings", () => {
    const code = fs.readFileSync(
      path.join(ROOT, "fixtures", "safe", "ttl_storage_extended.rs"),
      "utf-8",
    );
    expect(new AuditEngine(createDefaultRegistry()).run(code)).toEqual([]);
  });

  it("scans contracts TtlEdgeCases.rs and flags AP-STORAGE-001", () => {
    const code = fs.readFileSync(
      path.join(ROOT, "contracts", "TtlEdgeCases.rs"),
      "utf-8",
    );
    const findings = new AuditEngine(createDefaultRegistry()).run(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
  });
});

import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import { MissingExtendTtlPlugin } from "../src/plugins/missingExtendTtl";

const CONTRACT_PATH = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "contracts",
  "TtlEdgeCases.rs",
);

function scanStorage(code: string) {
  return new AuditEngine(createDefaultRegistry())
    .run(code)
    .filter((f) => f.id === "AP-STORAGE-001");
}

describe("contracts/TtlEdgeCases.rs (AP-STORAGE-001)", () => {
  it("flags TtlEdgeCases.rs despite commented-out extend_ttl calls", () => {
    const code = fs.readFileSync(CONTRACT_PATH, "utf-8");
    const findings = scanStorage(code);

    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("high");
    expect(findings[0]?.confidence).toBe("medium");
    expect(findings[0]?.location.function).toBe("set_session");
  });

  it("flags temporary-only storage when extend_ttl is missing", () => {
    const code = `
      pub fn cache_nonce(env: Env, key: Symbol, nonce: u64) {
        env.storage().temporary().set(&key, &nonce);
      }
    `;
    const findings = new MissingExtendTtlPlugin().scan(code);

    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
  });

  it("flags persistent-only storage when extend_ttl is only in a comment", () => {
    const code = `
      pub fn save_balance(env: Env, key: Symbol, amount: i128) {
        env.storage().persistent().set(&key, &amount);
        // env.storage().persistent().extend_ttl(&key, 100, 1000);
      }
    `;
    const findings = new MissingExtendTtlPlugin().scan(code);

    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
  });

  it("does not flag when extend_ttl_to_threshold is used", () => {
    const code = `
      pub fn touch_persistent(env: Env, key: Symbol) {
        env.storage().persistent().get(&key);
        extend_ttl_to_threshold(&key, 500, 2000);
      }
    `;
    expect(new MissingExtendTtlPlugin().scan(code)).toEqual([]);
  });

  it("does not flag when get_extended is used", () => {
    const code = `
      pub fn read_extended(env: Env, key: Symbol) {
        let _ = env.storage().temporary().get_extended(&key, 100, 500);
      }
    `;
    expect(new MissingExtendTtlPlugin().scan(code)).toEqual([]);
  });

  it("treats file-level extend_ttl on temporary storage as covering the file", () => {
    const code = `
      pub fn write_both(env: Env, temp_key: Symbol, perm_key: Symbol, v: i128) {
        env.storage().temporary().set(&temp_key, &v);
        env.storage().temporary().extend_ttl(&temp_key, 50, 200);
        env.storage().persistent().set(&perm_key, &v);
      }
    `;
    // Documents current AP-STORAGE-001 file-level heuristic behavior.
    expect(new MissingExtendTtlPlugin().scan(code)).toEqual([]);
  });
});

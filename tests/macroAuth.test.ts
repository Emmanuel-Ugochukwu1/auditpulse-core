import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import { MissingRequireAuthPlugin } from "../src/plugins/missingRequireAuth";

const CONTRACT_PATH = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "contracts",
  "MacroAuthVault.rs",
);

function authFindings(code: string) {
  return new AuditEngine(createDefaultRegistry())
    .run(code)
    .filter((f) => f.id === "AP-AUTH-001");
}

describe("AP-AUTH-001 Soroban macro detection", () => {
  it("flags only unguarded, late-macro, and commented-macro functions in MacroAuthVault.rs", () => {
    const code = fs.readFileSync(CONTRACT_PATH, "utf-8");
    const findings = authFindings(code);

    expect(findings.map((f) => f.location.function).sort()).toEqual([
      "commented_macro",
      "late_macro",
      "unguarded_write",
    ]);
  });

  it("recognizes assert_auth! and require_auth! before sensitive operations", () => {
    const code = `
      pub fn update_a(env: Env, admin: Address, v: u32) {
        assert_auth!(env, admin);
        env.storage().instance().set(&key, &v);
      }
      pub fn update_b(env: Env, admin: Address, v: u32) {
        require_auth!(admin);
        env.storage().instance().set(&key, &v);
      }
    `;
    expect(new MissingRequireAuthPlugin().scan(code)).toEqual([]);
  });

  it("still flags sensitive operations that execute before an auth macro", () => {
    const code = `
      pub fn write_then_check(env: Env, admin: Address, v: u32) {
        env.storage().instance().set(&key, &v);
        only_owner!(env, admin);
      }
    `;
    const findings = new MissingRequireAuthPlugin().scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.function).toBe("write_then_check");
  });
});

import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import { collectLocalMacros, expandLocalMacros } from "../src/utils/macros";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const engine = () => new AuditEngine(createDefaultRegistry());
const ids = (code: string, id: string) =>
  engine().run(code).filter((f) => f.id === id);

describe("local macro expansion (issue #2)", () => {
  it("collects definitions and blanks them out", () => {
    const code = "macro_rules! guard { () => { admin.require_auth(); } }\nfn f() {}";
    const { definitions, withoutDefinitions } = collectLocalMacros(code);
    expect(definitions.get("guard")).toContain("require_auth");
    expect(withoutDefinitions).not.toContain("require_auth");
    expect(expandLocalMacros("fn f() { guard!(); }", definitions)).toContain(
      "require_auth",
    );
  });

  it("auth hidden in a macro gates the operation", () => {
    const code = `
      macro_rules! require_admin { ($a:expr) => { $a.require_auth(); } }
      pub fn withdraw(env: Env, admin: Address) {
        require_admin!(&admin);
        client.transfer(&env.current_contract_address(), &admin, &1);
      }`;
    expect(ids(code, "AP-AUTH-001")).toEqual([]);
  });

  it("nested macros resolve (outer -> inner -> require_auth)", () => {
    const code = `
      macro_rules! inner { ($a:expr) => { $a.require_auth(); } }
      macro_rules! outer { ($a:expr) => { inner!($a); } }
      pub fn withdraw(env: Env, admin: Address) {
        outer!(&admin);
        client.transfer(&env.current_contract_address(), &admin, &1);
      }`;
    expect(ids(code, "AP-AUTH-001")).toEqual([]);
  });

  it("sensitive operation hidden in a macro is still flagged", () => {
    const code = `
      macro_rules! pay { ($c:expr) => { $c.transfer(&a, &b, &1); } }
      pub fn withdraw(env: Env) {
        pay!(client);
      }`;
    const findings = ids(code, "AP-AUTH-001");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.function).toBe("withdraw");
  });

  it("macro invoked after the operation does not gate it", () => {
    const code = `
      macro_rules! require_admin { ($a:expr) => { $a.require_auth(); } }
      pub fn withdraw(env: Env, admin: Address) {
        client.transfer(&env.current_contract_address(), &admin, &1);
        require_admin!(&admin);
      }`;
    expect(ids(code, "AP-AUTH-001")).toHaveLength(1);
  });

  it("defined-but-never-invoked TTL macro does not suppress AP-STORAGE-001", () => {
    const code = `
      macro_rules! bump { ($e:expr, $k:expr) => { $e.storage().persistent().extend_ttl($k, 1, 2); } }
      pub fn put(env: Env) {
        env.storage().persistent().set(&key, &1);
      }`;
    expect(ids(code, "AP-STORAGE-001")).toHaveLength(1);
  });

  it("invoked TTL macro counts as extend_ttl", () => {
    const code = `
      macro_rules! bump { ($e:expr, $k:expr) => { $e.storage().temporary().extend_ttl($k, 100, 100); } }
      pub fn put(env: Env) {
        env.storage().temporary().set(&key, &1);
        bump!(&env, &key);
      }`;
    expect(ids(code, "AP-STORAGE-001")).toEqual([]);
  });

  it("admin check hidden in a macro gates upgrade functions", () => {
    const code = `
      macro_rules! only_admin { ($a:expr) => { $a.require_auth(); } }
      pub fn set_admin(env: Env, admin: Address) {
        only_admin!(&admin);
        env.storage().instance().set(&key, &admin);
      }`;
    expect(ids(code, "AP-UPG-001")).toEqual([]);
  });

  it("sample contract scans clean for auth and storage rules", () => {
    const code = fs.readFileSync(
      path.join(ROOT, "contracts/MacroExpansionVault.rs"),
      "utf-8",
    );
    expect(ids(code, "AP-AUTH-001")).toEqual([]);
    expect(ids(code, "AP-STORAGE-001")).toEqual([]);
  });
});

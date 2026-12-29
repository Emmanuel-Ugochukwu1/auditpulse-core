import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import { parseRust, extractFunctions } from "../src/parser/rust";
import { extractRustFunctions } from "../src/utils/rust";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CONTRACT = path.join(ROOT, "contracts", "MacroTtlVault.rs");

describe("Soroban macro expansion detection", () => {
  it("extracts concrete and parameterized functions inside macro_rules! via AST", () => {
    const code = fs.readFileSync(CONTRACT, "utf-8");
    const parsed = parseRust(code);

    expect(parsed).not.toBeNull();
    expect(parsed!.hasError).toBe(false);

    const names = extractFunctions(parsed!.tree).map((fn) => fn.name);
    expect(names).toContain("emergency_withdraw");
    expect(names).toContain("$fn_name");
    expect(names).toContain("set_temp_note");
  });

  it("extracts functions inside macro_rules! in the text fallback path", () => {
    const code = [
      "macro_rules! gen_admin {",
      "  () => {",
      "    pub fn set_admin(env: Env, new_admin: Address) {",
      "      env.storage().persistent().set(&ADMIN, &new_admin);",
      "    }",
      "  };",
      "}",
      "fn broken( {",
    ].join("\n");

    const fns = extractRustFunctions(code);
    expect(fns.map((fn) => fn.name)).toContain("set_admin");
    expect(fns[0]?.line).toBe(3);

    const findings = new AuditEngine(createDefaultRegistry()).run(code);
    expect(findings.some((f) => f.id === "AP-UPG-001" && f.location.function === "set_admin")).toBe(true);
    expect(findings.some((f) => f.id === "AP-AUTH-001" && f.location.function === "set_admin")).toBe(true);
  });

  it("flags unauthorized transfer inside macro_rules! while keeping guarded macro clean", () => {
    const code = fs.readFileSync(CONTRACT, "utf-8");
    const findings = new AuditEngine(createDefaultRegistry()).run(code);

    const authFindings = findings.filter((f) => f.id === "AP-AUTH-001");
    expect(authFindings.some((f) => f.location.function === "emergency_withdraw")).toBe(true);
    expect(authFindings.some((f) => f.location.function === "$fn_name")).toBe(false);
    expect(authFindings.some((f) => f.location.function === "set_temp_note")).toBe(false);

    const errorFindings = findings.filter((f) => f.id === "AP-ERROR-001");
    expect(errorFindings.some((f) => f.location.function === "emergency_withdraw")).toBe(true);
  });

  it("ignores commented-out or string-literal fn signatures inside macros", () => {
    const code = [
      "macro_rules! benign_macro {",
      "  () => {",
      "    // pub fn ghost(env: Env) { client.transfer(&to, &amount); }",
      "    let _s = \"pub fn phantom() { client.transfer(&to, &amount); }\";",
      "  };",
      "}",
    ].join("\n");

    const fns = extractFunctions(parseRust(code)!.tree);
    expect(fns).toEqual([]);
    expect(new AuditEngine(createDefaultRegistry()).run(code)).toEqual([]);
  });

  it("detects unguarded functions inside custom macro invocations", () => {
    const code = [
      "soroban_endpoints! {",
      "  pub fn upgrade(env: Env, wasm: BytesN<32>) {",
      "    env.storage().instance().set(&WASM, &wasm);",
      "  }",
      "}",
    ].join("\n");

    const findings = new AuditEngine(createDefaultRegistry()).run(code);
    expect(findings.some((f) => f.id === "AP-UPG-001" && f.location.function === "upgrade")).toBe(true);
    expect(findings.some((f) => f.id === "AP-AUTH-001" && f.location.function === "upgrade")).toBe(true);
    expect(findings.some((f) => f.id === "AP-STORAGE-001")).toBe(true);
  });
});

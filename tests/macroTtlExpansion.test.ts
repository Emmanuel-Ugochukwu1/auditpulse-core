import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import { extractFunctions, parseRust } from "../src/parser/rust";

const CONTRACTS_ROOT = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "contracts",
);

describe("Soroban macro expansion & TTL storage edge cases (#2)", () => {
  it("extracts functions and passes AP-STORAGE-001 on contracts/MacroTtlEdgeCases.rs", () => {
    const code = fs.readFileSync(
      path.join(CONTRACTS_ROOT, "MacroTtlEdgeCases.rs"),
      "utf-8",
    );

    const parsed = parseRust(code);
    expect(parsed).not.toBeNull();
    expect(parsed!.hasError).toBe(false);
    const fnNames = extractFunctions(parsed!.tree).map((f) => f.name);
    expect(fnNames).toContain("issue_temp_ticket");
    expect(fnNames).toContain("record_persistent");

    expect(MissingExtendTtlPlugin.scan(code)).toHaveLength(0);
    const engineFindings = new AuditEngine(createDefaultRegistry()).run(code);
    expect(engineFindings.filter((f) => f.id === "AP-STORAGE-001")).toHaveLength(0);
  });

  it("flags macro-heavy contracts that access temporary storage without extend_ttl", () => {
    const code = `
      #[contracttype]
      #[derive(Clone)]
      pub enum Key { Temp(Address) }

      #[contractimpl]
      impl Demo {
        pub fn write_temp(env: Env, user: Address, val: i128) {
          user.require_auth();
          let _tag = symbol_short!("temp");
          env.storage().temporary().set(&Key::Temp(user), &val);
          // env.storage().temporary().extend_ttl(&key, 10, 20);
        }
      }
    `;

    const findings = new AuditEngine(createDefaultRegistry()).run(code);
    const ttlFindings = findings.filter((f) => f.id === "AP-STORAGE-001");
    expect(ttlFindings).toHaveLength(1);
    expect(ttlFindings[0]?.location.function).toBe("write_temp");
  });

  it("does not suppress AP-STORAGE-001 when extend_ttl only appears in a macro string literal", () => {
    const code = `
      #[contractimpl]
      impl Demo {
        pub fn log_only(env: Env, user: Address, val: i128) {
          user.require_auth();
          env.storage().persistent().set(&user, &val);
          let _hint = symbol_short!("extend_ttl");
        }
      }
    `;

    const findings = MissingExtendTtlPlugin.scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
  });
});

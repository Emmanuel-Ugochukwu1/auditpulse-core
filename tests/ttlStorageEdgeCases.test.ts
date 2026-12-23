import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";

const engine = new AuditEngine(createDefaultRegistry());

function storage(code: string) {
  return engine.run(code).filter((f) => f.id === "AP-STORAGE-001");
}

function fixture(path: string) {
  return storage(readFileSync(path, "utf8"));
}

describe("AP-STORAGE-001 TTL edge cases (issue #3)", () => {
  it("flags temporary storage when only persistent storage is extended", () => {
    const findings = fixture("contracts/TtlStorageEdgeCases.rs");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toContain("Temporary storage");
    const src = readFileSync("contracts/TtlStorageEdgeCases.rs", "utf8").split("\n");
    expect(src[findings[0]!.location.line - 1]).toContain("temporary()");
  });

  it("flags persistent storage when only temporary storage is extended", () => {
    const code = `
      pub fn f(env: Env) {
        env.storage().persistent().set(&P, &1);
        env.storage().temporary().set(&T, &1);
        env.storage().temporary().extend_ttl(&T, 10, 100);
      }
    `;
    const findings = storage(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toContain("Persistent storage");
    expect(findings[0]?.location.line).toBe(3);
  });

  it("stays silent when every accessed kind is extended, including across lines", () => {
    const code = `
      pub fn f(env: Env) {
        env.storage()
          .temporary()
          .set(&T, &1);
        env.storage().persistent().set(&P, &1);
        env.storage().temporary().extend_ttl(&T, 10, 100);
        env
          .storage()
          .persistent()
          .extend_ttl(&P, 10, 100);
      }
    `;
    expect(storage(code)).toHaveLength(0);
  });

  it("reports each unextended kind once", () => {
    const code = `
      pub fn f(env: Env) {
        env.storage().temporary().set(&T, &1);
        env.storage().persistent().set(&P, &1);
        env.storage().persistent().set(&Q, &2);
      }
    `;
    const findings = storage(code);
    expect(findings).toHaveLength(2);
    expect(findings.map((f) => f.location.line).sort()).toEqual([3, 4]);
  });

  it("does not count extend_ttl that only appears in an uninvoked macro definition", () => {
    const findings = fixture("contracts/TtlMacroDefinitionOnly.rs");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.function).toBe("save");
  });

  it("counts extend_ttl performed through an invoked local macro", () => {
    expect(fixture("contracts/TtlMacroInvoked.rs")).toHaveLength(0);
  });

  it("does not count extend_ttl mentioned only in comments or strings", () => {
    const code = `
      pub fn f(env: Env) {
        // remember: env.storage().persistent().extend_ttl(&K, 1, 2);
        let note = "extend_ttl";
        env.storage().persistent().set(&K, &1);
      }
    `;
    expect(storage(code)).toHaveLength(1);
  });

  it("recognizes extensions through a local storage handle", () => {
    const code = `
      pub fn f(env: Env) {
        let entry = env.storage().persistent();
        entry.set(&K, &1);
        entry.extend_ttl(&K, 1, 2);
      }
    `;
    expect(storage(code)).toHaveLength(0);
  });

  it("direct plugin scan agrees with the engine", () => {
    const code = `pub fn f(env: Env) { env.storage().temporary().set(&T, &1); env.storage().persistent().extend_ttl(&P, 1, 2); }`;
    expect(MissingExtendTtlPlugin.scan(code)).toHaveLength(1);
  });
});

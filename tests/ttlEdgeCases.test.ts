import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";
import type { Vulnerability } from "../src/types";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CONTRACT = path.join(ROOT, "contracts", "TtlStorageEdgeCases.rs");

function storageFindings(code: string): Vulnerability[] {
  return MissingExtendTtlPlugin.scan(code).filter((f) => f.id === "AP-STORAGE-001");
}

describe("contracts/TtlStorageEdgeCases.rs", () => {
  it("exists as a sample contract under contracts/", () => {
    expect(fs.existsSync(CONTRACT)).toBe(true);
    const source = fs.readFileSync(CONTRACT, "utf-8");
    expect(source).toContain("temporary()");
    expect(source).toContain("persistent()");
    expect(source).toContain("instance()");
    expect(source).toContain("extend_ttl");
  });

  it("flags temporary and instance gaps even though persistent TTL is bumped", () => {
    const source = fs.readFileSync(CONTRACT, "utf-8");
    const engineFindings = new AuditEngine(createDefaultRegistry())
      .run(source)
      .filter((f) => f.id === "AP-STORAGE-001");
    const pluginFindings = storageFindings(source);

    expect(pluginFindings.length).toBe(2);
    expect(engineFindings.length).toBe(2);

    const messages = pluginFindings.map((f) => f.message).join("\n");
    expect(messages).toContain("temporary");
    expect(messages).toContain("instance");
    expect(messages).not.toMatch(/persistent storage are accessed here without a matching persistent extend_ttl/);

    // Function names are attached when the engine supplies the AST.
    const functions = engineFindings.map((f) => f.location.function).sort();
    expect(functions).toEqual(["cache_quote", "set_config"]);
  });

  it("does not treat a commented-out temporary extend_ttl as coverage", () => {
    const source = fs.readFileSync(CONTRACT, "utf-8");
    expect(source).toMatch(/\/\/\s*env\.storage\(\)\.temporary\(\)\.extend_ttl/);

    const temp = storageFindings(source).find((f) => f.message.includes("temporary"));
    expect(temp).toBeDefined();
  });
});

describe("MissingExtendTtlPlugin storage-kind edge cases", () => {
  it("does not flag a kind that is both written and extended", () => {
    const code = `
      fn save(env: Env, key: Symbol, value: i128) {
        env.storage().persistent().set(&key, &value);
        env.storage().persistent().extend_ttl(&key, 100, 200);
      }
    `;
    expect(storageFindings(code)).toHaveLength(0);
  });

  it("still flags persistent access when no TTL bump exists", () => {
    const code = `
      fn save(env: Env, key: Symbol, value: i128) {
        env.storage().persistent().set(&key, &value);
      }
    `;
    const findings = storageFindings(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toContain("persistent");
    expect(findings[0]?.location.line).toBe(3);
  });

  it("flags missing temporary TTL even when persistent entries are extended", () => {
    const code = `
      fn mix(env: Env, key: Symbol, value: i128) {
        env.storage().persistent().set(&key, &value);
        env.storage().persistent().extend_ttl(&key, 100, 200);
        env.storage().temporary().set(&key, &value);
      }
    `;
    const findings = storageFindings(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toContain("temporary");
    expect(findings[0]?.location.line).toBe(5);
  });

  it("flags missing persistent TTL even when temporary entries are extended", () => {
    const code = `
      fn mix(env: Env, key: Symbol, value: i128) {
        env.storage().temporary().set(&key, &value);
        env.storage().temporary().extend_ttl(&key, 20, 40);
        env.storage().persistent().set(&key, &value);
      }
    `;
    const findings = storageFindings(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toContain("persistent");
    expect(findings[0]?.location.line).toBe(5);
  });

  it("tracks storage handles bound to a local (let entry = env.storage().temporary())", () => {
    const code = `
      fn cache(env: Env, key: Symbol, value: i128) {
        let entry = env.storage().temporary();
        entry.set(&key, &value);
      }
    `;
    const findings = storageFindings(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toContain("temporary");
    expect(findings[0]?.location.line).toBe(4);
  });

  it("treats extend_ttl on a bound handle as covering that kind", () => {
    const code = `
      fn cache(env: Env, key: Symbol, value: i128) {
        let mut entry = env.storage().temporary();
        entry.set(&key, &value);
        entry.extend_ttl(&key, 20, 40);
      }
    `;
    expect(storageFindings(code)).toHaveLength(0);
  });

  it("does not treat a commented extend_ttl as coverage", () => {
    const code = `
      fn cache(env: Env, key: Symbol, value: i128) {
        env.storage().temporary().set(&key, &value);
        // env.storage().temporary().extend_ttl(&key, 20, 40);
      }
    `;
    expect(storageFindings(code)).toHaveLength(1);
  });

  it("accepts extend_ttl_to_threshold and get_extended as bumps", () => {
    const threshold = `
      fn save(env: Env, key: Symbol, value: i128) {
        env.storage().persistent().set(&key, &value);
        env.storage().persistent().extend_ttl_to_threshold(&key, Threshold::Persistent);
      }
    `;
    const getExtended = `
      fn save(env: Env, key: Symbol) {
        env.storage().temporary().set(&key, &1);
        let _ = env.storage().temporary().get_extended(&key, 20, 40);
      }
    `;
    expect(storageFindings(threshold)).toHaveLength(0);
    expect(storageFindings(getExtended)).toHaveLength(0);
  });
});

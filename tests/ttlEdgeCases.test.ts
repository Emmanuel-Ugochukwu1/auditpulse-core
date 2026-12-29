import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const storageFindings = (code: string) =>
  new AuditEngine(createDefaultRegistry())
    .run(code)
    .filter((f) => f.id === "AP-STORAGE-001");

const sample = fs.readFileSync(
  path.join(ROOT, "contracts/TtlEdgeCases.rs"),
  "utf-8",
);

describe("TTL / storage expiration fixtures (issue #3)", () => {
  it("sample contract (temp threshold==extend_to, persistent far bump) is clean", () => {
    expect(storageFindings(sample)).toEqual([]);
  });

  it("dropping every extend_ttl flags the sample", () => {
    const stripped = sample.replace(/\.extend_ttl\([\s\S]*?\);/g, ";");
    expect(stripped).not.toContain("extend_ttl(&key");
    expect(storageFindings(stripped)).toHaveLength(1);
  });

  it("temporary storage without extend_ttl is flagged", () => {
    const code = `
      pub fn put(env: Env) {
        env.storage().temporary().set(&key, &1);
      }`;
    const findings = storageFindings(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("high");
  });

  it("persistent storage without extend_ttl is flagged", () => {
    const code = `
      pub fn put(env: Env) {
        env.storage().persistent().set(&key, &1);
      }`;
    expect(storageFindings(code)).toHaveLength(1);
  });

  it("extend_ttl only in a comment does not count", () => {
    const code = `
      pub fn put(env: Env) {
        env.storage().persistent().set(&key, &1);
        // env.storage().persistent().extend_ttl(&key, 100, 100);
      }`;
    expect(storageFindings(code)).toHaveLength(1);
  });

  it("extend_ttl only in a string does not count", () => {
    const code = `
      pub fn put(env: Env) {
        env.storage().temporary().set(&key, &1);
        let note = "remember to call extend_ttl(&key, 100, 100)";
      }`;
    expect(storageFindings(code)).toHaveLength(1);
  });

  it("threshold == extend_to edge still counts as extended", () => {
    const code = `
      pub fn put(env: Env) {
        env.storage().temporary().set(&key, &1);
        env.storage().temporary().extend_ttl(&key, 100, 100);
      }`;
    expect(storageFindings(code)).toEqual([]);
  });

  it("read-only persistent access without a bump is flagged", () => {
    const code = `
      pub fn get(env: Env) -> u64 {
        env.storage().persistent().get(&key).unwrap_or(0)
      }`;
    expect(storageFindings(code)).toHaveLength(1);
  });

  it("no storage access, no finding", () => {
    expect(storageFindings("pub fn add(a: u64, b: u64) -> u64 { a }")).toEqual([]);
  });

  // Documented limitation, pinned so a future per-tier rule changes it
  // deliberately: AP-STORAGE-001 is file-level, so one extend_ttl
  // anywhere suppresses the finding for every tier in the file.
  it("pins file-level semantics: one tier extended suppresses the other", () => {
    const code = `
      pub fn put(env: Env) {
        env.storage().temporary().set(&key, &1);
        env.storage().persistent().set(&key, &1);
        env.storage().persistent().extend_ttl(&key, 1000, 100000);
      }`;
    expect(storageFindings(code)).toEqual([]);
  });
});

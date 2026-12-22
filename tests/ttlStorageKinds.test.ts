import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";

const scan = (code: string) => MissingExtendTtlPlugin.scan(code);

describe("AP-STORAGE-001 per-kind TTL coverage", () => {
  it("extending temporary entries does not cover persistent ones", () => {
    const findings = scan(`
      fn save(env: Env, key: Symbol, value: i128) {
        env.storage().persistent().set(&key, &value);
        env.storage().temporary().set(&key, &value);
        env.storage().temporary().extend_ttl(&key, 100, 200);
      }
    `);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toContain("persistent");
    expect(findings[0]?.remediation).toContain(
      "env.storage().persistent().extend_ttl",
    );
  });

  it("reports one finding per unextended kind, in access order", () => {
    const findings = scan(`
      fn save(env: Env, key: Symbol, value: i128) {
        env.storage().instance().set(&key, &value);
        env.storage().persistent().set(&key, &value);
        env.storage().temporary().set(&key, &value);
        env.storage().temporary().extend_ttl_to_threshold(&key, 50);
      }
    `);
    expect(findings.map((f) => f.message.split(" ")[0])).toEqual([
      "instance",
      "persistent",
    ]);
  });

  it("is silent when every touched kind is extended", () => {
    const findings = scan(`
      fn save(env: Env, key: Symbol, value: i128) {
        env.storage()
            .persistent()
            .set(&key, &value);
        env.storage()
            .persistent()
            .extend_ttl(&key, 100, 200);
        env.storage().instance().set(&key, &value);
        env.storage().instance().extend_ttl(&key, 100, 200);
      }
    `);
    expect(findings).toEqual([]);
  });

  it("an aliased handle extension covers its (unknown) kind", () => {
    const findings = scan(`
      fn save(env: Env, key: Symbol, value: i128) {
        let entry = env.storage().persistent();
        entry.set(&key, &value);
        entry.extend_ttl(&key, 100, 200);
      }
    `);
    expect(findings).toEqual([]);
  });

  it("extend_ttl in a comment or string does not suppress the finding", () => {
    const findings = scan(`
      fn save(env: Env, key: Symbol, value: i128) {
        // TODO: env.storage().persistent().extend_ttl(&key, 100, 200);
        let note = "call .extend_ttl( after writing";
        env.storage().persistent().set(&key, &value);
      }
    `);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.line).toBe(5);
  });

  it("storage access in a string does not trigger the rule", () => {
    const findings = scan(`
      fn describe() -> &'static str {
        "env.storage().persistent().set(&key, &value)"
      }
    `);
    expect(findings).toEqual([]);
  });

  it("keeps line numbers accurate after a multi-line block comment", () => {
    const findings = scan(`/*
        env.storage().persistent().extend_ttl(&key, 100, 200);
        still a comment
      */
      fn save(env: Env, key: Symbol, value: i128) {
        env.storage().temporary().set(&key, &value);
      }
    `);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.line).toBe(6);
    expect(findings[0]?.message).toContain("temporary");
  });

  it("flags the sample contract's unextended kinds only", () => {
    const code = fs.readFileSync(
      path.join(
        path.dirname(fileURLToPath(import.meta.url)),
        "..",
        "contracts",
        "TtlStorageKinds.rs",
      ),
      "utf-8",
    );
    const findings = scan(code);
    expect(findings.map((f) => f.message.split(" ")[0]).sort()).toEqual([
      "instance",
      "persistent",
    ]);
  });
});

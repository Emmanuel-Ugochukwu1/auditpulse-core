import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import { scanTarget } from "../src/scanner";
import { resolveConfig } from "../src/config";

/**
 * AP-STORAGE-001 is a *file-level* rule: it fires once when the file touches
 * `env.storage()` and nowhere calls extend_ttl / extend_ttl_to_threshold /
 * get_extended. These tests pin that behaviour for the two storage classes
 * (temporary vs. persistent) and for the edge cases around bump helpers,
 * comments and mixed storage in one file.
 */

const REPO_ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const CONTRACT = path.join(REPO_ROOT, "contracts", "StorageTtlVault.rs");

function scan(code: string) {
  return MissingExtendTtlPlugin.scan(code);
}

describe("AP-STORAGE-001 persistent vs. temporary storage", () => {
  it("flags persistent storage with no TTL bump", () => {
    const code = `
      fn save(env: Env, key: Symbol, value: i128) {
        env.storage().persistent().set(&key, &value);
      }
    `;

    const findings = scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
    expect(findings[0]?.location.line).toBe(3);
    expect(findings[0]?.severity).toBe("high");
    expect(findings[0]?.confidence).toBe("medium");
  });

  it("flags temporary storage with no TTL bump", () => {
    const code = `
      fn save(env: Env, key: Symbol, value: u64) {
        env.storage().temporary().set(&key, &value);
      }
    `;

    const findings = scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
  });

  it("accepts persistent storage bumped with extend_ttl", () => {
    const code = `
      fn save(env: Env, key: Symbol, value: i128) {
        env.storage().persistent().set(&key, &value);
        env.storage().persistent().extend_ttl(&key, 100, 5_000);
      }
    `;

    expect(scan(code)).toHaveLength(0);
  });

  it("accepts temporary storage bumped with extend_ttl", () => {
    const code = `
      fn save(env: Env, key: Symbol, value: u64) {
        env.storage().temporary().set(&key, &value);
        env.storage().temporary().extend_ttl(&key, 50, 1_000);
      }
    `;

    expect(scan(code)).toHaveLength(0);
  });

  it("accepts extend_ttl_to_threshold on persistent storage", () => {
    const code = `
      fn touch(env: Env, key: Symbol) {
        let value: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().extend_ttl_to_threshold(&key, 5_000);
      }
    `;

    expect(scan(code)).toHaveLength(0);
  });

  it("accepts get_extended as a TTL bump", () => {
    const code = `
      fn read(env: Env, key: Symbol) -> u64 {
        env.storage().temporary().get_extended(&key).unwrap_or(0)
      }
    `;

    expect(scan(code)).toHaveLength(0);
  });
});

describe("AP-STORAGE-001 edge cases", () => {
  it("does not let a commented-out extend_ttl suppress a real finding", () => {
    // removeComments strips the bump, so the storage access still fires.
    const code = `
      fn save(env: Env, key: Symbol, value: i128) {
        env.storage().persistent().set(&key, &value);
        // env.storage().persistent().extend_ttl(&key, 100, 5_000);
      }
    `;

    const findings = scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
  });

  it("ignores storage that only appears in a comment", () => {
    const code = `
      // env.storage().temporary().set(&key, &value);
      fn add(a: i128, b: i128) -> i128 {
        a + b
      }
    `;

    expect(scan(code)).toHaveLength(0);
  });

  it("treats one bump as covering the whole file (documented file-level scope)", () => {
    // The temporary entry is left un-bumped, but AP-STORAGE-001 is file-level:
    // any extend_ttl silences the file. This test locks that limitation in so
    // a future per-entry upgrade must update it deliberately.
    const code = `
      fn save(env: Env, pkey: Symbol, tkey: Symbol, a: i128, b: u64) {
        env.storage().persistent().set(&pkey, &a);
        env.storage().persistent().extend_ttl(&pkey, 100, 5_000);
        env.storage().temporary().set(&tkey, &b);
      }
    `;

    expect(scan(code)).toHaveLength(0);
  });

  it("reports the first storage access when several are un-bumped", () => {
    const code = `
      fn save(env: Env, pkey: Symbol, tkey: Symbol, a: i128, b: u64) {
        env.storage().persistent().set(&pkey, &a);
        env.storage().temporary().set(&tkey, &b);
      }
    `;

    const findings = scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.line).toBe(3);
  });

  it("attaches the enclosing function through the shared AST", () => {
    const code = [
      "impl Vault {",
      "  fn save(env: Env, key: Symbol, value: i128) {",
      "    env.storage().persistent().set(&key, &value);",
      "  }",
      "}",
    ].join("\n");

    const findings = new AuditEngine(createDefaultRegistry())
      .run(code)
      .filter((f) => f.id === "AP-STORAGE-001");

    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.function).toBe("save");
    expect(findings[0]?.location.column).toBe(3);
  });
});

describe("contracts/StorageTtlVault.rs", () => {
  it("exists as a scannable Rust sample", () => {
    expect(fs.existsSync(CONTRACT)).toBe(true);
    expect(CONTRACT.endsWith(".rs")).toBe(true);
  });

  it("is clean: temporary and persistent entries are all bumped", () => {
    const engine = new AuditEngine(createDefaultRegistry());
    const config = resolveConfig(
      {},
      engine.rules().map((rule) => rule.id),
    );

    const report = scanTarget(CONTRACT, engine, config);

    expect(report.filesScanned).toBe(1);
    expect(report.findings).toEqual([]);
  });
});

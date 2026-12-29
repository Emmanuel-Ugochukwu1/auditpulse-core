import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { spawnSync } from "child_process";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "dist", "cli.js");
const CONTRACT = path.join(ROOT, "contracts", "StorageTtlEdgeCases.rs");

describe("TTL and storage expiration edge cases (AP-STORAGE-001)", () => {
  it("flags temporary and instance storage when only persistent storage is extended", () => {
    const code = fs.readFileSync(CONTRACT, "utf-8");
    const findings = MissingExtendTtlPlugin.scan(code);

    expect(findings).toHaveLength(2);
    expect(findings.some((f) => f.message.includes("temporary"))).toBe(true);
    expect(findings.some((f) => f.message.includes("instance"))).toBe(true);
    expect(findings.some((f) => f.message.includes("persistent"))).toBe(false);
  });

  it("recognizes extend_ttl called through a local storage variable alias", () => {
    const code = `
      pub fn save_session(env: Env, user: Address, nonce: u64) {
        env.require_auth(&user);
        let tmp = env.storage().temporary();
        tmp.set(&user, &nonce);
        tmp.extend_ttl(&user, 20, 60);
      }
    `;

    expect(MissingExtendTtlPlugin.scan(code)).toEqual([]);
  });

  it("does not allow commented-out or string-literal extend_ttl to suppress findings", () => {
    const code = `
      pub fn save_temp(env: Env, key: Symbol, val: i128) {
        env.require_auth(&key);
        env.storage().temporary().set(&key, &val);
        // env.storage().temporary().extend_ttl(&key, 10, 50);
        let _hint = "env.storage().temporary().extend_ttl(&key, 10, 50)";
      }
    `;

    const findings = MissingExtendTtlPlugin.scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toContain("temporary");
  });

  it("supports multi-line chained persistent extend_ttl calls", () => {
    const code = `
      pub fn bump(env: Env, key: Symbol, val: i128) {
        env.storage()
          .persistent()
          .set(&key, &val);
        env.storage()
          .persistent()
          .extend_ttl_to_threshold(&key, 100);
      }
    `;

    expect(MissingExtendTtlPlugin.scan(code)).toEqual([]);
  });

  it("reports only missing kinds via the full engine and CLI", () => {
    const code = fs.readFileSync(CONTRACT, "utf-8");
    const findings = new AuditEngine(createDefaultRegistry())
      .run(code)
      .filter((f) => f.id === "AP-STORAGE-001");

    expect(findings.map((f) => f.location.function).sort()).toEqual([
      "create_ephemeral_session",
      "read_config",
    ]);

    const proc = spawnSync(process.execPath, [CLI, "scan", CONTRACT, "--format", "json"], {
      cwd: ROOT,
      encoding: "utf-8",
    });
    expect(proc.status).toBe(1);
    const report = JSON.parse(proc.stdout) as any;
    const storageFindings = report.findings.filter(
      (f: any) => f.ruleId === "AP-STORAGE-001",
    );
    expect(storageFindings).toHaveLength(2);
  }, 30_000);
});

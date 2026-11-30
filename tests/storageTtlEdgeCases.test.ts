import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";

const CONTRACTS_ROOT = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "contracts",
);

function readContract(filename: string): string {
  return fs.readFileSync(path.join(CONTRACTS_ROOT, filename), "utf-8");
}

describe("Storage TTL edge-case contracts (AP-STORAGE-001)", () => {
  it("flags contracts/StorageTtlVulnerable.rs when extend_ttl is only in comments", () => {
    const code = readContract("StorageTtlVulnerable.rs");
    const findings = MissingExtendTtlPlugin.scan(code);

    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
    expect(findings[0]?.severity).toBe("high");
    expect(findings[0]?.location.line).toBeGreaterThan(0);

    const engineFindings = new AuditEngine(createDefaultRegistry()).run(code);
    expect(engineFindings.some((f) => f.id === "AP-STORAGE-001")).toBe(true);
  });

  it("passes contracts/StorageTtlExtended.rs cleanly with no AP-STORAGE-001 findings", () => {
    const code = readContract("StorageTtlExtended.rs");
    const findings = MissingExtendTtlPlugin.scan(code);

    expect(findings).toHaveLength(0);

    const engineFindings = new AuditEngine(createDefaultRegistry()).run(code);
    expect(engineFindings.filter((f) => f.id === "AP-STORAGE-001")).toHaveLength(0);
  });

  it("detects temporary storage access without extend_ttl", () => {
    const code = `
      pub fn write_temp(env: Env, key: Symbol, val: u32) {
        env.storage().temporary().set(&key, &val);
      }
    `;

    const findings = MissingExtendTtlPlugin.scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
  });

  it("ignores persistent storage when get_extended is used", () => {
    const code = `
      pub fn read_persistent(env: Env, key: Symbol) -> Option<i128> {
        env.storage().persistent().get_extended(&key, 100, 200)
      }
    `;

    expect(MissingExtendTtlPlugin.scan(code)).toHaveLength(0);
  });

  it("ignores persistent storage when extend_ttl_to_threshold is called", () => {
    const code = `
      pub fn touch_persistent(env: Env, key: Symbol) {
        let _v: Option<i128> = env.storage().persistent().get(&key);
        extend_ttl_to_threshold(&env, &key, 500);
      }
    `;

    expect(MissingExtendTtlPlugin.scan(code)).toHaveLength(0);
  });
});

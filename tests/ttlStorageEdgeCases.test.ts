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

describe("Temporary vs. persistent storage TTL edge cases (AP-STORAGE-001)", () => {
  it("flags contracts/TtlEdgeCases.rs when extend_ttl only appears in comments", () => {
    const code = readContract("TtlEdgeCases.rs");
    const pluginFindings = MissingExtendTtlPlugin.scan(code);

    expect(pluginFindings).toHaveLength(1);
    expect(pluginFindings[0]?.id).toBe("AP-STORAGE-001");
    expect(pluginFindings[0]?.severity).toBe("high");

    const engineFindings = new AuditEngine(createDefaultRegistry()).run(code);
    expect(engineFindings.map((f) => f.id)).toEqual(["AP-STORAGE-001"]);
    expect(engineFindings[0]?.location.function).toBe("set_temp_session");
  });

  it("passes contracts/TtlProtectedStorage.rs with temporary and persistent TTL bumps", () => {
    const code = readContract("TtlProtectedStorage.rs");
    const pluginFindings = MissingExtendTtlPlugin.scan(code);

    expect(pluginFindings).toHaveLength(0);

    const engineFindings = new AuditEngine(createDefaultRegistry()).run(code);
    expect(engineFindings.filter((f) => f.id === "AP-STORAGE-001")).toHaveLength(0);
  });

  it("flags temporary storage writes without extend_ttl", () => {
    const code = `
      pub fn write_temp(env: Env, user: Address, val: i128) {
        user.require_auth();
        env.storage().temporary().set(&user, &val);
      }
    `;

    const findings = new AuditEngine(createDefaultRegistry()).run(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
    expect(findings[0]?.location.function).toBe("write_temp");
  });

  it("accepts get_extended as a valid TTL extension pattern", () => {
    const code = `
      pub fn read_extended(env: Env, user: Address) -> i128 {
        let val = get_extended(&env, &user);
        env.storage().persistent().get(&user).unwrap_or(val)
      }
    `;

    expect(MissingExtendTtlPlugin.scan(code)).toHaveLength(0);
  });
});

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

describe("TTL and storage expiration edge-case fixtures (#3)", () => {
  it("flags contracts/TtlExpirationCases.rs for missing extend_ttl on expiring storage", () => {
    const code = fs.readFileSync(
      path.join(CONTRACTS_ROOT, "TtlExpirationCases.rs"),
      "utf-8",
    );

    const pluginFindings = MissingExtendTtlPlugin.scan(code);
    expect(pluginFindings).toHaveLength(1);
    expect(pluginFindings[0]?.id).toBe("AP-STORAGE-001");
    expect(pluginFindings[0]?.severity).toBe("high");

    const engineFindings = new AuditEngine(createDefaultRegistry()).run(code);
    expect(engineFindings.map((f) => f.id)).toEqual(["AP-STORAGE-001"]);
    expect(engineFindings[0]?.location.function).toBe("write_expiring_nonce");
  });

  it("allows instance().extend_ttl when instance storage is kept alive", () => {
    const code = `
      pub fn touch_instance(env: Env, admin: Address) {
        admin.require_auth();
        env.storage().instance().set(&ADMIN_KEY, &admin);
        env.storage().instance().extend_ttl(100, 200);
      }
    `;

    expect(MissingExtendTtlPlugin.scan(code)).toHaveLength(0);
  });

  it("flags temporary storage reads when extend_ttl is only mentioned in doc comments", () => {
    const code = `
      /// Note: callers should remember env.storage().temporary().extend_ttl(&key, 50, 100)
      pub fn read_temp(env: Env, user: Address) -> u64 {
        env.storage().temporary().get(&user).unwrap_or(0)
      }
    `;

    const findings = new AuditEngine(createDefaultRegistry()).run(code);
    const ttlFindings = findings.filter((f) => f.id === "AP-STORAGE-001");
    expect(ttlFindings).toHaveLength(1);
    expect(ttlFindings[0]?.location.function).toBe("read_temp");
  });

  it("passes when persistent storage uses extend_ttl_to_threshold", () => {
    const code = `
      pub fn keep_alive(env: Env, user: Address) {
        user.require_auth();
        let entry = env.storage().persistent();
        entry.set(&user, &1i128);
        extend_ttl_to_threshold(&entry, &user, 500, 2000);
      }
    `;

    expect(MissingExtendTtlPlugin.scan(code)).toHaveLength(0);
  });
});

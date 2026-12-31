import { describe, it, expect } from "vitest";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";
import UnprotectedUpgradePlugin from "../src/plugins/unprotectedUpgrade";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const CONTRACTS_ROOT = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "contracts",
);

describe("MacroExpandedVault Contract & TTL Edge Cases", () => {
  it("detects missing extend_ttl in temporary vs persistent storage transitions", () => {
    const code = fs.readFileSync(
      path.join(CONTRACTS_ROOT, "MacroExpandedVault.rs"),
      "utf-8",
    );

    const findings = MissingExtendTtlPlugin.scan(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("AP-STORAGE-001");
    expect(findings[0]?.severity).toBe("high");
  });

  it("evaluates MacroExpandedVault cleanly through the engine", () => {
    const code = fs.readFileSync(
      path.join(CONTRACTS_ROOT, "MacroExpandedVault.rs"),
      "utf-8",
    );

    const engine = new AuditEngine(createDefaultRegistry());
    const findings = engine.run(code);

    const storageFindings = findings.filter((f) => f.id === "AP-STORAGE-001");
    expect(storageFindings).toHaveLength(1);
  });
});

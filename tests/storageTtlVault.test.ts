import path from "node:path";
import { describe, expect, it } from "vitest";
import { defaultConfig } from "../src/config.js";
import { AuditEngine } from "../src/engine.js";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl.js";
import { createDefaultRegistry } from "../src/registry.js";
import { renderSarif, toSarifLog } from "../src/reporting/sarif.js";
import { scanTarget } from "../src/scanner.js";

const CONTRACT_PATH = path.resolve(process.cwd(), "contracts/StorageTtlVault.rs");

describe("StorageTtlVault sample contract & TTL edge cases", () => {
  it("flags AP-STORAGE-001 on contracts/StorageTtlVault.rs despite commented extend_ttl", () => {
    const engine = new AuditEngine(createDefaultRegistry());
    const report = scanTarget(CONTRACT_PATH, engine, defaultConfig());

    const ttlFindings = report.findings.filter((f) => f.id === "AP-STORAGE-001");
    expect(ttlFindings).toHaveLength(1);
    expect(ttlFindings[0].severity).toBe("high");
    expect(ttlFindings[0].location.line).toBeGreaterThan(0);
    expect(ttlFindings[0].remediation).toContain("extend_ttl");
  });

  it("produces schema-valid SARIF 2.1.0 output for contracts/StorageTtlVault.rs", () => {
    const registry = createDefaultRegistry();
    const engine = new AuditEngine(registry);
    const report = scanTarget(CONTRACT_PATH, engine, defaultConfig());
    const ruleDescriptions = new Map<string, string>(
      registry.all().map((rule) => [rule.id, rule.description]),
    );

    const sarif = toSarifLog(report, { ruleDescriptions }) as {
      $schema: string;
      version: string;
      runs: Array<{
        tool: { driver: { rules: Array<{ id: string }> } };
        results: Array<{
          ruleId: string;
          level: string;
          locations: Array<{
            physicalLocation: {
              artifactLocation: { uri: string };
              region: { startLine: number };
            };
          }>;
          properties?: { remediation?: string };
        }>;
      }>;
    };

    expect(sarif.$schema).toBe("https://json.schemastore.org/sarif-2.1.0.json");
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs).toHaveLength(1);

    const run = sarif.runs[0];
    expect(run.tool.driver.rules.some((r) => r.id === "AP-STORAGE-001")).toBe(true);
    const ttlResult = run.results.find((r) => r.ruleId === "AP-STORAGE-001");
    expect(ttlResult).toBeDefined();
    expect(ttlResult?.level).toBe("error");
    expect(ttlResult?.locations[0].physicalLocation.artifactLocation.uri).toContain(
      "StorageTtlVault.rs",
    );
    expect(ttlResult?.locations[0].physicalLocation.region.startLine).toBeGreaterThan(0);
    expect(ttlResult?.properties?.remediation).toContain("extend_ttl");

    const serialized = renderSarif(report, { ruleDescriptions });
    expect(() => JSON.parse(serialized)).not.toThrow();
  });

  it("distinguishes unextended temporary/persistent storage from properly extended variants", () => {
    const unextendedTemp = `
      pub fn write_temp(env: Env, k: Symbol, v: u64) {
        // env.storage().temporary().extend_ttl(&k, 10, 50);
        env.storage().temporary().set(&k, &v);
      }
    `;
    expect(MissingExtendTtlPlugin.scan(unextendedTemp).map((v) => v.id)).toEqual([
      "AP-STORAGE-001",
    ]);

    const extendedTemp = `
      pub fn write_temp(env: Env, k: Symbol, v: u64) {
        env.storage().temporary().set(&k, &v);
        env.storage().temporary().extend_ttl(&k, 10, 50);
      }
    `;
    expect(MissingExtendTtlPlugin.scan(extendedTemp)).toEqual([]);

    const extendedPersistentThreshold = `
      pub fn write_persistent(env: Env, k: Symbol, v: i128) {
        env.storage().persistent().set(&k, &v);
        extend_ttl_to_threshold(&env, &k);
      }
    `;
    expect(MissingExtendTtlPlugin.scan(extendedPersistentThreshold)).toEqual([]);

    const extendedPersistentHelper = `
      pub fn read_persistent(env: Env, k: Symbol) -> Option<i128> {
        let store = env.storage().persistent();
        get_extended(&store, &k)
      }
    `;
    expect(MissingExtendTtlPlugin.scan(extendedPersistentHelper)).toEqual([]);
  });
});

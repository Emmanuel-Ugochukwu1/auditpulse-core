import { describe, it, expect, vi } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import Ajv from "ajv-draft-04";
import addFormats from "ajv-formats";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import { resolveConfig } from "../src/config";
import { scanTarget } from "../src/scanner";
import type { ScanReport } from "../src/scanner";
import { renderSarif } from "../src/reporting/sarif";
import { main, EXIT_FINDINGS, EXIT_OK } from "../src/cli";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const EDGE = path.join(ROOT, "contracts", "TtlStorageEdgeCases.rs");
const MANAGED = path.join(ROOT, "contracts", "TtlStorageManaged.rs");
const SAMPLE = path.join(ROOT, "contracts", "SampleVault.rs");
const SCHEMA = path.join(ROOT, "tests", "schema", "sarif-schema-2.1.0.json");

const ajv = new Ajv({ allErrors: true, strict: false });
addFormats(ajv);
const validateSarif = ajv.compile(
  JSON.parse(fs.readFileSync(SCHEMA, "utf-8")) as object,
);

function scan(code: string) {
  return new AuditEngine(createDefaultRegistry()).run(code);
}

function storageFindings(code: string) {
  return scan(code).filter((finding) => finding.id === "AP-STORAGE-001");
}

function scanContract(abs: string): ScanReport {
  const engine = new AuditEngine(createDefaultRegistry());
  const config = resolveConfig(
    {},
    engine.rules().map((rule) => rule.id),
  );
  return scanTarget(abs, engine, config);
}

function sarifLog(report: ScanReport): any {
  const engine = new AuditEngine(createDefaultRegistry());
  return JSON.parse(
    renderSarif(report, {
      ruleDescriptions: new Map(
        engine.rules().map((rule) => [rule.id, rule.description]),
      ),
    }),
  );
}

function expectValidSarif(log: any): void {
  const valid = validateSarif(log);
  expect(validateSarif.errors ?? []).toEqual([]);
  expect(valid).toBe(true);
  expect(log.version).toBe("2.1.0");
  expect(log.$schema).toContain("sarif-2.1.0");
  expect(log.runs).toHaveLength(1);
  expect(log.runs[0].tool.driver.name).toBe("auditpulse");
}

function lineOf(source: string, snippet: string): number {
  const lines = source.split("\n");
  const index = lines.findIndex((line) => line.includes(snippet));
  if (index < 0) {
    throw new Error(`snippet not found: ${snippet}`);
  }
  return index + 1;
}

function storageLineAbove(source: string, snippet: string): number {
  const lines = source.split("\n");
  let index = lines.findIndex((line) => line.includes(snippet));
  if (index < 0) {
    throw new Error(`snippet not found: ${snippet}`);
  }
  while (index >= 0 && !lines[index]?.includes("env.storage()")) {
    index--;
  }
  if (index < 0) {
    throw new Error(`storage call not found above: ${snippet}`);
  }
  return index + 1;
}

function fnColumn(source: string, name: string): number {
  const line = source.split("\n").find((value) => value.includes(`fn ${name}`));
  if (!line) {
    throw new Error(`function not found: ${name}`);
  }
  return line.indexOf("fn") + 1;
}

function displayUri(abs: string): string {
  const rel = path.relative(process.cwd(), abs);
  if (!rel.startsWith("..") && !path.isAbsolute(rel)) {
    return rel.split(path.sep).join("/");
  }
  return abs.split(path.sep).join("/");
}

function runCli(args: string[]): { status: number; stdout: string; stderr: string } {
  const out: string[] = [];
  const err: string[] = [];
  const logSpy = vi.spyOn(console, "log").mockImplementation((...parts) => {
    out.push(parts.map(String).join(" "));
  });
  const errSpy = vi.spyOn(console, "error").mockImplementation((...parts) => {
    err.push(parts.map(String).join(" "));
  });
  try {
    return { status: main(args), stdout: out.join("\n"), stderr: err.join("\n") };
  } finally {
    logSpy.mockRestore();
    errSpy.mockRestore();
  }
}

describe("temporary vs persistent TTL edge cases", () => {
  const edge = fs.readFileSync(EDGE, "utf-8");

  it("flags the unmanaged contract once, on the first temporary access", () => {
    const report = scanContract(EDGE);
    const storage = report.findings.filter((finding) => finding.id === "AP-STORAGE-001");
    const panicked = report.findings.filter((finding) => finding.id === "AP-ERROR-001");

    expect(report.findings.map((finding) => finding.id).sort()).toEqual([
      "AP-ERROR-001",
      "AP-STORAGE-001",
    ]);
    expect(storage).toHaveLength(1);
    expect(storage[0]?.severity).toBe("high");
    expect(storage[0]?.confidence).toBe("medium");
    expect(storage[0]?.location).toEqual({
      line: storageLineAbove(edge, ".set(&key, &nonce)"),
      column: fnColumn(edge, "record_session"),
      function: "record_session",
    });
    expect(storage[0]?.message).toContain("extend_ttl");
    expect(storage[0]?.remediation).toContain("extend_ttl");

    expect(panicked).toHaveLength(1);
    expect(panicked[0]?.location).toEqual({
      line: lineOf(edge, ".unwrap()"),
      column: fnColumn(edge, "read_session"),
      function: "read_session",
    });
    expect(panicked[0]?.message).toContain(".unwrap()");
  });

  it("accepts the managed contract for temporary, persistent, and instance storage", () => {
    expect(scanContract(MANAGED).findings).toEqual([]);
  });

  it("flags a persistent-only multiline write with no bump", () => {
    const code = `
      fn save(env: Env, key: Symbol, value: i128) {
        env.storage()
          .persistent()
          .set(&key, &value);
      }
    `;

    const findings = storageFindings(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.line).toBe(3);
    expect(findings[0]?.location.function).toBe("save");
  });

  it("flags a temporary-only write with no bump", () => {
    const code = `
      fn save(env: Env, key: Symbol, value: u64) {
        env.storage().temporary().set(&key, &value);
      }
    `;

    const findings = storageFindings(code);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.line).toBe(3);
  });

  it("does not treat comment, string, or block-comment bumps as real", () => {
    const code = `
      fn save(env: Env, key: Symbol, value: i128) {
        // env.storage().persistent().extend_ttl(&key, 1, 2);
        let note = "env.storage().temporary().extend_ttl(&key, 1, 2)";
        /*
          env.storage().instance().extend_ttl(1, 2);
        */
        env.storage().temporary().set(&key, &value);
      }
    `;

    expect(storageFindings(code)).toHaveLength(1);
    expect(storageFindings(code)[0]?.location.line).toBe(8);
  });

  it("ignores storage mentioned only inside a string", () => {
    const code = `
      fn note() -> &'static str {
        "env.storage().persistent().set(&key, &value)"
      }
    `;

    expect(storageFindings(code)).toEqual([]);
  });

  it("accepts extend_ttl, extend_ttl_to_threshold, and get_extended", () => {
    expect(
      storageFindings(`
        fn save(env: Env, key: Symbol, value: i128) {
          env.storage().temporary().set(&key, &value);
          env.storage().temporary().extend_ttl(&key, 10, 20);
        }
      `),
    ).toEqual([]);

    expect(
      storageFindings(`
        fn save(env: Env, key: Symbol, value: i128) {
          env.storage().persistent().set(&key, &value);
          env.storage().persistent().extend_ttl_to_threshold(&key, 100);
        }
      `),
    ).toEqual([]);

    expect(
      storageFindings(`
        fn save(env: Env, key: Symbol, value: i128) {
          env.storage().instance().set(&key, &value);
          env.storage().instance().get_extended(&key);
        }
      `),
    ).toEqual([]);
  });

  it("accepts a bump whose dot and name are split across lines", () => {
    const code = `
      fn save(env: Env, key: Symbol, value: i128) {
        env.storage().temporary().set(&key, &value);
        env.storage().temporary().
          extend_ttl(&key, 10, 20);
      }
    `;

    expect(storageFindings(code)).toEqual([]);
  });

  it("treats a bump on any tier as covering the whole file", () => {
    const code = `
      fn remember(env: Env, key: Symbol, nonce: u64) {
        env.require_auth(&key);
        env.storage().temporary().set(&key, &nonce);
      }
      fn credit(env: Env, key: Symbol, amount: i128) {
        env.require_auth(&key);
        env.storage().persistent().set(&key, &amount);
        env.storage().persistent().extend_ttl(&key, 100, 200);
      }
    `;

    expect(scan(code).map((finding) => finding.id)).toEqual([]);
  });
});

describe("SARIF 2.1.0 for TTL contracts", () => {
  it("emits schema-valid SARIF with a relative URI and an in-range region", () => {
    const source = fs.readFileSync(EDGE, "utf-8");
    const lineCount = source.split("\n").length;
    const report = scanContract(EDGE);
    const log = sarifLog(report);

    expectValidSarif(log);

    const results = log.runs[0].results;
    expect(results.map((result: any) => result.ruleId).sort()).toEqual([
      "AP-ERROR-001",
      "AP-STORAGE-001",
    ]);
    expect(log.runs[0].tool.driver.rules.map((rule: any) => rule.id).sort()).toEqual([
      "AP-ERROR-001",
      "AP-STORAGE-001",
    ]);

    for (const result of results) {
      expect(result.message.text.length).toBeGreaterThan(10);
      expect(["error", "warning", "note"]).toContain(result.level);
      const location = result.locations[0].physicalLocation;
      const uri: string = location.artifactLocation.uri;
      expect(uri).toBe(displayUri(EDGE));
      expect(uri).toBe("contracts/TtlStorageEdgeCases.rs");
      expect(path.posix.isAbsolute(uri)).toBe(false);
      expect(uri).not.toMatch(/\\|\.\./);

      const region = location.region;
      expect(Number.isInteger(region.startLine)).toBe(true);
      expect(region.startLine).toBeGreaterThanOrEqual(1);
      expect(region.startLine).toBeLessThanOrEqual(lineCount);
      expect(region.startColumn).toBeGreaterThanOrEqual(1);
      expect(log.runs[0].tool.driver.rules.some((rule: any) => rule.id === result.ruleId)).toBe(
        true,
      );
    }

    const storage = results.find((result: any) => result.ruleId === "AP-STORAGE-001");
    expect(storage.locations[0].physicalLocation.region.startLine).toBe(
      storageLineAbove(source, ".set(&key, &nonce)"),
    );
    expect(storage.level).toBe("error");
    expect(storage.properties.remediation).toContain("extend_ttl");
  });

  it("emits schema-valid SARIF with no results for the managed contract", () => {
    const log = sarifLog(scanContract(MANAGED));

    expectValidSarif(log);
    expect(log.runs[0].results).toEqual([]);
    expect(log.runs[0].tool.driver.rules).toEqual([]);
  });

  it("validates a multi-rule scan of SampleVault against the schema", () => {
    const source = fs.readFileSync(SAMPLE, "utf-8");
    const lineCount = source.split("\n").length;
    const log = sarifLog(scanContract(SAMPLE));

    expectValidSarif(log);
    expect(log.runs[0].results.length).toBeGreaterThan(0);
    for (const result of log.runs[0].results) {
      const region = result.locations[0].physicalLocation.region;
      expect(region.startLine).toBeGreaterThanOrEqual(1);
      expect(region.startLine).toBeLessThanOrEqual(lineCount);
      if (region.startColumn !== undefined) {
        expect(region.startColumn).toBeGreaterThanOrEqual(1);
      }
      expect(result.locations[0].physicalLocation.artifactLocation.uri).toBe(
        "contracts/SampleVault.rs",
      );
    }
  });
});

describe("CLI SARIF exit codes for TTL contracts", () => {
  it("sarif and scan --format sarif exit 1 and print schema-valid output", () => {
    for (const args of [
      ["sarif", "contracts/TtlStorageEdgeCases.rs"],
      ["scan", "contracts/TtlStorageEdgeCases.rs", "--format", "sarif"],
    ]) {
      const result = runCli(args);
      expect(result.stderr).toBe("");
      expect(result.status).toBe(EXIT_FINDINGS);
      const log = JSON.parse(result.stdout);
      expectValidSarif(log);
      expect(log.runs[0].results.length).toBeGreaterThan(0);
    }
  });

  it("sarif and scan --format sarif exit 0 when every tier is bumped", () => {
    for (const args of [
      ["sarif", "contracts/TtlStorageManaged.rs"],
      ["scan", "contracts/TtlStorageManaged.rs", "--format", "sarif"],
    ]) {
      const result = runCli(args);
      expect(result.stderr).toBe("");
      expect(result.status).toBe(EXIT_OK);
      const log = JSON.parse(result.stdout);
      expectValidSarif(log);
      expect(log.runs[0].results).toEqual([]);
    }
  });
});

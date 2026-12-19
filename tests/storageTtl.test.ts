import { describe, it, expect } from "vitest";
import fs from "fs";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import { extractRustFunctionsAst } from "../src/parser/rust";
import { removeComments } from "../src/utils/rust";

const source = fs.readFileSync(
  new URL("../contracts/StorageTtl.rs", import.meta.url),
  "utf-8",
);
const functions = extractRustFunctionsAst(source);
const engine = new AuditEngine(createDefaultRegistry());

function storageFindings(code: string) {
  return engine.run(code).filter((finding) => finding.id === "AP-STORAGE-001");
}

describe("StorageTtl (AP-STORAGE-001)", () => {
  it("parses the sample and reports no missing extensions", () => {
    expect(functions).not.toBeNull();
    expect(storageFindings(source)).toEqual([]);
  });

  // Scan each method alone so another method cannot mask a missing bump.
  it.each([
    ["last_ledger", "", "temporary", "0, 100", 1],
    ["repeat", "&key, 100", "persistent", "100, 200", 2],
    ["cap_temporary", "&key, 1, 2, 3", "temporary", "limit, limit", 1],
    ["cap_persistent", "&key, 200, 100", "persistent", "100, u32::MAX", 1],
  ] as const)(
    "%s flags commented calls but currently misses extend_ttl(%s)",
    (name, invalidArgs, kind, args, count) => {
      const fn = functions?.find((item) => item.name === name);
      expect(fn).toBeDefined();
      const code = fn!.body;
      const live = removeComments(code);
      expect(live).toContain(`env.storage().${kind}()`);

      // Check every call in this sample independently of the plugin's regex.
      const call = `entry.extend_ttl(&key, ${args});`;
      const calls = live.match(/entry\.extend_ttl\s*\([^)]*\);/g) ?? [];
      expect(calls).toEqual(Array(count).fill(call));
      expect(storageFindings(code)).toEqual([]);

      const disabled = code.split(call).join(`/* ${call} */`);
      const findings = storageFindings(disabled);
      expect(findings).toHaveLength(1);
      expect(findings[0]).toMatchObject({
        severity: "high",
        location: { function: name, line: 2 },
      });

      // Snapshot of AP-STORAGE-001: it checks only for a call, ignoring
      // argument count and the Host requirement that threshold <= extend_to.
      // When the rule validates arguments, update these cases to expect findings.
      const invalid = code.split(call).join(`entry.extend_ttl(${invalidArgs});`);
      expect(invalid).not.toContain(call);
      expect(storageFindings(invalid)).toEqual([]);
    },
  );
});

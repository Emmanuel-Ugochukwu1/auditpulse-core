import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CONTRACT_PATH = path.join(ROOT, "contracts", "TtlStorageVault.rs");

type StorageNamespace = "persistent" | "temporary";

interface TtlEntry {
  value: number;
  expiresAt: number;
}

/**
 * Small ledger-clock model for exercising TTL scenarios without requiring a
 * Soroban host runtime in the TypeScript test environment.
 */
class TtlStorageModel {
  private ledger = 0;
  private readonly entries: Record<
    StorageNamespace,
    Map<string, TtlEntry>
  > = {
    persistent: new Map(),
    temporary: new Map(),
  };
  private readonly archivedPersistent = new Map<string, TtlEntry>();

  set(
    namespace: StorageNamespace,
    key: string,
    value: number,
    ttl: number,
  ): void {
    this.entries[namespace].set(key, {
      value,
      expiresAt: this.ledger + ttl,
    });
  }

  get(namespace: StorageNamespace, key: string): number | undefined {
    const entry = this.entries[namespace].get(key);
    if (!entry) {
      return undefined;
    }
    if (entry.expiresAt <= this.ledger) {
      this.entries[namespace].delete(key);
      if (namespace === "persistent") {
        this.archivedPersistent.set(key, entry);
      }
      return undefined;
    }
    return entry.value;
  }

  isArchivedPersistent(key: string): boolean {
    return this.archivedPersistent.has(key);
  }

  extendTtl(
    namespace: StorageNamespace,
    key: string,
    threshold: number,
    extendTo: number,
  ): void {
    const entry = this.entries[namespace].get(key);
    if (!entry || entry.expiresAt <= this.ledger) {
      return;
    }

    if (entry.expiresAt - this.ledger < threshold) {
      entry.expiresAt = this.ledger + extendTo;
    }
  }

  advanceLedger(count: number): void {
    this.ledger += count;
  }
}

describe("Soroban storage TTL coverage", () => {
  it("uses explicit TTL extensions for persistent and temporary entries", () => {
    const contract = fs.readFileSync(CONTRACT_PATH, "utf-8");
    const findings = new AuditEngine(createDefaultRegistry()).run(contract);

    expect(contract).toContain("env.storage().persistent()");
    expect(contract).toContain("env.storage().temporary()");
    expect(contract).toContain("storage.extend_ttl(&storage_key");
    expect(findings.filter((finding) => finding.id === "AP-STORAGE-001")).toEqual(
      [],
    );
  });

  it("detects unextended persistent and temporary storage access", () => {
    const source = `
      fn write_values(env: Env, key: Symbol, value: u32) {
        env.storage().persistent().set(&key, &value);
        env.storage().temporary().set(&key, &value);
      }
    `;
    const findings = new AuditEngine(createDefaultRegistry()).run(source);

    expect(findings.filter((finding) => finding.id === "AP-STORAGE-001"))
      .toHaveLength(1);
  });

  it.each(["persistent", "temporary"] as const)(
    "%s values can be read before expiration and are absent afterward",
    (namespace) => {
      const store = new TtlStorageModel();
      store.set(namespace, "balance", 42, 3);

      expect(store.get(namespace, "balance")).toBe(42);
      store.advanceLedger(3);
      expect(store.get(namespace, "balance")).toBeUndefined();
    },
  );

  it("distinguishes archived persistent data from expired temporary data", () => {
    const store = new TtlStorageModel();
    store.set("persistent", "record", 10, 1);
    store.set("temporary", "record", 10, 1);
    store.advanceLedger(1);

    expect(store.get("persistent", "record")).toBeUndefined();
    expect(store.get("temporary", "record")).toBeUndefined();
    expect(store.isArchivedPersistent("record")).toBe(true);
  });

  it.each(["persistent", "temporary"] as const)(
    "extends the %s TTL only when its remaining lifetime is below threshold",
    (namespace) => {
      const store = new TtlStorageModel();
      store.set(namespace, "counter", 7, 3);
      store.advanceLedger(1);

      // At the threshold, the entry is not extended.
      store.extendTtl(namespace, "counter", 2, 5);
      store.advanceLedger(1);
      expect(store.get(namespace, "counter")).toBe(7);

      // Once below the threshold, extend_to resets its remaining lifetime.
      store.extendTtl(namespace, "counter", 2, 5);
      store.advanceLedger(4);
      expect(store.get(namespace, "counter")).toBe(7);
      store.advanceLedger(1);
      expect(store.get(namespace, "counter")).toBeUndefined();
    },
  );

  it("does not revive a value after it has expired", () => {
    const store = new TtlStorageModel();
    store.set("temporary", "session", 1, 2);
    store.advanceLedger(2);

    store.extendTtl("temporary", "session", 1, 10);

    expect(store.get("temporary", "session")).toBeUndefined();
  });
});

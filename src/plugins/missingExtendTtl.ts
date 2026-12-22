import type { Rule, ScannedFunction, Vulnerability } from "../types";
import type { AstAwareRule } from "../engine.js";
import { locateLine, sanitizeKeepLines } from "../utils/rust.js";

type StorageKind = "persistent" | "temporary" | "instance";

const KINDS: StorageKind[] = ["persistent", "temporary", "instance"];

/**
 * `env.storage().<kind>().<method>(` chains, including multi-line ones.
 * Group 1 is the storage kind, group 2 the terminal method.
 */
const KIND_CHAIN =
  /\.storage\s*\(\s*\)\s*\.\s*(persistent|temporary|instance)\s*\(\s*\)\s*\.\s*(get|set|has|remove|update|extend_ttl|extend_ttl_to_threshold)\b/g;

const ANY_STORAGE = /\.storage\s*\(\s*\)\s*\./;
const ANY_EXTENSION = /\.(?:extend_ttl|extend_ttl_to_threshold)\s*\(/g;

/**
 * AP-STORAGE-001: ledger entries that are read/written but whose TTL is
 * never extended silently expire (persistent/temporary entries read back
 * as None; instance entries take the whole contract storage with them).
 *
 * The check is per storage kind: extending temporary entries does not
 * keep persistent entries alive, so a file that touches several kinds
 * needs an extension for each kind it touches. An extension through an
 * aliased handle (`let entry = env.storage().persistent();
 * entry.extend_ttl(...)`) cannot be attributed to a kind statically, so
 * it conservatively covers every kind.
 *
 * Comments and string contents are blanked line-preservingly first, so
 * `extend_ttl` mentioned in a comment/string neither triggers nor
 * suppresses a finding, and reported lines stay accurate after block
 * comments.
 */
export class MissingExtendTtlPlugin implements Rule, AstAwareRule {
  id = "AP-STORAGE-001";
  name = "Missing Extend TTL";
  description =
    "Detects ledger storage access (persistent/temporary/instance) whose TTL is never extended for that storage kind, which risks silent data expiry";

  scan(code: string): Vulnerability[] {
    return this.scanCode(code, null);
  }

  scanCode(code: string, functions: ScannedFunction[] | null): Vulnerability[] {
    const clean = sanitizeKeepLines(code);

    const firstAccessAt = new Map<StorageKind, number>();
    const extendedKinds = new Set<StorageKind>();
    const kindExtensionAt = new Set<number>();

    for (const match of clean.matchAll(KIND_CHAIN)) {
      const kind = match[1] as StorageKind;
      const method = match[2] ?? "";
      if (method.startsWith("extend_ttl")) {
        extendedKinds.add(kind);
        // Remember where the terminal `.extend_ttl(` starts so the
        // generic-extension pass below does not double-count it.
        kindExtensionAt.add(
          match.index + match[0].search(/\.\s*extend_ttl/),
        );
      } else if (!firstAccessAt.has(kind)) {
        firstAccessAt.set(kind, match.index);
      }
    }

    // Extensions that are not part of a `.storage().<kind>()` chain go
    // through an aliased handle; their kind is unknown, so they cover all.
    let hasAliasedExtension = false;
    for (const match of clean.matchAll(ANY_EXTENSION)) {
      if (!kindExtensionAt.has(match.index)) {
        hasAliasedExtension = true;
        break;
      }
    }

    if (firstAccessAt.size > 0) {
      if (hasAliasedExtension) {
        return [];
      }
      return KINDS.filter(
        (kind) => firstAccessAt.has(kind) && !extendedKinds.has(kind),
      )
        .map((kind) => ({
          kind,
          index: firstAccessAt.get(kind) ?? 0,
        }))
        .sort((a, b) => a.index - b.index)
        .map(({ kind, index }) => this.finding(kind, clean, index, functions));
    }

    // Storage is touched through a shape we cannot attribute to a kind
    // (e.g. `env.storage().get(...)` in test doubles): keep the original
    // file-level behaviour.
    const generic = ANY_STORAGE.exec(clean);
    if (generic === null || hasAliasedExtension || extendedKinds.size > 0) {
      return [];
    }
    return [this.finding(null, clean, generic.index, functions)];
  }

  private finding(
    kind: StorageKind | null,
    clean: string,
    index: number,
    functions: ScannedFunction[] | null,
  ): Vulnerability {
    const line = clean.slice(0, index).split("\n").length;
    const scope = kind === null ? "Ledger entries" : `${kind} ledger entries`;
    const call =
      kind === null
        ? "env.storage().persistent().extend_ttl(&key, threshold, extend_to)"
        : `env.storage().${kind}().extend_ttl(&key, threshold, extend_to)`;
    return {
      id: "AP-STORAGE-001",
      message:
        `${scope} accessed here are never bumped via extend_ttl; ` +
        "expired persistent/temporary entries read back as None. " +
        `Add ${call} to keep required entries alive.`,
      severity: "high",
      confidence: "medium",
      location: locateLine(functions, line),
      remediation:
        `After reading or writing ${kind ?? "persistent/temporary"} storage, call ${call} ` +
        "or extend_ttl_to_threshold to keep entries alive. Extending a " +
        "different storage kind does not cover these entries.",
    };
  }
}

export default new MissingExtendTtlPlugin();

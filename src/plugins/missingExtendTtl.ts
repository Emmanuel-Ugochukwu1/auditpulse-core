import type { Rule, ScannedFunction, Vulnerability } from "../types";
import type { AstAwareRule } from "../engine.js";
import { locateLine, sanitizeKeepLines } from "../utils/rust.js";

type StorageKind = "persistent" | "temporary" | "instance";

const STORAGE_KINDS: readonly StorageKind[] = [
  "persistent",
  "temporary",
  "instance",
];

const EXTEND_CALL =
  /\.(?:extend_ttl|extend_ttl_to_threshold|get_extended)\s*\(/;

function lineOfOffset(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

export class MissingExtendTtlPlugin implements Rule, AstAwareRule {
  id = "AP-STORAGE-001";
  name = "Missing Extend TTL";
  description =
    "Detects ledger storage access (persistent/temporary instance storage) that is never accompanied by an extend_ttl call, which risks silent data expiry";

  scan(code: string): Vulnerability[] {
    return this.scanCode(code, null);
  }

  /**
   * Checks TTL extension per Soroban storage kind (persistent, temporary,
   * instance) so extending one kind never masks silent expiry in another.
   * Falls back to a generic file-level finding when storage() is accessed
   * without naming a kind.
   */
  scanCode(code: string, functions: ScannedFunction[] | null): Vulnerability[] {
    const clean = sanitizeKeepLines(code);
    const genericStorage = /storage\s*\(\s*\)\s*\./g;
    if (!genericStorage.test(clean)) {
      return [];
    }

    // Track first access line per explicit storage kind and which kinds are extended.
    const firstAccessLine = new Map<StorageKind, number>();
    const extendedKinds = new Set<StorageKind>();
    const kindVars = new Map<string, StorageKind>();

    // Collect local variable bindings such as `let store = env.storage().temporary();`
    const bindingPattern =
      /\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*[\s\S]{0,120}?storage\s*\(\s*\)\s*\.\s*(persistent|temporary|instance)\s*\(\s*\)/g;
    for (const match of clean.matchAll(bindingPattern)) {
      const varName = match[1];
      const kind = match[2] as StorageKind | undefined;
      if (varName && kind) {
        kindVars.set(varName, kind);
      }
    }

    // Record direct `storage().<kind>()` accesses (including multi-line chains).
    const kindAccessPattern =
      /storage\s*\(\s*\)\s*\.\s*(persistent|temporary|instance)\s*\(\s*\)/g;
    for (const match of clean.matchAll(kindAccessPattern)) {
      const kind = match[1] as StorageKind;
      const start = match.index ?? 0;
      const line = lineOfOffset(clean, start);
      if (!firstAccessLine.has(kind)) {
        firstAccessLine.set(kind, line);
      }

      // Inspect the chained statement through `;` (capped to avoid runaway matches).
      const tail = clean.slice(start + match[0].length);
      const semi = tail.indexOf(";");
      const stmt = semi >= 0 ? tail.slice(0, Math.min(semi, 240)) : tail.slice(0, 240);
      if (EXTEND_CALL.test(stmt)) {
        extendedKinds.add(kind);
      }
    }

    // Record `varName.extend_ttl(...)` / `varName.extend_ttl_to_threshold(...)` / `varName.get_extended(...)`.
    for (const [varName, kind] of kindVars.entries()) {
      const varExtend = new RegExp(
        `\\b${varName}\\s*\\.\\s*(?:extend_ttl|extend_ttl_to_threshold|get_extended)\\s*\\(`,
      );
      if (varExtend.test(clean)) {
        extendedKinds.add(kind);
      }
    }

    // Direct unclassified `storage().extend_ttl(...)` covers all kinds for compatibility.
    const genericExtend =
      /storage\s*\(\s*\)\s*\.\s*(?:extend_ttl|extend_ttl_to_threshold|get_extended)\s*\(/;
    if (genericExtend.test(clean)) {
      return [];
    }

    // If explicit storage kinds were used, report each kind missing its own TTL bump.
    if (firstAccessLine.size > 0) {
      const findings: Vulnerability[] = [];
      for (const kind of STORAGE_KINDS) {
        const line = firstAccessLine.get(kind);
        if (line === undefined || extendedKinds.has(kind)) {
          continue;
        }
        findings.push({
          id: "AP-STORAGE-001",
          message: `Ledger entries in ${kind} storage accessed here are never bumped via extend_ttl; expired ${kind} entries read back as None. Add env.storage().${kind}().extend_ttl(...) to keep required entries alive.`,
          severity: "high",
          confidence: "medium",
          location: locateLine(functions, line),
          remediation: `After reading or writing ${kind} storage, call env.storage().${kind}().extend_ttl(...) or extend_ttl_to_threshold to keep entries alive.`,
        });
      }
      return findings;
    }

    // Fallback: storage() accessed without naming persistent/temporary/instance.
    if (EXTEND_CALL.test(clean)) {
      return [];
    }
    const lineIndex = clean
      .split("\n")
      .findIndex((value) => /storage\s*\(\s*\)\s*\./.test(value));
    if (lineIndex >= 0) {
      return [
        {
          id: "AP-STORAGE-001",
          message:
            "Ledger entries accessed here are never bumped via extend_ttl; expired persistent/temporary entries read back as None. Add env.storage().extend_ttl(...) to keep required entries alive.",
          severity: "high",
          confidence: "medium",
          location: locateLine(functions, lineIndex + 1),
          remediation:
            "After reading or writing persistent/temporary storage, call env.storage().persistent().extend_ttl(&key, threshold, extend_to) or extend_ttl_to_threshold to keep entries alive.",
        },
      ];
    }

    return [];
  }
}

export default new MissingExtendTtlPlugin();

import type { Rule, ScannedFunction, Vulnerability } from "../types";
import type { AstAwareRule } from "../engine.js";
import { locateLine, sanitizeKeepLines } from "../utils/rust.js";

const STORAGE_KINDS = ["persistent", "temporary", "instance"] as const;
type StorageKind = (typeof STORAGE_KINDS)[number];

const ACCESS_METHODS = new Set([
  "set",
  "get",
  "try_get",
  "remove",
  "has",
  "update",
  "get_ttl",
]);
const EXTEND_METHODS = new Set([
  "extend_ttl",
  "extend_ttl_to_threshold",
  "get_extended",
]);

interface KindUsage {
  firstAccessLine: number | null;
  extended: boolean;
}

/**
 * True when `storage()` is used without a `.persistent()` / `.temporary()` /
 * `.instance()` qualifier (legacy or shorthand calls).
 */
const BARE_STORAGE = /storage\s*\(\s*\)\s*\.\s*(?!persistent\s*\(|temporary\s*\(|instance\s*\()([A-Za-z_]\w*)\s*\(/g;

const KIND_CALL =
  /storage\s*\(\s*\)\s*\.\s*(persistent|temporary|instance)\s*\(\s*\)/g;

const METHOD_AFTER = /^\s*\.\s*([A-Za-z_]\w*)\s*\(/;

const BINDING =
  /let(?:\s+mut)?\s+([A-Za-z_]\w*)\s*=\s*[^;]*?storage\s*\(\s*\)\s*\.\s*(persistent|temporary|instance)\s*\(\s*\)\s*;/g;

export class MissingExtendTtlPlugin implements Rule, AstAwareRule {
  id = "AP-STORAGE-001";
  name = "Missing Extend TTL";
  description =
    "Detects ledger storage access (persistent/temporary/instance storage) that is never accompanied by an extend_ttl call for that same storage kind, which risks silent data expiry";

  scan(code: string): Vulnerability[] {
    return this.scanCode(code, null);
  }

  /**
   * Findings are per storage kind: extending persistent TTL does not cover
   * temporary (or instance) entries in the same file. The reported line is
   * the first data access of a kind that was never bumped. With the shared
   * AST extraction available, the enclosing function and its fn-keyword
   * column are attached.
   */
  scanCode(code: string, functions: ScannedFunction[] | null): Vulnerability[] {
    const clean = sanitizeKeepLines(code);
    const usage = emptyUsage();

    recordKindCalls(clean, usage);
    recordBindings(clean, usage);
    recordBareStorage(clean, usage);

    const findings: Vulnerability[] = [];
    for (const kind of STORAGE_KINDS) {
      const info = usage[kind];
      if (info.firstAccessLine === null || info.extended) {
        continue;
      }
      findings.push({
        id: "AP-STORAGE-001",
        message:
          `Ledger entries in ${kind} storage are accessed here without a matching ${kind} extend_ttl; expired entries read back as None. Extending a different storage kind (for example persistent when temporary was written) does not keep these entries alive.`,
        severity: "high",
        confidence: "medium",
        location: locateLine(functions, info.firstAccessLine),
        remediation:
          `After reading or writing ${kind} storage, call env.storage().${kind}().extend_ttl(...) or extend_ttl_to_threshold to keep entries alive.`,
      });
    }

    return findings.sort((a, b) => a.location.line - b.location.line);
  }
}

function emptyUsage(): Record<StorageKind, KindUsage> {
  return {
    persistent: { firstAccessLine: null, extended: false },
    temporary: { firstAccessLine: null, extended: false },
    instance: { firstAccessLine: null, extended: false },
  };
}

function lineOf(text: string, index: number): number {
  return text.slice(0, index).split("\n").length;
}

function noteAccess(usage: Record<StorageKind, KindUsage>, kind: StorageKind, line: number): void {
  if (usage[kind].firstAccessLine === null) {
    usage[kind].firstAccessLine = line;
  }
}

function recordKindCalls(clean: string, usage: Record<StorageKind, KindUsage>): void {
  KIND_CALL.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = KIND_CALL.exec(clean)) !== null) {
    const kind = match[1] as StorageKind;
    const after = clean.slice(match.index + match[0].length);
    const method = after.match(METHOD_AFTER)?.[1];
    const line = lineOf(clean, match.index);
    if (method && EXTEND_METHODS.has(method)) {
      usage[kind].extended = true;
    } else if (method && ACCESS_METHODS.has(method)) {
      noteAccess(usage, kind, line);
    }
  }
}

function recordBindings(clean: string, usage: Record<StorageKind, KindUsage>): void {
  BINDING.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = BINDING.exec(clean)) !== null) {
    const ident = match[1];
    const kind = match[2] as StorageKind;
    const useRe = new RegExp(
      `\\b${ident}\\s*\\.\\s*([A-Za-z_]\\w*)\\s*\\(`,
      "g",
    );
    let use: RegExpExecArray | null;
    while ((use = useRe.exec(clean)) !== null) {
      const method = use[1];
      const line = lineOf(clean, use.index);
      if (EXTEND_METHODS.has(method)) {
        usage[kind].extended = true;
      } else if (ACCESS_METHODS.has(method)) {
        noteAccess(usage, kind, line);
      }
    }
  }
}

function recordBareStorage(clean: string, usage: Record<StorageKind, KindUsage>): void {
  // A call like env.storage().get(...) (no kind) is treated as persistent,
  // matching Soroban's historical default and the previous file-level rule.
  BARE_STORAGE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = BARE_STORAGE.exec(clean)) !== null) {
    const method = match[1];
    const line = lineOf(clean, match.index);
    if (EXTEND_METHODS.has(method)) {
      usage.persistent.extended = true;
    } else if (ACCESS_METHODS.has(method)) {
      noteAccess(usage, "persistent", line);
    }
  }
}

export default new MissingExtendTtlPlugin();

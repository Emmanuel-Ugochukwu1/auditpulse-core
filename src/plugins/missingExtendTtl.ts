import type { Rule, ScannedFunction, Vulnerability } from "../types";
import type { AstAwareRule } from "../engine.js";
import { locateLine, sanitizeKeepLines } from "../utils/rust.js";
import {
  analyzeMacroBoundaries,
  macroInvocationOffsets,
} from "../utils/macroBoundaries.js";

type StorageKind = "persistent" | "temporary" | "instance";
const KINDS: StorageKind[] = ["persistent", "temporary", "instance"];

const ACCESS_METHOD = "(?:get|set|has|remove|update|try_get|try_update)";
const EXTEND_METHOD = "(?:extend_ttl|extend_ttl_to_threshold|get_extended)";

interface Occurrence {
  kind: StorageKind | null;
  /** 1-based line in the original source. */
  line: number;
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
   * Per storage kind (issue #3): a kind (persistent, temporary, instance)
   * that is accessed but never has its TTL extended produces one finding at
   * the first access of that kind. Extending one kind does not cover
   * another. Extensions performed through a local `macro_rules!` wrapper
   * count when that wrapper is invoked; an `extend_ttl` that only appears
   * inside an uninvoked macro definition does not. When an access or an
   * extension cannot be attributed to a kind, the rule falls back to the
   * original file-level check so unusual code is not reported spuriously.
   */
  scanCode(code: string, functions: ScannedFunction[] | null): Vulnerability[] {
    const clean = sanitizeKeepLines(code);
    const macros = analyzeMacroBoundaries(code);
    const lines = clean.split("\n");

    // Lines inside macro_rules! definitions are excluded from direct
    // analysis; invoked TTL wrappers contribute their expansion instead.
    const inDef = new Array<boolean>(lines.length).fill(false);
    const defNames: { name: string; text: string }[] = [];
    for (const [start, end] of macros.definitionRanges) {
      const startLine = clean.slice(0, start).split("\n").length - 1;
      const endLine = clean.slice(0, end).split("\n").length - 1;
      for (let i = startLine; i <= endLine && i < lines.length; i++) inDef[i] = true;
      const text = clean.slice(start, end);
      defNames.push({
        name: /macro_rules!\s+([A-Za-z_]\w*)/.exec(text)?.[1] ?? "",
        text,
      });
    }
    const outside = lines.map((l, i) => (inDef[i] ? "" : l));
    const outsideText = outside.join("\n");

    const invokedTtl = [...macros.ttlMacros].filter(
      (name) => macroInvocationOffsets(outsideText, new Set([name])).length > 0,
    );
    // Include definitions of invoked TTL wrappers and of wrappers that
    // reach them transitively (their expansions run when invoked).
    const extra: string[] = [];
    if (invokedTtl.length > 0) {
      for (const d of defNames) {
        if (macros.ttlMacros.has(d.name)) extra.push(d.text);
      }
    }

    const analysisLines = outside.concat(extra.join("\n").split("\n"));
    const flat = flatten(analysisLines);
    if (!/storage\s*\(\s*\)\s*\./.test(flat.text)) {
      return [];
    }

    const bindings = storageBindings(flat.text);
    const accesses: Occurrence[] = [];
    const extensions: Occurrence[] = [];

    const chain = (method: string) =>
      new RegExp(
        `storage\\s*\\(\\s*\\)\\s*\\.\\s*(?:(persistent|temporary|instance)\\s*\\(\\s*\\)\\s*\\.\\s*)?(${method})\\s*\\(`,
        "g",
      );

    for (const m of flat.text.matchAll(chain(ACCESS_METHOD))) {
      accesses.push({
        kind: (m[1] as StorageKind | undefined) ?? null,
        line: flat.lineOf(m.index ?? 0),
      });
    }
    for (const m of flat.text.matchAll(chain(EXTEND_METHOD))) {
      extensions.push({
        kind: (m[1] as StorageKind | undefined) ?? null,
        line: flat.lineOf(m.index ?? 0),
      });
    }
    for (const [name, kind] of bindings) {
      const acc = new RegExp(`\\b${name}\\s*\\.\\s*${ACCESS_METHOD}\\s*\\(`, "g");
      for (const m of flat.text.matchAll(acc)) {
        accesses.push({ kind, line: flat.lineOf(m.index ?? 0) });
      }
      const ext = new RegExp(`\\b${name}\\s*\\.\\s*${EXTEND_METHOD}\\s*\\(`, "g");
      for (const m of flat.text.matchAll(ext)) {
        extensions.push({ kind, line: flat.lineOf(m.index ?? 0) });
      }
    }

    // extend_ttl calls whose receiver we could not attribute at all.
    const allExtends = [
      ...flat.text.matchAll(
        new RegExp(`\\.?\\s*\\b${EXTEND_METHOD}\\s*\\(`, "g"),
      ),
    ].length;
    const unattributedExtend = allExtends > extensions.length;

    if (accesses.length === 0) {
      return [];
    }

    const unknown =
      unattributedExtend ||
      accesses.some((a) => a.kind === null) ||
      extensions.some((e) => e.kind === null);

    if (unknown) {
      if (extensions.length > 0 || allExtends > 0) return [];
      const first = accesses.reduce((a, b) => (a.line <= b.line ? a : b));
      return [finding(functions, first.line, null)];
    }

    const extended = new Set(extensions.map((e) => e.kind));
    const out: Vulnerability[] = [];
    for (const kind of KINDS) {
      const first = accesses
        .filter((a) => a.kind === kind)
        .sort((a, b) => a.line - b.line)[0];
      if (!first || extended.has(kind)) continue;
      out.push(finding(functions, first.line, kind));
    }
    return out;
  }
}

/** Collapses whitespace runs to single spaces while mapping offsets to lines. */
function flatten(lines: string[]): {
  text: string;
  lineOf(offset: number): number;
} {
  let text = "";
  const lineAt: number[] = [];
  let pendingSpace = false;
  lines.forEach((line, idx) => {
    for (const ch of line) {
      if (/\s/.test(ch)) {
        pendingSpace = text.length > 0;
        continue;
      }
      if (pendingSpace) {
        text += " ";
        lineAt.push(idx + 1);
        pendingSpace = false;
      }
      text += ch;
      lineAt.push(idx + 1);
    }
    pendingSpace = text.length > 0;
  });
  return {
    text,
    lineOf: (offset) => lineAt[Math.min(offset, lineAt.length - 1)] ?? 1,
  };
}

/** Locals bound to a storage handle: `let s = env.storage().persistent();` */
function storageBindings(flat: string): Map<string, StorageKind | null> {
  const map = new Map<string, StorageKind | null>();
  const re =
    /\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*=\s*[^;=]*?storage\s*\(\s*\)\s*(?:\.\s*(persistent|temporary|instance)\s*\(\s*\))?\s*;/g;
  for (const m of flat.matchAll(re)) {
    map.set(m[1] ?? "", (m[2] as StorageKind | undefined) ?? null);
  }
  return map;
}

function finding(
  functions: ScannedFunction[] | null,
  line: number,
  kind: StorageKind | null,
): Vulnerability {
  return {
    id: "AP-STORAGE-001",
    message:
      kind === null
        ? "Ledger entries accessed here are never bumped via extend_ttl; expired persistent/temporary entries read back as None. Add env.storage().extend_ttl(...) to keep required entries alive."
        : `${kind[0]!.toUpperCase()}${kind.slice(1)} storage entries accessed here are never bumped via extend_ttl for ${kind} storage; extending another storage kind does not keep them alive, and expired persistent/temporary entries read back as None.`,
    severity: "high",
    confidence: "medium",
    location: locateLine(functions, line),
    remediation:
      kind === null
        ? "After reading or writing persistent/temporary storage, call env.storage().persistent().extend_ttl(&key, threshold, extend_to) or extend_ttl_to_threshold to keep entries alive."
        : `After reading or writing ${kind} storage, call env.storage().${kind}().extend_ttl(...) to keep those entries alive.`,
  };
}

export default new MissingExtendTtlPlugin();

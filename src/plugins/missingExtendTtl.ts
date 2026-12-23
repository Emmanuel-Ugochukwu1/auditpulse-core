import type { Rule, ScannedFunction, Vulnerability } from "../types";
import type { AstAwareRule } from "../engine.js";
import { locateLine, sanitizeKeepLines } from "../utils/rust.js";
import { analyzeMacroBoundaries } from "../utils/macroBoundaries.js";

type StorageKind = "persistent" | "temporary" | "instance";
const KINDS: StorageKind[] = ["persistent", "temporary", "instance"];

const ACCESS_METHOD = "(?:get|set|has|remove|update|try_get|try_update)";
const EXTEND_METHOD = "(?:extend_ttl|extend_ttl_to_threshold|get_extended)";
/** Optional turbofish, e.g. `get::<_, u32>(` or `get::<Vec<u32>>(` (flattened). */
const TURBOFISH = "(?:\\s*::\\s*<(?:[^<>]|<[^<>]*>)*>)?";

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
   * another. Local `macro_rules!` wrappers are analyzed through their
   * definitions, but only when they are reachable from an actual
   * invocation; definitions that are never invoked contribute nothing. A
   * finding inside a macro definition is reported at the definition's own
   * line, so locations always point into the input. Storage-handle bindings
   * (`let s = env.storage().persistent();`) are scoped to their declaring
   * block. When an access or an extension cannot be attributed to a kind,
   * the rule falls back to the original file-level check so unusual code is
   * not reported spuriously.
   */
  scanCode(code: string, functions: ScannedFunction[] | null): Vulnerability[] {
    const clean = sanitizeKeepLines(code);
    const macros = analyzeMacroBoundaries(code);
    const lines = clean.split("\n");

    // Lines inside macro_rules! definitions are excluded from direct
    // analysis; definitions reachable from invocations are restored below.
    const defs = macros.definitionRanges.map(([start, end]) => {
      const startLine = clean.slice(0, start).split("\n").length - 1;
      const endLine = clean.slice(0, end).split("\n").length - 1;
      const text = clean.slice(start, end);
      return {
        name: /macro_rules!\s+([A-Za-z_]\w*)/.exec(text)?.[1] ?? "",
        start,
        end,
        startLine,
        endLine,
        text,
      };
    });
    const inDef = new Array<boolean>(lines.length).fill(false);
    for (const d of defs) {
      for (let i = d.startLine; i <= d.endLine && i < lines.length; i++) inDef[i] = true;
    }
    const analyzed = lines.map((l, i) => (inDef[i] ? "" : l));

    // Macros invoked from real code, closed transitively over invocations
    // inside the expansions of reachable definitions.
    const reachable = new Set<string>();
    const queue = invocations(analyzed.join("\n"));
    while (queue.length > 0) {
      const name = queue.pop()!;
      if (reachable.has(name)) continue;
      const matching = defs.filter((d) => d.name === name);
      if (matching.length === 0) continue;
      reachable.add(name);
      for (const d of matching) queue.push(...invocations(d.text));
    }
    for (const d of defs) {
      if (!reachable.has(d.name)) continue;
      for (let i = d.startLine; i <= d.endLine && i < lines.length; i++) {
        analyzed[i] = lines[i] ?? "";
      }
    }

    const flat = flatten(analyzed);
    if (!/storage\s*\(\s*\)\s*\./.test(flat.text)) {
      return [];
    }

    const bindings = storageBindings(flat.text);
    const accesses: Occurrence[] = [];
    const extensions: Occurrence[] = [];

    const chain = (method: string) =>
      new RegExp(
        `storage\\s*\\(\\s*\\)\\s*\\.\\s*(?:(persistent|temporary|instance)\\s*\\(\\s*\\)\\s*\\.\\s*)?(${method})${TURBOFISH}\\s*\\(`,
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
    for (const b of bindings) {
      const inScope = (offset: number): boolean =>
        offset >= b.from && offset < b.to;
      const acc = new RegExp(`\\b${b.name}\\s*\\.\\s*${ACCESS_METHOD}${TURBOFISH}\\s*\\(`, "g");
      for (const m of flat.text.matchAll(acc)) {
        if (!inScope(m.index ?? 0) || shadowed(bindings, b, m.index ?? 0)) continue;
        accesses.push({ kind: b.kind, line: flat.lineOf(m.index ?? 0) });
      }
      const ext = new RegExp(`\\b${b.name}\\s*\\.\\s*${EXTEND_METHOD}${TURBOFISH}\\s*\\(`, "g");
      for (const m of flat.text.matchAll(ext)) {
        if (!inScope(m.index ?? 0) || shadowed(bindings, b, m.index ?? 0)) continue;
        extensions.push({ kind: b.kind, line: flat.lineOf(m.index ?? 0) });
      }
    }

    // extend_ttl calls whose receiver we could not attribute at all.
    const allExtends = [
      ...flat.text.matchAll(
        new RegExp(`\\.?\\s*\\b${EXTEND_METHOD}${TURBOFISH}\\s*\\(`, "g"),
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

/** Names of macros invoked in `text` (excluding `macro_rules!` itself). */
function invocations(text: string): string[] {
  const names: string[] = [];
  for (const m of text.matchAll(/\b([A-Za-z_]\w*)\s*!\s*[({[]/g)) {
    if (m[1] !== "macro_rules") names.push(m[1] ?? "");
  }
  return names;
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

interface Binding {
  name: string;
  kind: StorageKind | null;
  /** Offset of the binding itself. */
  at: number;
  /** Scope: from the binding to the end of its declaring block. */
  from: number;
  to: number;
  /** Start of the declaring block, to compare nesting depth. */
  blockStart: number;
}

/**
 * Locals bound to a storage handle: `let s = env.storage().persistent();`,
 * each limited to the block that declares it.
 */
function storageBindings(flat: string): Binding[] {
  const out: Binding[] = [];
  const re =
    /\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*=\s*[^;=]*?storage\s*\(\s*\)\s*(?:\.\s*(persistent|temporary|instance)\s*\(\s*\))?\s*;/g;
  for (const m of flat.matchAll(re)) {
    const at = m.index ?? 0;
    // Innermost enclosing block.
    let depth = 0;
    let blockStart = -1;
    for (let i = at; i >= 0; i--) {
      const ch = flat[i];
      if (ch === "}") depth++;
      else if (ch === "{") {
        if (depth === 0) {
          blockStart = i;
          break;
        }
        depth--;
      }
    }
    let to = flat.length;
    if (blockStart >= 0) {
      let d = 0;
      for (let i = blockStart; i < flat.length; i++) {
        const ch = flat[i];
        if (ch === "{") d++;
        else if (ch === "}") {
          d--;
          if (d === 0) {
            to = i;
            break;
          }
        }
      }
    }
    out.push({
      name: m[1] ?? "",
      kind: (m[2] as StorageKind | undefined) ?? null,
      at,
      from: at,
      to,
      blockStart,
    });
  }
  return out;
}

/**
 * True when another binding of the same name declared after `b` but before
 * `offset` is in scope at `offset` (it shadows `b`).
 */
function shadowed(bindings: Binding[], b: Binding, offset: number): boolean {
  return bindings.some(
    (o) =>
      o !== b &&
      o.name === b.name &&
      o.at > b.at &&
      o.at <= offset &&
      offset >= o.from &&
      offset < o.to,
  );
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

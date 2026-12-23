import type { ScannedFunction } from "../types";
import { blankStringContents, removeCommentsKeepLines } from "./rust.js";

/**
 * Macro-boundary recognition for issue #2.
 *
 * Soroban contracts often express authorization through macros instead of a
 * literal `require_auth` call:
 *
 * - attribute (procedural) macros such as OpenZeppelin's `#[only_owner]`,
 *   `#[only_admin]`, `#[only_role(..)]` and `#[only_any_role(..)]`, which
 *   expand to a `require_auth` placed ahead of the function body;
 * - local `macro_rules!` wrappers whose expansion performs
 *   `require_auth`/`require_auth_for_args`, directly or through another
 *   local macro.
 *
 * Neither form leaves the text `require_auth(` inside the function body, so
 * rules that only look for that text report authorized functions. This
 * module recognizes both forms and records, per function, where in the body
 * an authorization introduced by a macro takes effect, so ordering-sensitive
 * rules keep their "a check after the operation does not gate it" semantics.
 *
 * Limits: only macros defined in the same file are followed (an imported
 * macro's expansion is invisible), and attribute recognition is limited to
 * the known authorization attribute names listed below.
 */

/** Authorization attributes that expand to a require_auth before the body. */
const AUTH_ATTRIBUTE =
  /(?:^|[^\w:])(?:[A-Za-z_]\w*\s*::\s*)*(only_owner|only_admin|only_role|only_any_role)\b/;

const AUTH_CALL = /\brequire_auth(?:_for_args)?\s*\(/;
const TTL_CALL = /\.\s*(?:extend_ttl|extend_ttl_to_threshold|get_extended)\s*\(/;

interface MacroDef {
  name: string;
  /** Expansion text of every rule arm, joined. */
  expansion: string;
  start: number;
  end: number;
}

export interface MacroBoundaries {
  /** Local macros whose expansion performs require_auth (transitively). */
  authMacros: Set<string>;
  /** Local macros whose expansion extends a storage TTL (transitively). */
  ttlMacros: Set<string>;
  /** [start, end) offsets of every macro_rules! definition. */
  definitionRanges: [number, number][];
  /** Source with comments blanked and line layout preserved. */
  clean: string;
}

function matchingClose(text: string, open: number): number {
  const opener = text[open];
  const closer = opener === "{" ? "}" : opener === "(" ? ")" : "]";
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    const ch = text[i];
    if (ch === opener) depth++;
    else if (ch === closer) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return text.length - 1;
}

/** Collects local macro_rules! definitions with their expansion text. */
function collectMacroDefs(clean: string): MacroDef[] {
  const defs: MacroDef[] = [];
  const re = /\bmacro_rules!\s+([A-Za-z_]\w*)\s*([({[])/g;
  for (const m of clean.matchAll(re)) {
    const open = (m.index ?? 0) + m[0].length - 1;
    const close = matchingClose(clean, open);
    const inner = clean.slice(open + 1, close);
    // Expansion sides are the token trees that follow "=>".
    const parts: string[] = [];
    const arrow = /=>\s*([({[])/g;
    for (const a of inner.matchAll(arrow)) {
      const o = (a.index ?? 0) + a[0].length - 1;
      const c = matchingClose(inner, o);
      parts.push(inner.slice(o + 1, c));
    }
    defs.push({
      name: m[1] ?? "",
      expansion: parts.join("\n"),
      start: m.index ?? 0,
      end: close + 1,
    });
  }
  return defs;
}

function invokedMacros(text: string): string[] {
  const names: string[] = [];
  for (const m of text.matchAll(/\b([A-Za-z_]\w*)\s*!\s*[({[]/g)) {
    const name = m[1] ?? "";
    if (name !== "macro_rules") names.push(name);
  }
  return names;
}

function closeTransitively(
  defs: MacroDef[],
  direct: (expansion: string) => boolean,
): Set<string> {
  const set = new Set<string>();
  for (const d of defs) if (direct(d.expansion)) set.add(d.name);
  let changed = true;
  while (changed) {
    changed = false;
    for (const d of defs) {
      if (set.has(d.name)) continue;
      if (invokedMacros(d.expansion).some((n) => set.has(n))) {
        set.add(d.name);
        changed = true;
      }
    }
  }
  return set;
}

export function analyzeMacroBoundaries(code: string): MacroBoundaries {
  const clean = removeCommentsKeepLines(code);
  // Literal contents are blanked (offsets preserved) so that delimiters or
  // call text inside strings, e.g. `let marker = "{";`, are not mistaken
  // for structure or executed calls.
  const defs = collectMacroDefs(blankStringContents(clean));
  return {
    authMacros: closeTransitively(defs, (e) => AUTH_CALL.test(e)),
    ttlMacros: closeTransitively(defs, (e) => TTL_CALL.test(e)),
    definitionRanges: defs.map((d) => [d.start, d.end] as [number, number]),
    clean,
  };
}

/** Offsets (within `text`) of invocations of any macro in `names`. */
export function macroInvocationOffsets(text: string, names: Set<string>): number[] {
  if (names.size === 0) return [];
  const out: number[] = [];
  for (const m of text.matchAll(/\b([A-Za-z_]\w*)\s*!\s*[({[]/g)) {
    if (names.has(m[1] ?? "")) out.push(m.index ?? 0);
  }
  return out;
}

/**
 * Text of the outer attributes attached to the function whose `fn` keyword
 * is on 1-based `line`, or "" when there are none. Walks backwards over
 * stacked attributes, including multi-line ones, skipping blank lines,
 * doc comments (already blanked) and visibility/qualifier keywords.
 */
export function leadingAttributes(clean: string, fn: ScannedFunction): string {
  const lines = clean.split("\n");
  const fnLine = lines[fn.line - 1] ?? "";
  // Text before `fn` on its own line, e.g. "#[only_owner] pub ".
  const fnIdx = fnLine.search(/\bfn\b/);
  let collected = fnIdx > 0 ? fnLine.slice(0, fnIdx) : "";
  let i = fn.line - 2;
  while (i >= 0) {
    const t = (lines[i] ?? "").trim();
    if (t === "") {
      i--;
      continue;
    }
    if (t.endsWith("]") || t.startsWith("#")) {
      // Gather the whole attribute, which may span several lines.
      let j = i;
      let text = lines[i] ?? "";
      while (j > 0 && !/^\s*#!?\[/.test(lines[j] ?? "")) {
        j--;
        text = (lines[j] ?? "") + "\n" + text;
      }
      if (!/^\s*#!?\[/.test(lines[j] ?? "")) break;
      collected = text + "\n" + collected;
      i = j - 1;
      continue;
    }
    break;
  }
  return collected;
}

export function hasAuthAttribute(attributes: string): boolean {
  // Simpler and robust: scan each attribute chunk.
  const chunks = attributes.split(/#!?\[/).slice(1);
  return chunks.some((c) => AUTH_ATTRIBUTE.test(c.replace(/\]\s*$/, "")));
}

/** Annotates functions with the macro boundaries visible in `code`. */
export function annotateMacroBoundaries(
  code: string,
  fns: ScannedFunction[],
): ScannedFunction[] {
  const ctx = analyzeMacroBoundaries(code);
  return fns.map((fn) => ({
    ...fn,
    authAttribute: hasAuthAttribute(leadingAttributes(ctx.clean, fn)),
    authMacros: [...ctx.authMacros],
  }));
}

/**
 * Offset of the first authorization in `body` that a macro introduces, or
 * null. An authorization attribute applies from the start of the body.
 */
export function macroAuthOffset(fn: ScannedFunction, body: string): number | null {
  const offsets: number[] = [];
  if (fn.authAttribute) offsets.push(0);
  if (fn.authMacros && fn.authMacros.length > 0) {
    offsets.push(...macroInvocationOffsets(body, new Set(fn.authMacros)));
  }
  return offsets.length === 0 ? null : Math.min(...offsets);
}

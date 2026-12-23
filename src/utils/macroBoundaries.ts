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
 * Macro credit is deliberately conservative, because crediting a check that
 * does not actually run hides a real finding:
 *
 * - only the outer path of an attribute counts (`#[cfg_attr(.., only_owner)]`
 *   and `#[doc = "only_owner"]` are not authorization attributes);
 * - string and character literal contents are ignored everywhere;
 * - a multi-arm macro only authorizes an invocation when the selected arm is
 *   known, or when every arm that could be selected authorizes;
 * - an invocation is resolved to the definition visible at its position
 *   (lexical `macro_rules!` scoping); when that cannot be decided, every
 *   candidate definition must authorize;
 * - macro names defined more than once in the file and called from inside
 *   another macro's expansion are not followed transitively;
 * - invocations written inside a nested `macro_rules!` definition, or inside
 *   a string literal, are not executed code and are ignored.
 *
 * Limits: only macros defined in the same file are followed (an imported
 * macro's expansion is invisible), and attribute recognition is limited to
 * the known authorization attribute names listed below.
 */

/** Authorization attributes that expand to a require_auth before the body. */
const AUTH_ATTRIBUTES = new Set([
  "only_owner",
  "only_admin",
  "only_role",
  "only_any_role",
]);

const AUTH_CALL = /\brequire_auth(?:_for_args)?\s*\(/;
const TTL_CALL = /\.\s*(?:extend_ttl|extend_ttl_to_threshold|get_extended)\s*\(/;

interface MacroArm {
  /** Matcher token tree, delimiters included. */
  pattern: string;
  expansion: string;
}

interface MacroDef {
  name: string;
  arms: MacroArm[];
  /** Expansion text of every rule arm, joined. */
  expansion: string;
  start: number;
  end: number;
  /** Enclosing block of the definition: index of its `{`, or -1 for the file. */
  scopeOpen: number;
  /** End of the enclosing block (exclusive), or the source length. */
  scopeEnd: number;
  exported: boolean;
}

interface BlockIndex {
  /** For every offset, index of the innermost `{` containing it (-1 = file). */
  openAt: Int32Array;
  /** Closing `}` index of each `{` (or length when unterminated). */
  closeOf: Map<number, number>;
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
  /** Source with comments and literal contents blanked, offsets preserved. */
  text: string;
  defs: MacroDef[];
  blocks: BlockIndex;
}

function indexBlocks(text: string): BlockIndex {
  const openAt = new Int32Array(text.length + 1).fill(-1);
  const closeOf = new Map<number, number>();
  const stack: number[] = [];
  for (let i = 0; i < text.length; i++) {
    openAt[i] = stack.length > 0 ? stack[stack.length - 1]! : -1;
    const ch = text[i];
    if (ch === "{") stack.push(i);
    else if (ch === "}" && stack.length > 0) {
      closeOf.set(stack.pop()!, i);
    }
  }
  openAt[text.length] = stack.length > 0 ? stack[stack.length - 1]! : -1;
  return { openAt, closeOf };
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

/** End (exclusive) of the balanced group starting at `open`. */
function groupEnd(text: string, open: number): number {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    const ch = text[i]!;
    if ("({[".includes(ch)) depth++;
    else if (')}]'.includes(ch)) {
      depth--;
      if (depth === 0) return i + 1;
    }
  }
  return text.length;
}

/** Splits a macro_rules! body into its `(pattern) => { expansion }` arms. */
function parseArms(inner: string): MacroArm[] {
  const arms: MacroArm[] = [];
  let i = 0;
  while (i < inner.length) {
    while (i < inner.length && /[\s;]/.test(inner[i]!)) i++;
    if (i >= inner.length) break;
    if (!"({[".includes(inner[i]!)) {
      i++;
      continue;
    }
    const pEnd = groupEnd(inner, i);
    const pattern = inner.slice(i, pEnd);
    const arrow = /^\s*=>\s*/.exec(inner.slice(pEnd));
    if (!arrow) {
      i = pEnd;
      continue;
    }
    let j = pEnd + arrow[0].length;
    let expansion = "";
    if (j < inner.length && "({[".includes(inner[j]!)) {
      const eEnd = groupEnd(inner, j);
      expansion = inner.slice(j + 1, eEnd - 1);
      j = eEnd;
    } else {
      j++;
    }
    arms.push({ pattern, expansion });
    i = j;
  }
  return arms;
}

/** Collects local macro_rules! definitions with their arms and scope. */
function collectMacroDefs(text: string, blocks: BlockIndex): MacroDef[] {
  const defs: MacroDef[] = [];
  const re = /\bmacro_rules!\s+([A-Za-z_]\w*)\s*([({[])/g;
  for (const m of text.matchAll(re)) {
    const start = m.index ?? 0;
    const open = start + m[0].length - 1;
    const close = matchingClose(text, open);
    const arms = parseArms(text.slice(open + 1, close));
    const scopeOpen = blocks.openAt[start] ?? -1;
    const scopeEnd =
      scopeOpen < 0 ? text.length : (blocks.closeOf.get(scopeOpen) ?? text.length);
    // `#[macro_export]` among the attributes right before the definition.
    const before = text.slice(Math.max(0, start - 200), start);
    const exported =
      /#\s*\[\s*macro_export\b[^\]]*\]\s*(?:#\s*\[[^\]]*\]\s*)*$/.test(before);
    defs.push({
      name: m[1] ?? "",
      arms,
      expansion: arms.map((a) => a.expansion).join("\n"),
      start,
      end: close + 1,
      scopeOpen,
      scopeEnd,
      exported,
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
  const text = blankStringContents(clean);
  const blocks = indexBlocks(text);
  const defs = collectMacroDefs(text, blocks);
  return {
    authMacros: closeTransitively(defs, (e) => AUTH_CALL.test(e)),
    ttlMacros: closeTransitively(defs, (e) => TTL_CALL.test(e)),
    definitionRanges: defs.map((d) => [d.start, d.end] as [number, number]),
    clean,
    text,
    defs,
    blocks,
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

// ---------------------------------------------------------------------------
// Authorization resolution
// ---------------------------------------------------------------------------

function normalizeTokens(s: string): string {
  return s.replace(/\s+/g, "");
}

/** Whether an arm's matcher is a fixed token sequence (no metavariables). */
function isLiteralPattern(pattern: string): boolean {
  return !pattern.includes("$");
}

function armAuthorizes(arm: MacroArm, nested: (name: string) => boolean): boolean {
  if (AUTH_CALL.test(arm.expansion)) return true;
  return invokedMacros(arm.expansion).some((n) => nested(n));
}

/** A definition authorizes only when every one of its arms does. */
function defAlwaysAuthorizes(
  ctx: MacroBoundaries,
  def: MacroDef,
  seen: Set<MacroDef>,
): boolean {
  if (def.arms.length === 0 || seen.has(def)) return false;
  seen.add(def);
  const ok = def.arms.every((arm) =>
    armAuthorizes(arm, (n) => nameAlwaysAuthorizes(ctx, n, seen)),
  );
  seen.delete(def);
  return ok;
}

/**
 * Conservative check for macros invoked inside expansions: the name must
 * have exactly one definition in the file and that definition must always
 * authorize.
 */
function nameAlwaysAuthorizes(
  ctx: MacroBoundaries,
  name: string,
  seen: Set<MacroDef>,
): boolean {
  const defs = ctx.defs.filter((d) => d.name === name);
  if (defs.length !== 1) return false;
  return defAlwaysAuthorizes(ctx, defs[0]!, seen);
}

function isAncestorOrSelf(blocks: BlockIndex, ancestor: number, block: number): boolean {
  if (ancestor === -1) return true;
  let b = block;
  while (b !== -1) {
    if (b === ancestor) return true;
    b = blocks.openAt[b] ?? -1;
  }
  return false;
}

function depthOf(blocks: BlockIndex, block: number): number {
  let n = 0;
  let b = block;
  while (b !== -1) {
    n++;
    b = blocks.openAt[b] ?? -1;
  }
  return n;
}

function insideDefinition(ctx: MacroBoundaries, pos: number): boolean {
  return ctx.defs.some((d) => pos >= d.start && pos < d.end);
}

/**
 * Definitions of `name` that may apply to an invocation at absolute offset
 * `pos`. Follows `macro_rules!` textual scoping: a definition is visible
 * after its end, inside its enclosing block; `#[macro_export]` definitions
 * are visible crate-wide. A single definition in the file is always the
 * candidate (it may be imported into scope by `use`). When several
 * definitions are visible, the innermost scope wins and, within one scope,
 * the latest definition. Returns null when no definition applies.
 */
function visibleDefs(ctx: MacroBoundaries, name: string, pos: number): MacroDef[] | null {
  const all = ctx.defs.filter((d) => d.name === name);
  if (all.length === 0) return null;
  if (all.length === 1) return all;
  if (insideDefinition(ctx, pos)) return null;
  const block = ctx.blocks.openAt[Math.min(pos, ctx.text.length)] ?? -1;
  const inScope = (d: MacroDef): boolean =>
    pos < d.scopeEnd && isAncestorOrSelf(ctx.blocks, d.scopeOpen, block);
  const candidates = all.filter((d) => pos >= d.end && (d.exported || inScope(d)));
  if (candidates.length === 0) {
    // Nothing lexically visible: the name may come from a `use` import or
    // another file, so stay conservative and consider every definition.
    return all;
  }
  const rank = (d: MacroDef): number => (inScope(d) ? depthOf(ctx.blocks, d.scopeOpen) : -1);
  const best = Math.max(...candidates.map(rank));
  const inner = candidates.filter((d) => rank(d) === best);
  inner.sort((a, b) => a.start - b.start);
  return [inner[inner.length - 1]!];
}

/** Does invoking `name` with `args` at absolute `pos` perform authorization? */
function invocationAuthorizes(
  ctx: MacroBoundaries,
  name: string,
  args: string,
  pos: number,
): boolean {
  const visible = visibleDefs(ctx, name, pos);
  if (visible === null) return false;
  if (visible.length > 1) {
    return visible.every((d) => defAlwaysAuthorizes(ctx, d, new Set()));
  }
  const def = visible[0]!;
  const argTokens = normalizeTokens(args);
  for (let k = 0; k < def.arms.length; k++) {
    const arm = def.arms[k]!;
    const nested = (n: string): boolean => nameAlwaysAuthorizes(ctx, n, new Set([def]));
    if (isLiteralPattern(arm.pattern)) {
      if (normalizeTokens(arm.pattern.slice(1, -1)) === argTokens) {
        return armAuthorizes(arm, nested);
      }
      continue;
    }
    // This arm may match: it is selected, or a later arm is. Credit only
    // when every arm from here on authorizes.
    return def.arms.slice(k).every((a) => armAuthorizes(a, nested));
  }
  return false;
}

/** Authorization evidence a macro boundary contributes to one function. */
export interface MacroAuthInfo {
  /** All local macro definitions in the file, with their ranges. */
  definitions: { name: string; start: number; end: number }[];
  /** Absolute offset of the start of this function's bodyInner. */
  bodyStart: number;
  /** Length of bodyInner, used to keep nested-definition masking in range. */
  bodyLength: number;
  invocationAuthorizes(name: string, args: string, bodyOffset: number): boolean;
}

function lineOffsets(text: string): number[] {
  const offs = [0];
  for (let i = 0; i < text.length; i++) if (text[i] === "\n") offs.push(i + 1);
  return offs;
}

/**
 * Text of the outer attributes attached to this function, or "" when there
 * are none. Walks backwards over stacked attributes, including multi-line
 * ones, skipping blank lines, doc comments (already blanked) and
 * visibility/qualifier keywords. The search is anchored at this function's
 * own `fn` token, and only text after the previous item on the same line is
 * considered.
 */
export function leadingAttributes(clean: string, fn: ScannedFunction): string {
  const lines = clean.split("\n");
  const fnLine = lines[fn.line - 1] ?? "";
  let fnIdx = -1;
  if (
    fn.column !== undefined &&
    fnLine.startsWith("fn", fn.column - 1) &&
    !/\w/.test(fnLine[fn.column - 2] ?? " ")
  ) {
    fnIdx = fn.column - 1;
  }
  if (fnIdx < 0) {
    const named = new RegExp(`\\bfn\\s+${fn.name.replace(/\W/g, "")}\\b`).exec(fnLine);
    fnIdx = named ? named.index : fnLine.search(/\bfn\b/);
  }
  const prefix = fnIdx > 0 ? fnLine.slice(0, fnIdx) : "";
  // Drop anything that belongs to a previous item on the same line.
  const cut = Math.max(
    prefix.lastIndexOf("}"),
    prefix.lastIndexOf(";"),
    prefix.lastIndexOf("{"),
  );
  let collected = prefix.slice(cut + 1);
  if (cut >= 0) return collected;
  let i = fn.line - 2;
  while (i >= 0) {
    const t = (lines[i] ?? "").trim();
    if (t === "") {
      i--;
      continue;
    }
    if ((t.endsWith("]") || t.startsWith("#")) && !/[};]/.test(t)) {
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

/** Splits attribute text into the contents of each outer `#[...]`. */
function splitAttributes(attributes: string): string[] {
  const out: string[] = [];
  const re = /#!?\[/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(attributes)) !== null) {
    const open = m.index + m[0].length - 1;
    const end = groupEnd(attributes, open);
    out.push(attributes.slice(open + 1, end - 1));
    re.lastIndex = end;
  }
  return out;
}

export function hasAuthAttribute(attributes: string): boolean {
  // Only the attribute's own outer path counts; names inside its arguments
  // (`cfg_attr(any(), only_owner)`) or values (`doc = "only_owner"`) do not.
  return splitAttributes(blankStringContents(attributes)).some((content) => {
    const path = /^\s*([A-Za-z_]\w*(?:\s*::\s*[A-Za-z_]\w*)*)/.exec(content);
    if (!path) return false;
    const segments = path[1]!.split("::").map((s) => s.trim());
    return AUTH_ATTRIBUTES.has(segments[segments.length - 1]!);
  });
}

/** Annotates functions with the macro boundaries visible in `code`. */
export function annotateMacroBoundaries(
  code: string,
  fns: ScannedFunction[],
): ScannedFunction[] {
  const ctx = analyzeMacroBoundaries(code);
  const offs = lineOffsets(ctx.text);
  return fns.map((fn) => {
    let bodyStart: number;
    if (fn.bodyColumn !== undefined) {
      bodyStart = (offs[fn.bodyLine - 1] ?? 0) + fn.bodyColumn;
    } else {
      // Text fallback: bodyInner starts right after the first `{` of body.
      const declStart = offs[fn.line - 1] ?? 0;
      const open = fn.body.indexOf("{");
      bodyStart = declStart + (open >= 0 ? open + 1 : 0);
    }
    const info: MacroAuthInfo = {
      definitions: ctx.defs.map((d) => ({ name: d.name, start: d.start, end: d.end })),
      bodyStart,
      bodyLength: fn.bodyInner.length,
      invocationAuthorizes: (name, args, bodyOffset) =>
        invocationAuthorizes(ctx, name, args, bodyStart + bodyOffset),
    };
    return {
      ...fn,
      authAttribute: hasAuthAttribute(leadingAttributes(ctx.clean, fn)),
      authMacros: [...ctx.authMacros],
      macroAuth: info,
    };
  });
}

/**
 * Blanks macro_rules! definitions that lie inside this function's body, so
 * tokens in an uninvoked definition are not read as executed invocations.
 */
function maskNestedDefinitions(text: string, info: MacroAuthInfo): string {
  const bodyEnd = info.bodyStart + info.bodyLength;
  let out = text;
  for (const d of info.definitions) {
    if (d.start < info.bodyStart || d.start >= bodyEnd) continue;
    const s = d.start - info.bodyStart;
    const e = Math.min(Math.min(d.end, bodyEnd) - info.bodyStart, out.length);
    if (s >= out.length) continue;
    out = out.slice(0, s) + out.slice(s, e).replace(/[^\n]/g, " ") + out.slice(e);
  }
  return out;
}

/**
 * Offset of the first authorization in `body` that a macro introduces, or
 * null. An authorization attribute applies from the start of the body.
 * `body` must be this function's bodyInner with comments blanked in place
 * (literal contents may be blanked too), so that offsets are preserved.
 */
export function macroAuthOffset(fn: ScannedFunction, body: string): number | null {
  const offsets: number[] = [];
  if (fn.authAttribute) offsets.push(0);
  const info = fn.macroAuth;
  if (!info) return offsets.length === 0 ? null : Math.min(...offsets);
  const masked = maskNestedDefinitions(blankStringContents(body), info);
  for (const m of masked.matchAll(/\b([A-Za-z_]\w*)\s*!\s*([({[])/g)) {
    const name = m[1] ?? "";
    if (name === "macro_rules") continue;
    const open = (m.index ?? 0) + m[0].length - 1;
    const end = groupEnd(masked, open);
    const args = masked.slice(open + 1, Math.max(open + 1, end - 1));
    if (info.invocationAuthorizes(name, args, m.index ?? 0)) {
      offsets.push(m.index ?? 0);
    }
  }
  return offsets.length === 0 ? null : Math.min(...offsets);
}

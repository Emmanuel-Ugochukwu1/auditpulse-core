/**
 * Local `macro_rules!` handling for the source-text rules (issue #2).
 *
 * Soroban contracts commonly hide the interesting call behind a local
 * macro: `require_admin!(&env)` expands to `admin.require_auth()`,
 * `bump!(&env, &key)` expands to `extend_ttl(...)`, and conversely a
 * macro can hide a sensitive operation (`pay!()` -> `client.transfer(..)`)
 * from a rule that only reads the function body. Without expansion both
 * directions mislead: guarded code is flagged, unguarded code is missed.
 *
 * This is deliberately not a Rust macro expander. It collects the
 * `macro_rules!` definitions in the same file, removes the definitions
 * themselves (a defined-but-never-invoked macro must not count as a
 * guard), and textually substitutes each invocation with the macro body
 * (all arms; metavariables are left as-is, which is enough for the
 * call-pattern heuristics the rules match). Nested invocations are
 * expanded up to a small depth so `outer!` -> `inner!` -> `require_auth`
 * resolves, and recursion terminates. Macros imported from other crates
 * or files are invisible here, same as helper functions.
 */

const OPEN_TO_CLOSE: Record<string, string> = { "{": "}", "(": ")", "[": "]" };

/** Index just past the delimiter matching code[open], or -1. */
function matchDelimiter(code: string, open: number): number {
  const openCh = code[open] ?? "";
  const closeCh = OPEN_TO_CLOSE[openCh];
  if (!closeCh) return -1;
  let depth = 0;
  for (let i = open; i < code.length; i++) {
    if (code[i] === openCh) depth++;
    else if (code[i] === closeCh && --depth === 0) return i + 1;
  }
  return -1;
}

export interface LocalMacros {
  /** macro name -> definition body (all arms, delimiters stripped). */
  definitions: Map<string, string>;
  /** Source with every macro_rules! definition blanked out. */
  withoutDefinitions: string;
}

/**
 * Collect local macro_rules! definitions from sanitized code (comments
 * and string contents already blanked by the caller, so braces inside
 * literals cannot unbalance the matching).
 */
export function collectLocalMacros(code: string): LocalMacros {
  const definitions = new Map<string, string>();
  const chars = code.split("");
  const defRe = /\bmacro_rules!\s*([A-Za-z_]\w*)\s*/g;
  let match: RegExpExecArray | null;
  while ((match = defRe.exec(code)) !== null) {
    const open = defRe.lastIndex;
    const end = matchDelimiter(code, open);
    if (end === -1) continue;
    definitions.set(match[1] ?? "", code.slice(open + 1, end - 1));
    for (let i = match.index; i < end; i++) {
      if (chars[i] !== "\n") chars[i] = " ";
    }
    defRe.lastIndex = end;
  }
  return { definitions, withoutDefinitions: chars.join("") };
}

/**
 * Substitute invocations of known local macros with their bodies.
 * Unknown macros (println!, vec!, imported macros) are left untouched.
 */
export function expandLocalMacros(
  code: string,
  definitions: Map<string, string>,
  maxDepth = 3,
): string {
  if (definitions.size === 0) return code;
  let out = code;
  for (let depth = 0; depth < maxDepth; depth++) {
    let expanded = false;
    const invokeRe = /\b([A-Za-z_]\w*)!\s*/g;
    let result = "";
    let cursor = 0;
    let match: RegExpExecArray | null;
    while ((match = invokeRe.exec(out)) !== null) {
      const body = definitions.get(match[1] ?? "");
      if (body === undefined) continue;
      const open = invokeRe.lastIndex;
      if (!OPEN_TO_CLOSE[out[open] ?? ""]) continue;
      const end = matchDelimiter(out, open);
      if (end === -1) continue;
      result += out.slice(cursor, match.index) + " " + body + " ";
      cursor = end;
      invokeRe.lastIndex = end;
      expanded = true;
    }
    if (!expanded) break;
    out = result + out.slice(cursor);
  }
  return out;
}

/** Convenience: strip definitions, then expand invocations in the rest. */
export function expandCodeWithLocalMacros(code: string): string {
  const { definitions, withoutDefinitions } = collectLocalMacros(code);
  return expandLocalMacros(withoutDefinitions, definitions);
}

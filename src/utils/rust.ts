/**
 * Shared text helpers for scanning Rust/Soroban source code.
 * Kept here so every rule strips comments in exactly the same way.
 *
 * This is plain source-text analysis, not a Rust AST analyzer. These helpers
 * exist so rules stay small and agree on how "clean" source is derived.
 */

/**
 * Removes `//` line comments and `/* ... *&#47;` block comments.
 *
 * Rules must compute findings on comment-free code so commented-out
 * examples never trigger them.
 */
export function removeComments(code: string): string {
  return code.replace(/\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
}

/**
 * Removes `//` line comments and `/* ... *&#47;` block comments while keeping
 * line numbering: stripped text is replaced with spaces (newlines kept).
 *
 * Rules that report per-line locations should use this so the findings
 * point at the line that actually contained the suspicious code.
 */
export function removeCommentsKeepLines(code: string): string {
  return code
    .replace(/\/\/.*$/gm, (match) => " ".repeat(match.length))
    .replace(/\/\*[\s\S]*?\*\//g, (match) =>
      match.replace(/[^\n]/g, " "),
    );
}

import type { ScannedFunction, SourceLocation } from "../types";

/**
 * Blanks out the contents of string/char literals (keeping the quotes and
 * line count) so patterns inside string text, e.g. `"a.unwrap()"`, are not
 * matched. Call it on comment-free code.
 */
export function blankStringContents(code: string): string {
  return code.replace(
    /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g,
    (match) => match.replace(/[^"'\n]/g, " "),
  );
}

/** Both steps above, for rules that scan per line. */
export function sanitizeKeepLines(code: string): string {
  return blankStringContents(removeCommentsKeepLines(code));
}

/**
 * Best available location for a finding anchored to a whole function: the
 * `fn` keyword's line, plus its column when the AST provided one. Columns
 * are never invented for text-fallback extractions.
 */
export function functionLocation(fn: ScannedFunction): SourceLocation {
  return fn.column === undefined
    ? { line: fn.line, function: fn.name }
    : { line: fn.line, column: fn.column, function: fn.name };
}

/**
 * The scanned function whose body contains the 1-based `line`, or null.
 * Declarations cannot nest, so at most one function matches.
 */
function functionAtLine(
  fns: ScannedFunction[],
  line: number,
): ScannedFunction | null {
  for (const fn of fns) {
    if (fn.bodyLine <= line && line <= fn.endLine) {
      return fn;
    }
  }
  return null;
}

/**
 * Best location for a whole-file match on `line`: the line itself, plus the
 * enclosing function's name and `fn`-keyword column when the AST extraction
 * is available. Without it (null), only the line is reported.
 */
export function locateLine(
  functions: ScannedFunction[] | null,
  line: number,
): SourceLocation {
  const fn = functions === null ? null : functionAtLine(functions, line);
  if (fn === null) {
    return { line };
  }
  return fn.column === undefined
    ? { line, function: fn.name }
    : { line, column: fn.column, function: fn.name };
}

/**
 * Extracts function declarations embedded inside Rust macro definitions or
 * macro invocation token trees (e.g. `macro_rules! { ... => { pub fn x() {} } }`
 * or attribute-wrapped Soroban macro blocks). Comments and string contents are
 * blanked while preserving line numbers.
 *
 * Supports both concrete names (`pub fn emergency_withdraw(...)`) and
 * parameterized macro templates (`pub fn $name(...)`).
 */
export function extractMacroGeneratedFunctions(
  macroText: string,
  baseLine = 1,
): ScannedFunction[] {
  const clean = sanitizeKeepLines(macroText);
  if (!/\bfn\s+/.test(clean)) {
    return [];
  }

  const lines = clean.split("\n");
  const rawLines = macroText.split("\n");
  const fns: ScannedFunction[] = [];
  const fnDecl = /\bfn\s+(\$?[A-Za-z_]\w*)\s*[(<]/;

  const count = (line: string, ch: "{" | "}"): number =>
    line.split(ch).length - 1;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const match = fnDecl.exec(line);
    if (!match) {
      continue;
    }

    // Collect through the signature until an opening brace starts the body.
    // Ignore bodyless declarations ending in `;` before `{`.
    let sigText = line.slice(match.index);
    let endIdx = i;
    while (!sigText.includes("{") && !sigText.includes(";") && endIdx + 1 < lines.length) {
      endIdx++;
      sigText += `\n${lines[endIdx] ?? ""}`;
    }
    const openOffset = sigText.indexOf("{");
    const semiOffset = sigText.indexOf(";");
    if (openOffset === -1 || (semiOffset !== -1 && semiOffset < openOffset)) {
      continue;
    }

    // Count braces from the opening brace line forward to find the matching `}`.
    let depth = count(sigText, "{") - count(sigText, "}");
    let bodyEndIdx = endIdx;
    while (depth > 0 && bodyEndIdx + 1 < lines.length) {
      bodyEndIdx++;
      depth += count(lines[bodyEndIdx] ?? "", "{") - count(lines[bodyEndIdx] ?? "", "}");
    }
    if (depth > 0) {
      continue;
    }

    const bodyLines = rawLines.slice(i, bodyEndIdx + 1);
    const body = bodyLines.join("\n");
    const cleanBody = lines.slice(i, bodyEndIdx + 1).join("\n");
    const openInClean = cleanBody.indexOf("{");
    const rawName = match[1] ?? "<anonymous>";
    const bodyLineOffset =
      openInClean >= 0 ? cleanBody.slice(0, openInClean).split("\n").length - 1 : 0;

    fns.push({
      name: rawName,
      line: baseLine + i,
      endLine: baseLine + bodyEndIdx,
      body,
      bodyInner: openInClean >= 0 ? body.slice(openInClean + 1) : "",
      bodyLine: baseLine + i + bodyLineOffset,
    });

    i = bodyEndIdx;
  }

  return fns;
}

/**
 * Extracts top-level functions by brace counting, one nesting level per
 * function. `macro_rules!` blocks are scanned for macro-generated function
 * declarations rather than blindly skipped.
 */
export function extractRustFunctions(code: string): ScannedFunction[] {
  const lines = code.split("\n");
  const fns: ScannedFunction[] = [];
  let current: { line: number; name: string; body: string[]; depth: number } | null =
    null;

  const count = (line: string, ch: "{" | "}"): number =>
    line.split(ch).length - 1;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";

    if (current === null) {
      // Collect macro_rules! blocks and extract any generated fn items inside.
      if (/macro_rules!/.test(line)) {
        const startLine = i + 1;
        const blockLines = [line];
        let depth = count(line, "{") - count(line, "}");
        while (depth > 0 && i + 1 < lines.length) {
          i++;
          const next = lines[i] ?? "";
          blockLines.push(next);
          depth += count(next, "{") - count(next, "}");
        }
        fns.push(
          ...extractMacroGeneratedFunctions(blockLines.join("\n"), startLine),
        );
        continue;
      }

      const match = /\bfn\s+([A-Za-z_]\w*)\s*[(<]/.exec(line);
      if (!match) {
        continue;
      }
      current = {
        line: i + 1,
        name: match[1] ?? "<anonymous>",
        body: [line],
        depth: 0,
      };
    } else {
      current.body.push(line);
    }

    if (current === null) {
      continue;
    }
    current.depth += count(line, "{") - count(line, "}");
    if (current.depth <= 0) {
      const body = current.body.join("\n");
      const open = body.indexOf("{");
      fns.push({
        line: current.line,
        endLine: i + 1,
        name: current.name,
        body,
        bodyInner: open >= 0 ? body.slice(open + 1) : "",
        bodyLine: current.line + (open >= 0 ? body.slice(0, open).split("\n").length - 1 : 0),
      });
      current = null;
    }
  }

  return fns;
}

/** Finds the 1-based line of the first regex match, or null when absent. */
export function findFirstMatchLine(
  lines: string[],
  pattern: RegExp,
): number | null {
  const index = lines.findIndex((line) => pattern.test(line));
  return index === -1 ? null : index + 1;
}

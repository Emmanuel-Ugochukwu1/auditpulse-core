import type { Rule, ScannedFunction, Vulnerability } from "../types";
import type { AstAwareRule } from "../engine.js";
import { locateLine, sanitizeKeepLines } from "../utils/rust.js";
import { extractRustFunctionsAst } from "../parser/rust.js";

export class MissingExtendTtlPlugin implements Rule, AstAwareRule {
  id = "AP-STORAGE-001";
  name = "Missing Extend TTL";
  description =
    "Detects ledger storage access (persistent, temporary, or instance storage) without an extend_ttl call, which risks silent data expiry";

  scan(code: string): Vulnerability[] {
    return this.scanCode(code, extractRustFunctionsAst(code));
  }

  /**
   * Report the first unextended access for each storage tier. Inspect each
   * function independently so a bump elsewhere in the contract cannot hide
   * an unextended access.
   */
  scanCode(code: string, functions: ScannedFunction[] | null): Vulnerability[] {
    const clean = sanitizeKeepLines(code);
    const candidates: { tier: string; line: number }[] = [];
    const lines = clean.split("\n");
    const regions = functions && functions.length > 0
      ? functions.map((fn) => ({
          body: lines.slice(fn.line - 1, fn.endLine).join("\n"),
          start: fn.line,
        }))
      : [{ body: clean, start: 1 }];

    for (const region of regions) {
      const calls = storageCalls(region.body, region.start);
      for (const call of calls) {
        if (isExtension(call.method)) continue;
        // Instance entries can be extended through a shared helper.
        if (call.tier === "instance" && /\.extend_ttl\s*\(|extend_ttl_to_threshold\s*\(|get_extended\s*\(/.test(clean)) continue;
        const protectedEntry = calls.some((other) =>
          other.tier === call.tier &&
          other.key === call.key &&
          isExtension(other.method)
        );
        if (!protectedEntry) candidates.push({ tier: call.tier, line: call.line });
      }
    }

    const firstByTier = new Map<string, number>();
    for (const candidate of candidates) {
      if (!firstByTier.has(candidate.tier)) firstByTier.set(candidate.tier, candidate.line);
    }
    return [...firstByTier.values()].sort((a, b) => a - b).map((line) => ({
      id: "AP-STORAGE-001",
      message:
        "Ledger entries accessed here are never bumped via extend_ttl; expired persistent/temporary entries read back as None. Add env.storage().extend_ttl(...) to keep required entries alive.",
      severity: "high",
      confidence: "medium",
      location: locateLine(functions, line),
      remediation:
        "After reading or writing persistent/temporary storage, call env.storage().persistent().extend_ttl(&key, threshold, extend_to) or extend_ttl_to_threshold to keep entries alive.",
    }));
  }
}

type StorageCall = { tier: string; method: string; key: string; line: number };

function isExtension(method: string): boolean {
  return method === "extend_ttl" || method === "extend_ttl_to_threshold" || method === "get_extended";
}

function storageCalls(body: string, startLine: number): StorageCall[] {
  const aliases = new Map<string, string>();
  for (const match of body.matchAll(/\blet\s+(\w+)\s*=\s*\w+\s*\.\s*storage\s*\(\s*\)\s*\.\s*(persistent|temporary|instance)\s*\(\s*\)/g)) {
    aliases.set(match[1]!, match[2]!);
  }

  const calls: StorageCall[] = [];
  const methods = "get|set|remove|has|contains|extend_ttl|extend_ttl_to_threshold|get_extended";
  const direct = new RegExp(`storage\\s*\\(\\s*\\)\\s*\\.\\s*(persistent|temporary|instance)\\s*\\(\\s*\\)\\s*\\.\\s*(${methods})\\s*\\(`, "g");
  const aliased = new RegExp(`\\b([A-Za-z_]\\w*)\\s*\\.\\s*(${methods})\\s*\\(`, "g");

  const add = (tier: string, method: string, index: number, argsStart: number) => {
    const key = firstArgument(body, argsStart).replace(/\s+/g, "");
    if (!key) return;
    calls.push({ tier, method, key, line: startLine + body.slice(0, index).split("\n").length - 1 });
  };
  for (const match of body.matchAll(direct)) {
    add(match[1]!, match[2]!, match.index, match.index + match[0].length);
  }
  for (const match of body.matchAll(aliased)) {
    const tier = aliases.get(match[1]!);
    if (tier) add(tier, match[2]!, match.index, match.index + match[0].length);
  }
  return calls.sort((a, b) => a.line - b.line);
}

function firstArgument(body: string, start: number): string {
  let depth = 0;
  for (let i = start; i < body.length; i++) {
    const char = body[i];
    if (char === "(" || char === "[" || char === "{") depth++;
    if (char === ")" || char === "]" || char === "}") {
      if (depth === 0) return body.slice(start, i).trim();
      depth--;
    }
    if (char === "," && depth === 0) return body.slice(start, i).trim();
  }
  return "";
}

export default new MissingExtendTtlPlugin();

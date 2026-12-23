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
    const storage = /storage\s*\(\s*\)\s*\.\s*(persistent|temporary|instance)\s*\(/g;
    const extended = /\.extend_ttl\s*\(|extend_ttl_to_threshold\s*\(|get_extended\s*\(/;
    const candidates: { tier: string; line: number }[] = [];
    const lines = clean.split("\n");
    const regions = functions && functions.length > 0
      ? functions.map((fn) => ({
          body: lines.slice(fn.line - 1, fn.endLine).join("\n"),
          start: fn.line,
        }))
      : [{ body: clean, start: 1 }];

    for (const region of regions) {
      if (extended.test(region.body)) continue;
      for (const match of region.body.matchAll(storage)) {
        // Instance entries are often extended through a shared helper.
        // Keep the existing contract-level check for that tier.
        if (match[1] === "instance" && extended.test(clean)) continue;
        const line = region.start + region.body.slice(0, match.index).split("\n").length - 1;
        candidates.push({ tier: match[1]!, line });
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

export default new MissingExtendTtlPlugin();

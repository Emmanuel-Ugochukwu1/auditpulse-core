import type { Rule, ScannedFunction, Vulnerability } from "../types";
import type { AstAwareRule } from "../engine.js";
import { locateLine, sanitizeKeepLines } from "../utils/rust.js";

const STORAGE_ACCESS = /storage\s*\(\s*\)\s*\./;
const TTL_BUMP =
  /\.\s*extend_ttl\s*\(|extend_ttl_to_threshold\s*\(|get_extended\s*\(/;

export class MissingExtendTtlPlugin implements Rule, AstAwareRule {
  id = "AP-STORAGE-001";
  name = "Missing Extend TTL";
  description =
    "Detects ledger storage access (persistent/temporary instance storage) that is never accompanied by an extend_ttl call, which risks silent data expiry";

  scan(code: string): Vulnerability[] {
    return this.scanCode(code, null);
  }

  /**
   * The rule is file-level: one finding when storage is accessed without
   * any extend_ttl in the file. Comments and string literals are ignored,
   * and a call split across lines still counts. The reported line is the
   * first storage access; with the shared AST extraction available, the
   * enclosing function and its fn-keyword column are attached.
   */
  scanCode(code: string, functions: ScannedFunction[] | null): Vulnerability[] {
    const clean = sanitizeKeepLines(code);
    const access = STORAGE_ACCESS.exec(clean);
    if (!access) {
      return [];
    }

    if (TTL_BUMP.test(clean)) {
      return [];
    }

    const line = clean.slice(0, access.index).split("\n").length;
    return [
      {
        id: "AP-STORAGE-001",
        message:
          "Ledger entries accessed here are never bumped via extend_ttl; expired persistent/temporary entries read back as None. Add env.storage().extend_ttl(...) to keep required entries alive.",
        severity: "high",
        confidence: "medium",
        location: locateLine(functions, line),
        remediation:
          "After reading or writing persistent/temporary storage, call env.storage().persistent().extend_ttl(&key, threshold, extend_to) or extend_ttl_to_threshold to keep entries alive.",
      },
    ];
  }
}

export default new MissingExtendTtlPlugin();

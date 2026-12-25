import type { Rule, ScannedFunction, Vulnerability } from "../types";
import type { AstAwareRule } from "../engine.js";
import {
  extractRustFunctions,
  locateLine,
  sanitizeKeepLines,
} from "../utils/rust.js";

type Kind = "persistent" | "temporary" | "instance";

const KINDS: Kind[] = ["persistent", "temporary", "instance"];
const KIND_GROUP = "(?:persistent|temporary|instance)";

const chainAccessRe = new RegExp(
  `storage\\s*\\(\\s*\\)\\s*\\.\\s*(${KIND_GROUP})\\s*\\(`,
  "g",
);

const chainExtRe = new RegExp(
  `storage\\s*\\(\\s*\\)\\s*\\.\\s*(${KIND_GROUP})\\s*\\([^;]{0,400}?(\\.(?:extend_ttl|extend_ttl_to_threshold|get_extended)\\s*\\()`,
  "g",
);

const aliasLetRe = new RegExp(
  `let\\s+(?:mut\\s+)?(\\w+)\\b[^;]{0,300}?storage\\s*\\(\\s*\\)\\s*\\.\\s*(${KIND_GROUP})\\s*\\(`,
  "g",
);

const aliasExtRe = /(\w+)(\.(?:extend_ttl|extend_ttl_to_threshold|get_extended)\s*\()/g;

const bareExtRe = /\.(?:extend_ttl|get_extended)\s*\(/g;
const bareThresholdRe = /(extend_ttl_to_threshold)\s*\(/g;

export class MissingExtendTtlPlugin implements Rule, AstAwareRule {
  id = "AP-STORAGE-001";
  name = "Missing Extend TTL";
  description =
    "Detects ledger storage access (persistent/temporary/instance storage) that is never accompanied by an extend_ttl call for the same storage kind, which risks silent data expiry";

  scan(code: string): Vulnerability[] {
    return this.scanCode(code, null);
  }

  scanCode(code: string, functions: ScannedFunction[] | null): Vulnerability[] {
    const clean = sanitizeKeepLines(code);

    const accessed = new Set<Kind>();
    const extended = new Set<Kind>();
    const firstLine = new Map<Kind, number>();
    const aliasKind = new Map<string, Kind>();

    const lineOf = (index: number): number =>
      clean.slice(0, index).split("\n").length;

    const noteAccess = (kind: Kind, index: number): void => {
      accessed.add(kind);
      const line = lineOf(index);
      const prev = firstLine.get(kind);
      if (prev === undefined || line < prev) firstLine.set(kind, line);
    };

    const chainExtIndices = new Set<number>();
    const aliasExtIndices = new Set<number>();

    for (const match of clean.matchAll(chainAccessRe)) {
      noteAccess(match[1] as Kind, match.index!);
    }
    for (const match of clean.matchAll(chainExtRe)) {
      chainExtIndices.add(match.index! + match[0].length - match[2].length);
      noteAccess(match[1] as Kind, match.index!);
      extended.add(match[1] as Kind);
    }
    for (const match of clean.matchAll(aliasLetRe)) {
      aliasKind.set(match[1], match[2] as Kind);
      noteAccess(match[2] as Kind, match.index!);
    }
    for (const match of clean.matchAll(aliasExtRe)) {
      const kind = aliasKind.get(match[1]);
      if (kind !== undefined) {
        aliasExtIndices.add(match.index! + match[1].length);
        extended.add(kind);
      }
    }

    const parsedFunctions = extractRustFunctions(clean);
    const helperKind = new Map<string, Kind>();
    for (const fn of parsedFunctions) {
      const kinds = new Set<Kind>();
      for (const match of fn.body.matchAll(chainExtRe)) {
        kinds.add(match[1] as Kind);
      }
      if (kinds.size === 1) {
        helperKind.set(fn.name, [...kinds][0]);
      }
    }

    let fallback = false;

    for (const match of clean.matchAll(/storage\s*\(\s*\)/g)) {
      const after = clean.slice(match.index! + match[0].length);
      if (!/^\s*\.\s*(?:persistent|temporary|instance)\s*\(/.test(after)) {
        fallback = true;
        break;
      }
    }

    const locallyDefined = new Set(parsedFunctions.map((fn) => fn.name));

    const consider = (index: number): void => {
      if (chainExtIndices.has(index) || aliasExtIndices.has(index)) return;
      fallback = true;
    };

    for (const match of clean.matchAll(bareExtRe)) consider(match.index!);
    for (const match of clean.matchAll(bareThresholdRe)) {
      const name = match[1];
      if (locallyDefined.has(name) && helperKind.has(name)) {
        extended.add(helperKind.get(name)!);
      } else {
        consider(match.index!);
      }
    }

    if (fallback) {
      if (!/storage\s*\(\s*\)/.test(clean)) return [];
      if (
        /\.(?:extend_ttl|extend_ttl_to_threshold|get_extended)\s*\(/.test(clean) ||
        /extend_ttl_to_threshold\s*\(/.test(clean)
      ) {
        return [];
      }
      const firstStorage = clean.match(/storage\s*\(\s*\)/)!;
      const line = lineOf(firstStorage.index!);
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

    const findings: Vulnerability[] = [];
    for (const kind of KINDS) {
      if (accessed.has(kind) && !extended.has(kind)) {
        const label = kind.charAt(0).toUpperCase() + kind.slice(1);
        findings.push({
          id: "AP-STORAGE-001",
          message: `${label} storage is accessed without an extend_ttl call for that kind, so entries risk silent expiry. Add env.storage().${kind}().extend_ttl(...) to keep entries alive.`,
          severity: "high",
          confidence: "medium",
          location: locateLine(functions, firstLine.get(kind)!),
          remediation: `After reading or writing ${kind} storage, call env.storage().${kind}().extend_ttl(&key, threshold, extend_to) or extend_ttl_to_threshold to keep entries alive.`,
        });
      }
    }

    return findings.sort((a, b) => a.location.line - b.location.line);
  }
}

export default new MissingExtendTtlPlugin();

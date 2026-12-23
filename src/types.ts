export type Severity = "critical" | "high" | "medium" | "low";

export type Confidence = "high" | "medium" | "low";

export interface SourceLocation {
  line: number;
  column?: number;
  function?: string;
}

export interface Vulnerability {
  id: string;
  message: string;
  severity: Severity;
  confidence?: Confidence;
  location: SourceLocation;
  remediation?: string;
}

/**
 * A function structure shared by the AST parser and the source-text
 * fallback, so rules see one shape regardless of how it was produced.
 * Positions are 1-based; columns count characters from the start of the
 * line and are omitted when not reliably known.
 */
export interface ScannedFunction {
  /** Function name from the declaration. */
  name: string;
  /** 1-based line of the `fn` keyword (attributes excluded). */
  line: number;
  /** 1-based column of the `fn` keyword; omitted in text-fallback extraction. */
  column?: number;
  /** 1-based line of the closing brace of the body. */
  endLine: number;
  /** Full declaration text, from the `fn` token through the closing brace. */
  body: string;
  /** Text after the opening brace of the body, closing brace included. */
  bodyInner: string;
  /** 1-based line of the body's opening brace. */
  bodyLine: number;
  /** 1-based column of the body's opening brace; omitted in text-fallback extraction. */
  bodyColumn?: number;
  /**
   * True when an outer authorization attribute (e.g. `#[only_owner]`) is
   * attached to this function. Set by macro-boundary annotation (issue #2).
   */
  authAttribute?: boolean;
  /**
   * Names of local `macro_rules!` macros in the same file whose expansion
   * performs `require_auth`. Set by macro-boundary annotation (issue #2).
   */
  authMacros?: string[];
  /**
   * Resolver for macro authorization at this function's invocations,
   * accounting for macro arms and definition scope. Set by macro-boundary
   * annotation (issue #2).
   */
  macroAuth?: import("./utils/macroBoundaries.js").MacroAuthInfo;
}

/** Stable, machine-readable rule identifier, e.g. "AP-AUTH-001". */
export type RuleId = string;

/**
 * A single security check over Soroban (Rust) source code.
 *
 * Implementations must be reusable: calling `scan` repeatedly with the
 * same input must return the same findings.
 */
export interface Rule {
  /** Stable id stamped on every finding the rule emits. */
  id: RuleId;
  /** Short human-readable name. */
  name: string;
  /** One-line description of what the rule detects. */
  description: string;
  /** Returns the findings for the given source code. */
  scan(code: string): Vulnerability[];
}
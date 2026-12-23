import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import MissingRequireAuthPlugin from "../src/plugins/missingRequireAuth";
import UnprotectedUpgradePlugin from "../src/plugins/unprotectedUpgrade";
import {
  analyzeMacroBoundaries,
  hasAuthAttribute,
} from "../src/utils/macroBoundaries";

const engine = new AuditEngine(createDefaultRegistry());

function flagged(code: string, rule: string): string[] {
  return engine
    .run(code)
    .filter((f) => f.id === rule)
    .map((f) => f.location.function ?? "");
}

const MACROS = `
macro_rules! require_owner {
    ($env:expr) => {
        $env.storage().instance().get::<_, Address>(&OWNER).unwrap().require_auth();
    };
}
macro_rules! guard {
    ($env:expr) => { require_owner!($env); };
}
`;

describe("macro authorization boundaries (issue #2)", () => {
  it("treats #[only_owner] and role attributes as authorization", () => {
    const code = `
impl V {
    #[only_owner]
    pub fn a(env: Env) { env.storage().instance().set(&K, &1u32); }
    #[access::only_role(ADMIN)]
    pub fn b(env: Env) { env.storage().instance().set(&K, &1u32); }
    #[only_any_role(X, Y)]
    pub fn c(env: Env) { env.storage().instance().set(&K, &1u32); }
    #[only_admin(
        env,
        admin
    )]
    pub fn d(env: Env) { env.storage().instance().set(&K, &1u32); }
}
`;
    expect(flagged(code, "AP-AUTH-001")).toEqual([]);
  });

  it("does not treat unrelated attributes as authorization", () => {
    const code = `
impl V {
    #[inline(always)]
    #[only_ownership_note]
    pub fn a(env: Env) { env.storage().instance().set(&K, &1u32); }
}
`;
    expect(flagged(code, "AP-AUTH-001")).toEqual(["a"]);
  });

  it("does not leak an attribute from the previous function", () => {
    const code = `
impl V {
    #[only_owner]
    pub fn a(env: Env) { env.storage().instance().set(&K, &1u32); }

    pub fn b(env: Env) { env.storage().instance().set(&K, &1u32); }
}
`;
    expect(flagged(code, "AP-AUTH-001")).toEqual(["b"]);
  });

  it("recognizes local and transitive macro_rules! auth wrappers", () => {
    const code = `
impl V {
    pub fn a(env: Env) { require_owner!(env); env.storage().persistent().set(&K, &1u32); }
    pub fn b(env: Env) { guard!(env); env.storage().persistent().set(&K, &1u32); }
}
${MACROS}`;
    expect(flagged(code, "AP-AUTH-001")).toEqual([]);
  });

  it("keeps ordering: a macro auth check after the operation does not gate it", () => {
    const code = `
impl V {
    pub fn a(env: Env) { env.storage().persistent().set(&K, &1u32); require_owner!(env); }
}
${MACROS}`;
    expect(flagged(code, "AP-AUTH-001")).toEqual(["a"]);
  });

  it("ignores commented-out or string-literal macro invocations", () => {
    const code = `
impl V {
    pub fn a(env: Env) { /* require_owner!(env); */ env.storage().persistent().set(&K, &1u32); }
    pub fn b(env: Env) { let s = "require_owner!(env)"; env.storage().persistent().set(&K, &1u32); }
}
${MACROS}`;
    expect(flagged(code, "AP-AUTH-001").sort()).toEqual(["a", "b"]);
  });

  it("does not treat an undefined or non-auth macro as authorization", () => {
    const code = `
impl V {
    pub fn a(env: Env) { require_owner!(env); env.storage().persistent().set(&K, &1u32); }
    pub fn b(env: Env) { log_it!(env); env.storage().persistent().set(&K, &1u32); }
}
macro_rules! log_it { ($env:expr) => { $env.ledger().sequence(); }; }
`;
    expect(flagged(code, "AP-AUTH-001").sort()).toEqual(["a", "b"]);
  });

  it("applies macro boundaries to AP-UPG-001", () => {
    const code = `
impl V {
    #[only_admin]
    pub fn upgrade(env: Env) { env.storage().instance().set(&K, &2u32); }
    pub fn set_admin(env: Env) { require_owner!(env); }
    pub fn migrate(env: Env) { env.storage().instance().set(&K, &2u32); }
}
${MACROS}`;
    expect(flagged(code, "AP-UPG-001")).toEqual(["migrate"]);
  });

  it("applies macro boundaries to AP-CALL-001", () => {
    const code = `
impl V {
    pub fn a(env: Env, token: Address, to: Address, amount: i128) {
        require_owner!(env);
        let client = token::Client::new(&env, &token);
        client.transfer(&env.current_contract_address(), &to, &amount);
    }
}
${MACROS}`;
    expect(flagged(code, "AP-CALL-001")).toEqual([]);
  });

  it("works on the text fallback path used by direct plugin scans", () => {
    const code = `
impl V {
    #[only_owner]
    pub fn a(env: Env) { env.storage().instance().set(&K, &1u32); }
    pub fn b(env: Env) { require_owner!(env); env.storage().persistent().set(&K, &1u32); }
    pub fn c(env: Env) { env.storage().persistent().set(&K, &1u32); }
}
${MACROS}`;
    const fns = MissingRequireAuthPlugin.scan(code).map((f) => f.location.function);
    expect(fns).toEqual(["c"]);
    expect(UnprotectedUpgradePlugin.scan("impl V { #[only_owner] pub fn upgrade(env: Env) {} }"))
      .toEqual([]);
  });

  it("matches the documented expectations of the fixture contract", () => {
    const code = readFileSync("contracts/MacroAuthBoundaries.rs", "utf8");
    expect(flagged(code, "AP-AUTH-001").sort()).toEqual([
      "inline_only",
      "late_guard",
      "unguarded",
      "upgrade",
    ]);
    expect(flagged(code, "AP-UPG-001")).toEqual(["upgrade"]);
  });

  it("classifies local macros transitively", () => {
    const ctx = analyzeMacroBoundaries(MACROS);
    expect([...ctx.authMacros].sort()).toEqual(["guard", "require_owner"]);
    expect(hasAuthAttribute("#[only_owner]")).toBe(true);
    expect(hasAuthAttribute("#[derive(Clone)]")).toBe(false);
  });
});

describe("macro authorization boundaries: review follow-ups (PR #101)", () => {
  const GATE = `
macro_rules! gate { () => { owner.require_auth(); }; }
`;

  it("matches only the outer attribute path, not cfg_attr or doc payloads", () => {
    const code = `
impl V {
    #[cfg_attr(any(), only_owner)]
    pub fn a(env: Env) { env.storage().instance().set(&K, &1u32); }
    #[doc = "only_owner"]
    pub fn b(env: Env) { env.storage().instance().set(&K, &1u32); }
    #[cfg_attr(feature = "x", only_owner)]
    pub fn c(env: Env) { env.storage().instance().set(&K, &1u32); }
    #[access::only_owner]
    pub fn d(env: Env) { env.storage().instance().set(&K, &1u32); }
}
`;
    expect(flagged(code, "AP-AUTH-001").sort()).toEqual(["a", "b", "c"]);
    expect(hasAuthAttribute('#[doc = "only_owner"]')).toBe(false);
    expect(hasAuthAttribute("#[cfg_attr(any(), only_owner)]")).toBe(false);
  });

  it("credits a multi-arm macro only for the arm that is selected", () => {
    const macros = `
macro_rules! gate {
    (skip) => {};
    (check) => { owner.require_auth(); };
}
`;
    const skip = `
impl V {
    pub fn a(env: Env, owner: Address) { gate!(skip); env.storage().persistent().set(&K, &1u32); }
}
${macros}`;
    const check = skip.replace("gate!(skip)", "gate!(check)");
    expect(flagged(skip, "AP-AUTH-001")).toEqual(["a"]);
    expect(flagged(check, "AP-AUTH-001")).toEqual([]);
  });

  it("credits a multi-arm macro with metavariable arms only when every arm authorizes", () => {
    const code = `
macro_rules! gate {
    ($e:expr) => { $e.storage().instance().get::<_, Address>(&O).unwrap().require_auth(); };
    () => {};
}
impl V {
    pub fn a(env: Env) { gate!(env); env.storage().persistent().set(&K, &1u32); }
}
`;
    expect(flagged(code, "AP-AUTH-001")).toEqual(["a"]);
  });

  it("ignores require_auth and macro invocations written inside string literals of expansions", () => {
    const literal = `
macro_rules! note { () => { let _ = "require_auth()"; }; }
impl V {
    pub fn a(env: Env) { note!(); env.storage().persistent().set(&K, &1u32); }
}
`;
    const transitive = `
macro_rules! gate { () => { owner.require_auth(); }; }
macro_rules! note { () => { let _ = "gate!()"; }; }
impl V {
    pub fn a(env: Env, owner: Address) { note!(); env.storage().persistent().set(&K, &1u32); }
}
`;
    expect(flagged(literal, "AP-AUTH-001")).toEqual(["a"]);
    expect(flagged(transitive, "AP-AUTH-001")).toEqual(["a"]);
    expect([...analyzeMacroBoundaries(literal).authMacros]).toEqual([]);
  });

  it("resolves a macro name to the definition visible at the invocation", () => {
    const hiddenInModule = `
mod helpers {
    macro_rules! gate { () => { owner.require_auth(); }; }
}
macro_rules! gate { () => {}; }
impl V {
    pub fn a(env: Env, owner: Address) { gate!(); env.storage().persistent().set(&K, &1u32); }
}
`;
    const visibleAuth = `
macro_rules! gate { () => { owner.require_auth(); }; }
mod helpers {
    macro_rules! gate { () => {}; }
}
impl V {
    pub fn a(env: Env, owner: Address) { gate!(); env.storage().persistent().set(&K, &1u32); }
}
`;
    const shadowedByNoop = `
macro_rules! gate { () => { owner.require_auth(); }; }
impl V {
    pub fn a(env: Env, owner: Address) {
        macro_rules! gate { () => {}; }
        gate!();
        env.storage().persistent().set(&K, &1u32);
    }
}
`;
    expect(flagged(hiddenInModule, "AP-AUTH-001")).toEqual(["a"]);
    expect(flagged(visibleAuth, "AP-AUTH-001")).toEqual([]);
    expect(flagged(shadowedByNoop, "AP-AUTH-001")).toEqual(["a"]);
  });

  it("does not count invocations written inside a nested macro definition", () => {
    const code = `${GATE}
impl V {
    pub fn upgrade(env: Env, owner: Address) {
        macro_rules! later { () => { gate!(); }; }
        env.storage().instance().set(&K, &2u32);
    }
    pub fn migrate(env: Env, owner: Address) {
        macro_rules! later { () => { gate!(); }; }
        later!();
    }
}
`;
    expect(flagged(code, "AP-UPG-001")).toEqual(["upgrade"]);
  });

  it("ignores macro invocations inside strings in upgrade functions", () => {
    const code = `${GATE}
impl V {
    pub fn upgrade(env: Env, owner: Address) {
        let _ = "gate!()";
        env.storage().instance().set(&K, &2u32);
    }
    pub fn set_admin(env: Env, owner: Address) { gate!(); }
}
`;
    expect(flagged(code, "AP-UPG-001")).toEqual(["upgrade"]);
    expect(
      UnprotectedUpgradePlugin.scan(code).map((f) => f.location.function),
    ).toEqual(["upgrade"]);
  });

  it("anchors attribute lookup to each function when several share a line", () => {
    const code = `
impl V {
    #[only_owner] pub fn a(env: Env) { env.storage().instance().set(&K, &1u32); } pub fn b(env: Env) { env.storage().instance().set(&K, &1u32); }
    pub fn c(env: Env) { env.storage().instance().set(&K, &1u32); } #[only_owner] pub fn d(env: Env) { env.storage().instance().set(&K, &1u32); }
}
`;
    expect(flagged(code, "AP-AUTH-001").sort()).toEqual(["b", "c"]);
  });
});

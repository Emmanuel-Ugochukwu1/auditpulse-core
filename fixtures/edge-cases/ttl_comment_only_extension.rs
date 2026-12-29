//! Edge-case fixture: TTL extension mentioned only in comments.
//!
//! Expected findings: exactly one AP-STORAGE-001. Comment text is stripped
//! before scanning, so neither the line comment nor the block comment can
//! satisfy the rule; only an executable extend_ttl call can. The writer is
//! auth-gated so AP-AUTH-001 stays silent and the TTL rule is isolated.

use soroban_sdk::{contract, contractimpl, symbol_short, Address, Env, Symbol};

const PROFILE: Symbol = symbol_short!("PROFILE");

#[contract]
pub struct CommentOnlyTtl;

#[contractimpl]
impl CommentOnlyTtl {
    pub fn save_profile(env: Env, owner: Address, value: u32) {
        owner.require_auth();
        // TODO: env.storage().persistent().extend_ttl(&PROFILE, 100, 1_000);
        /* extend_ttl_to_threshold(&PROFILE, 100) is planned, not implemented. */
        env.storage().persistent().set(&PROFILE, &value);
    }
}

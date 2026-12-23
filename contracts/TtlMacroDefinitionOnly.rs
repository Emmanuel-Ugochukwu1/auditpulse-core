//! Issue #3 fixture: an `extend_ttl` that only appears inside a macro
//! definition which is never invoked does not extend anything.
//!
//! Expected AP-STORAGE-001 findings: one, on the persistent `set` in `save`.
#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env};

macro_rules! bump_unused {
    ($env:expr, $key:expr) => {
        $env.storage().persistent().extend_ttl($key, 100, 200);
    };
}

#[contract]
pub struct TtlMacroDefinitionOnly;

#[contractimpl]
impl TtlMacroDefinitionOnly {
    pub fn save(env: Env, user: Address, amount: i128) {
        // extend_ttl is mentioned here only in a comment
        env.storage().persistent().set(&user, &amount);
    }
}

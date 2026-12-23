//! Issue #3 fixture: TTL extension performed through an invoked local macro.
//!
//! Expected AP-STORAGE-001 findings: none.
#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env};

macro_rules! bump {
    ($env:expr, $key:expr) => {
        $env.storage().persistent().extend_ttl($key, 100, 200);
    };
}

#[contract]
pub struct TtlMacroInvoked;

#[contractimpl]
impl TtlMacroInvoked {
    pub fn save(env: Env, user: Address, amount: i128) {
        env.storage().persistent().set(&user, &amount);
        bump!(env, &user);
    }
}

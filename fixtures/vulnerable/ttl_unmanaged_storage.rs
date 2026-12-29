//! Vulnerable fixture: every storage tier is written without extending TTL.
//!
//! Expected findings: exactly one AP-STORAGE-001. The rule is file-level, so
//! persistent, temporary, and instance access without any extend_ttl call
//! collapses to a single finding anchored at the first storage access.
//! Each writer is auth-gated first, and no unwrap, arithmetic, external
//! call, debug macro, or admin-shaped name appears, so no other rule fires.

use soroban_sdk::{contract, contractimpl, symbol_short, Address, Env, Symbol};

const PROFILE: Symbol = symbol_short!("PROFILE");
const SESSION: Symbol = symbol_short!("SESSION");
const CONFIG: Symbol = symbol_short!("CONFIG");

#[contract]
pub struct UnmanagedTtl;

#[contractimpl]
impl UnmanagedTtl {
    /// Persistent entry that can expire and later read back as missing.
    pub fn save_profile(env: Env, owner: Address, value: u32) {
        owner.require_auth();
        env.storage().persistent().set(&PROFILE, &value);
    }

    /// Temporary entry with no lifetime extension at all.
    pub fn save_session(env: Env, owner: Address, value: u32) {
        owner.require_auth();
        env.storage().temporary().set(&SESSION, &value);
    }

    /// Instance entry is part of the same unmanaged file-level pattern.
    pub fn save_config(env: Env, owner: Address, value: u32) {
        owner.require_auth();
        env.storage().instance().set(&CONFIG, &value);
    }
}

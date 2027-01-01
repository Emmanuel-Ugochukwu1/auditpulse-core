//! Sample Soroban smart contract exercising edge-case TTL and storage
//! expiration patterns across temporary, persistent, and instance storage.
//!
//! Intended as a test fixture for AuditPulse's `AP-STORAGE-001` rule:
//! - Temporary storage accessed without an active `extend_ttl` call.
//! - Persistent storage accessed alongside commented-out TTL extensions.
//! - No live `extend_ttl`, `extend_ttl_to_threshold`, or `get_extended` calls
//!   are present, so scanning this file should report `AP-STORAGE-001` on the
//!   first storage access.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, Symbol};

#[contracttype]
pub enum CacheKey {
    Session(Address),
    Balance(Address),
    Config,
}

#[contract]
pub struct TtlEdgeCases;

#[contractimpl]
impl TtlEdgeCases {
    /// Stores a short-lived session nonce in temporary storage without bumping
    /// its TTL. Even though a comment mentions `extend_ttl`, the scanner must
    /// ignore comments and still flag the missing extension.
    pub fn set_session(env: Env, user: Address, nonce: u64) {
        user.require_auth();
        let key = CacheKey::Session(user);
        env.storage().temporary().set(&key, &nonce);
        // env.storage().temporary().extend_ttl(&key, 100, 500);
    }

    /// Reads a persistent balance entry without refreshing its TTL.
    pub fn read_balance(env: Env, user: Address) -> i128 {
        let key = CacheKey::Balance(user);
        env.storage().persistent().get(&key).unwrap_or(0)
    }

    /// Writes persistent state while only mentioning `extend_ttl_to_threshold`
    /// inside a doc/line comment.
    pub fn update_balance(env: Env, user: Address, amount: i128) {
        user.require_auth();
        let key = CacheKey::Balance(user);
        env.storage().persistent().set(&key, &amount);
        // TODO: call extend_ttl_to_threshold(&key, 1000, 5000) before release.
    }

    /// Touches instance storage directly so mixed storage types are covered.
    pub fn config_version(env: Env) -> u32 {
        env.storage().instance().get(&CacheKey::Config).unwrap_or(0)
    }

    /// Unused helper showing a dead Symbol reference; contains no storage call.
    pub fn label(env: Env) -> Symbol {
        Symbol::new(&env, "ttl_edge_cases")
    }
}

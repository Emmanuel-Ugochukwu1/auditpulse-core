//! Sample Soroban contract exercising temporary vs. persistent storage
//! without valid TTL extension calls (edge-case fixture for AP-STORAGE-001).

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, Symbol};

#[contracttype]
pub enum CacheKey {
    TempQuote(Address),
    PersistentPosition(Address),
}

#[contract]
pub struct StorageTtlVulnerable;

#[contractimpl]
impl StorageTtlVulnerable {
    /// Stores a short-lived quote in temporary storage without calling extend_ttl.
    pub fn cache_quote(env: Env, user: Address, price: i128) {
        user.require_auth();
        env.storage().temporary().set(&CacheKey::TempQuote(user), &price);
        // env.storage().temporary().extend_ttl(&CacheKey::TempQuote(user), 50, 100);
    }

    /// Reads persistent state with no TTL bump (only mentions extend_ttl in a comment).
    pub fn read_position(env: Env, user: Address) -> i128 {
        /* persistent().extend_ttl(&key, 100, 200) is intentionally omitted */
        let key = CacheKey::PersistentPosition(user);
        env.storage()
            .persistent()
            .get(&key)
            .unwrap_or(0)
    }

    /// Reads instance storage without extending TTL.
    pub fn label(env: Env) -> Symbol {
        Symbol::new(&env, "extend_ttl")
    }
}

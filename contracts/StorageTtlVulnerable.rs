//! Sample Soroban contract exercising mixed storage-kind TTL expiration
//! edge cases (fixture for AP-STORAGE-001 per-kind tracking).

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, Symbol};

#[contracttype]
pub enum CacheKey {
    TempQuote(Address),
    PersistentPosition(Address),
    InstanceLabel(Address),
}

#[contract]
pub struct StorageTtlVulnerable;

#[contractimpl]
impl StorageTtlVulnerable {
    /// Stores a short-lived quote in temporary storage and extends its TTL.
    pub fn cache_quote(env: Env, user: Address, price: i128) {
        user.require_auth();
        env.storage().temporary().set(&CacheKey::TempQuote(user), &price);
        env.storage().temporary().extend_ttl(&CacheKey::TempQuote(user), 50, 100);
    }

    /// Reads persistent state across a multi-line chain; extend_ttl appears
    /// only in a block comment and a string literal, so it must not silence
    /// the missing-extension finding for persistent storage.
    pub fn read_position(env: Env, user: Address) -> i128 {
        /* persistent().extend_ttl(&key, 100, 200) is intentionally omitted */
        let key = CacheKey::PersistentPosition(user);
        let _reminder = "env.storage().persistent().extend_ttl(&key, 100, 200)";
        env.storage()
            .persistent()
            .get(&key)
            .unwrap_or(0)
    }

    /// Writes instance storage without ever extending its TTL.
    pub fn label(env: Env, user: Address) {
        user.require_auth();
        env.storage().instance().set(&CacheKey::InstanceLabel(user), &Symbol::new(&env, "label"));
    }
}

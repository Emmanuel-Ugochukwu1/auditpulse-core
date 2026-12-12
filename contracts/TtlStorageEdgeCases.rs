//! Sample Soroban smart contract exercising unmanaged temporary vs. persistent
//! storage TTL edge cases for AuditPulse.
//!
//! Intentionally omits real `extend_ttl` calls (leaving only commented-out
//! hints) across both `temporary()` and `persistent()` storage tiers while
//! keeping auth and arithmetic safe so `AP-STORAGE-001` is isolated cleanly.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum StorageKey {
    TempQuote(Address),
    PersistentStake(Address),
}

#[contract]
pub struct TtlStorageEdgeCases;

#[contractimpl]
impl TtlStorageEdgeCases {
    /// Writes a short-lived quote to temporary storage without bumping its TTL.
    /// Commented-out extend_ttl calls must NOT silence AP-STORAGE-001.
    pub fn cache_quote(env: Env, user: Address, quote: i128) {
        user.require_auth();
        let key = StorageKey::TempQuote(user);
        env.storage().temporary().set(&key, &quote);
        // env.storage().temporary().extend_ttl(&key, 50, 100);
    }

    /// Reads temporary storage and falls back to persistent storage across a
    /// multiline chained call without extending TTL on either tier.
    pub fn record_stake(env: Env, user: Address, deposit: i128) -> i128 {
        user.require_auth();
        let temp_key = StorageKey::TempQuote(user.clone());
        let cached: i128 = env
            .storage()
            .temporary()
            .get(&temp_key)
            .unwrap_or(0);

        let persist_key = StorageKey::PersistentStake(user);
        let current: i128 = env
            .storage()
            .persistent()
            .get(&persist_key)
            .unwrap_or(0);

        let updated = current
            .checked_add(deposit)
            .and_then(|v| v.checked_add(cached))
            .unwrap_or(current);

        env.storage().persistent().set(&persist_key, &updated);
        /* TODO: env.storage().persistent().extend_ttl(&persist_key, 1000, 5000); */
        updated
    }
}

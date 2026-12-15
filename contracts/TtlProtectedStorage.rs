//! Sample Soroban contract exercising temporary vs. persistent storage with
//! valid TTL extension patterns (`extend_ttl`, `extend_ttl_to_threshold`, and
//! `get_extended`).
//!
//! Expected scanner behavior: no `AP-STORAGE-001` findings.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum VaultStorageKey {
    TempQuote(Address),
    PersistentStake(Address),
}

#[contract]
pub struct TtlProtectedStorage;

#[contractimpl]
impl TtlProtectedStorage {
    /// Stores a short-lived quote in temporary storage and bumps its TTL.
    pub fn cache_temp_quote(env: Env, user: Address, quote: i128) {
        user.require_auth();
        let key = VaultStorageKey::TempQuote(user);
        env.storage().temporary().set(&key, &quote);
        env.storage().temporary().extend_ttl(&key, 50, 100);
    }

    /// Reads a persistent stake and extends its TTL using `extend_ttl`.
    pub fn get_persistent_stake(env: Env, user: Address) -> i128 {
        let key = VaultStorageKey::PersistentStake(user);
        let stake = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().extend_ttl(&key, 1_000, 5_000);
        stake
    }

    /// Updates persistent stake using `extend_ttl_to_threshold` helper pattern.
    pub fn bump_with_threshold(env: Env, user: Address) {
        user.require_auth();
        let key = VaultStorageKey::PersistentStake(user);
        let entry = env.storage().persistent();
        extend_ttl_to_threshold(&entry, &key, 1_000, 5_000);
    }
}

fn extend_ttl_to_threshold<T>(
    _storage: &T,
    _key: &VaultStorageKey,
    _threshold: u32,
    _extend_to: u32,
) {
}

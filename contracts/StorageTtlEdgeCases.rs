//! Sample Soroban smart contract exercising temporary vs. persistent storage
//! TTL expiration edge cases for AuditPulse.
//!
//! Run directly with:
//!   `npx tsx src/index.ts contracts/StorageTtlEdgeCases.rs`
//!
//! This contract intentionally omits live `extend_ttl` calls while mixing
//! temporary cache entries, persistent user records, early returns, and
//! commented-out TTL reminders so the scanner flags `AP-STORAGE-001` without
//! noise from unrelated rules.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, Symbol};

#[contracttype]
#[derive(Clone)]
pub enum StorageKey {
    SessionNonce(Address),
    EscrowRecord(Address),
    Config,
}

#[contract]
pub struct StorageTtlEdgeCases;

#[contractimpl]
impl StorageTtlEdgeCases {
    /// Stores a short-lived nonce in temporary storage without bumping its TTL.
    /// Commented-out reminders must not silence the analyzer.
    pub fn record_nonce(env: Env, user: Address, nonce: u64) {
        user.require_auth();
        let key = StorageKey::SessionNonce(user);
        env.storage().temporary().set(&key, &nonce);
        // TODO: env.storage().temporary().extend_ttl(&key, 50, 100);
    }

    /// Reads temporary storage and promotes data into persistent storage on a
    /// conditional branch, leaving both entries vulnerable to silent expiry.
    pub fn promote_escrow(env: Env, user: Address, value: i128) -> bool {
        user.require_auth();
        let temp_key = StorageKey::SessionNonce(user.clone());
        if !env.storage().temporary().has(&temp_key) {
            return false;
        }

        let persistent_key = StorageKey::EscrowRecord(user);
        let existing: i128 = env
            .storage()
            .persistent()
            .get(&persistent_key)
            .unwrap_or(0);
        let updated = existing.saturating_add(value);
        env.storage().persistent().set(&persistent_key, &updated);
        /* env.storage().persistent().extend_ttl(&persistent_key, 1000, 5000); */
        true
    }

    /// Reads instance metadata without extending instance TTL.
    pub fn label(env: Env) -> Symbol {
        env.storage()
            .instance()
            .get(&StorageKey::Config)
            .unwrap_or_else(|| Symbol::new(&env, "default"))
    }
}

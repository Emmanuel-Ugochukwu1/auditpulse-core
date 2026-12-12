//! Clean counterpart Soroban contract demonstrating properly managed TTL
//! extensions across both `temporary()` and `persistent()` storage tiers.
//!
//! Expected scanner outcome: 0 findings across all default AuditPulse rules.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

const TEMP_TTL_THRESHOLD: u32 = 100;
const TEMP_TTL_EXTEND_TO: u32 = 500;
const PERSISTENT_TTL_THRESHOLD: u32 = 5_000;
const PERSISTENT_TTL_EXTEND_TO: u32 = 20_000;

#[contracttype]
pub enum ManagedKey {
    TempNonce(Address),
    PersistentBalance(Address),
}

#[contract]
pub struct TtlStorageManaged;

#[contractimpl]
impl TtlStorageManaged {
    /// Stores a temporary nonce and explicitly bumps its temporary TTL.
    pub fn set_temp_nonce(env: Env, user: Address, nonce: u64) {
        user.require_auth();
        let key = ManagedKey::TempNonce(user);
        env.storage().temporary().set(&key, &nonce);
        env.storage()
            .temporary()
            .extend_ttl(&key, TEMP_TTL_THRESHOLD, TEMP_TTL_EXTEND_TO);
    }

    /// Updates a persistent balance with checked arithmetic and bumps TTL on
    /// both persistent and temporary tiers when touched.
    pub fn add_persistent_balance(env: Env, user: Address, delta: i128) -> i128 {
        user.require_auth();
        let temp_key = ManagedKey::TempNonce(user.clone());
        if env.storage().temporary().has(&temp_key) {
            env.storage()
                .temporary()
                .extend_ttl(&temp_key, TEMP_TTL_THRESHOLD, TEMP_TTL_EXTEND_TO);
        }

        let persist_key = ManagedKey::PersistentBalance(user);
        let current: i128 = env
            .storage()
            .persistent()
            .get(&persist_key)
            .unwrap_or(0);
        let next = current.checked_add(delta).unwrap_or(current);

        env.storage().persistent().set(&persist_key, &next);
        env.storage()
            .persistent()
            .extend_ttl(&persist_key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND_TO);
        next
    }
}

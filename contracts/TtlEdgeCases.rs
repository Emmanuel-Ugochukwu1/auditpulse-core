//! Sample contract for testing TTL edge cases.
//! This contract contains various patterns of storage access and TTL management.

use soroban_sdk::{contract, contractimpl, contracttype, Env, Symbol};

#[contracttype]
pub struct TtlKey;

#[contract]
pub struct TtlEdgeCases;

#[contractimpl]
impl TtlEdgeCases {
    /// Case 1: Correctly extends temporary storage TTL.
    pub fn refresh_temporary(env: Env, key: Symbol) {
        let val: u32 = env.storage().temporary().get(&key).unwrap_or(0);
        env.storage().temporary().set(&key, &(val + 1));
        env.storage().temporary().extend_ttl(&key, 100, 200);
    }

    /// Case 2: Correctly extends persistent storage TTL using threshold.
    pub fn refresh_persistent(env: Env, key: Symbol) {
        let val: u32 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().set(&key, &(val + 1));
        env.storage().persistent().extend_ttl_to_threshold(&key, 100);
    }

    /// Case 3: Stale temporary storage (No extension).
    /// This should be flagged by AP-STORAGE-001.
    pub fn stale_temporary(env: Env, key: Symbol) {
        let val: u32 = env.storage().temporary().get(&key).unwrap_or(0);
        env.storage().temporary().set(&key, &(val + 1));
    }

    /// Case 4: Stale persistent storage (No extension).
    /// This should be flagged by AP-STORAGE-001.
    pub fn stale_persistent(env: Env, key: Symbol) {
        let val: u32 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().set(&key, &(val + 1));
    }

    /// Case 5: Extension inside a comment (Should NOT silence the rule).
    /// This should be flagged by AP-STORAGE-001.
    pub fn stale_with_commented_extension(env: Env, key: Symbol) {
        // env.storage().temporary().extend_ttl(&key, 100, 200);
        let val: u32 = env.storage().temporary().get(&key).unwrap_or(0);
        env.storage().temporary().set(&key, &(val + 1));
    }
}
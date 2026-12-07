//! Managed counterpart to TtlStorageEdgeCases.
//!
//! Temporary storage is bumped with extend_ttl, persistent storage with
//! extend_ttl_to_threshold, and instance storage with get_extended.
//! Scan: node dist/index.js sarif contracts/TtlStorageManaged.rs

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Session(Address),
    Balance(Address),
    Marker,
}

#[contract]
pub struct TtlStorageManaged;

#[contractimpl]
impl TtlStorageManaged {
    /// Temporary entry kept alive with extend_ttl on the same key.
    pub fn record_session(env: Env, owner: Address, nonce: u64) {
        owner.require_auth();
        let key = DataKey::Session(owner);
        env.storage()
            .temporary()
            .set(&key, &nonce);
        env.storage()
            .temporary()
            .extend_ttl(&key, 10, 20);
    }

    /// Persistent entry kept alive with extend_ttl_to_threshold.
    pub fn persist_balance(env: Env, owner: Address, amount: i128) {
        owner.require_auth();
        let key = DataKey::Balance(owner);
        env.storage()
            .persistent()
            .set(&key, &amount);
        env.storage()
            .persistent()
            .extend_ttl_to_threshold(&key, 100);
    }

    /// Instance entry read through get_extended, which refreshes its TTL.
    pub fn cache_marker(env: Env, owner: Address, marker: u32) {
        owner.require_auth();
        env.storage()
            .instance()
            .set(&DataKey::Marker, &marker);
        let _live = env
            .storage()
            .instance()
            .get_extended(&DataKey::Marker);
    }
}

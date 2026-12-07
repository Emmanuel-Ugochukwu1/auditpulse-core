//! Temporary vs persistent TTL edge cases with no real lifetime bump.
//!
//! extend_ttl shows up only in comments and string literals. Storage chains
//! are split across lines, and an expired temporary read panics with unwrap.
//! Scan: node dist/index.js sarif contracts/TtlStorageEdgeCases.rs

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Session(Address),
    Balance(Address),
    Marker,
}

#[contract]
pub struct TtlStorageEdgeCases;

#[contractimpl]
impl TtlStorageEdgeCases {
    /// Temporary entry. A line comment must not count as a TTL bump.
    pub fn record_session(env: Env, owner: Address, nonce: u64) {
        owner.require_auth();
        // env.storage().temporary().extend_ttl(&key, 10, 20);
        let key = DataKey::Session(owner);
        env.storage()
            .temporary()
            .set(&key, &nonce);
    }

    /// Persistent entry. extend_ttl inside a string must not count either.
    pub fn persist_balance(env: Env, owner: Address, amount: i128) {
        owner.require_auth();
        let key = DataKey::Balance(owner);
        let _decoy = "env.storage().persistent().extend_ttl(&key, 100, 200)";
        env.storage()
            .persistent()
            .set(&key, &amount);
    }

    /// Expired temporary read: a missing entry panics instead of returning Result.
    pub fn read_session(env: Env, owner: Address) -> u64 {
        let key = DataKey::Session(owner);
        env.storage()
            .temporary()
            .get(&key)
            .unwrap()
    }

    /// Instance entry. A block comment that mentions a bump is not one.
    pub fn cache_marker(env: Env, owner: Address, marker: u32) {
        owner.require_auth();
        /*
        env.storage()
            .instance()
            .extend_ttl(50, 100);
        */
        if marker == 0 {
            return;
        }
        env.storage().instance().set(&DataKey::Marker, &marker);
    }
}

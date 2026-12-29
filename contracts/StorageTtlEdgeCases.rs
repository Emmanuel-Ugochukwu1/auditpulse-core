//! Edge-case Soroban contract covering persistent, temporary, and instance
//! storage TTL expiration behavior (mixed kinds, aliases, multi-line chains).

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, Symbol};

#[contracttype]
pub enum TtlKey {
    Balance(Address),
    Session(Address),
    Config,
}

#[contract]
pub struct StorageTtlEdgeCases;

#[contractimpl]
impl StorageTtlEdgeCases {
    /// Persistent storage is extended via a multi-line chain, so it stays alive.
    pub fn deposit_persistent(env: Env, user: Address, amount: i128) {
        env.require_auth(&user);
        let key = TtlKey::Balance(user);
        env.storage()
            .persistent()
            .set(&key, &amount);
        env.storage()
            .persistent()
            .extend_ttl(&key, 100, 500);
    }

    /// Temporary storage is accessed WITHOUT extend_ttl; extending persistent
    /// elsewhere must NOT silence this finding.
    pub fn create_ephemeral_session(env: Env, user: Address, nonce: u64) {
        env.require_auth(&user);
        let key = TtlKey::Session(user);
        let temp_store = env.storage().temporary();
        temp_store.set(&key, &nonce);
        // Note: temp_store.extend_ttl(&key, 50, 100) intentionally omitted.
    }

    /// Instance storage read without extend_ttl.
    pub fn read_config(env: Env) -> Symbol {
        env.storage()
            .instance()
            .get(&TtlKey::Config)
            .unwrap_or_else(|| Symbol::new(&env, "default"))
    }
}

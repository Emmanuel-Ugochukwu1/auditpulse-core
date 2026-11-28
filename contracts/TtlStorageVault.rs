//! Soroban contract fixture exercising persistent and temporary storage TTLs.

use soroban_sdk::{contract, contractimpl, contracttype, Env, Symbol};

const TTL_THRESHOLD: u32 = 100;
const TTL_EXTEND_TO: u32 = 200;

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Persistent(Symbol),
    Temporary(Symbol),
}

#[contract]
pub struct TtlStorageVault;

#[contractimpl]
impl TtlStorageVault {
    /// Store a persistent value and keep its ledger entry alive.
    pub fn set_persistent(env: Env, key: Symbol, value: u32) {
        let storage = env.storage().persistent();
        let storage_key = DataKey::Persistent(key);
        storage.set(&storage_key, &value);
        storage.extend_ttl(&storage_key, TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    /// Read a value from persistent storage.
    pub fn get_persistent(env: Env, key: Symbol) -> Option<u32> {
        env.storage().persistent().get(&DataKey::Persistent(key))
    }

    /// Remove a value from persistent storage.
    pub fn remove_persistent(env: Env, key: Symbol) {
        env.storage().persistent().remove(&DataKey::Persistent(key));
    }

    /// Extend a persistent entry when it falls below the configured threshold.
    pub fn extend_persistent_ttl(env: Env, key: Symbol) {
        env.storage().persistent().extend_ttl(
            &DataKey::Persistent(key),
            TTL_THRESHOLD,
            TTL_EXTEND_TO,
        );
    }

    /// Store a temporary value and keep its ledger entry alive.
    pub fn set_temporary(env: Env, key: Symbol, value: u32) {
        let storage = env.storage().temporary();
        let storage_key = DataKey::Temporary(key);
        storage.set(&storage_key, &value);
        storage.extend_ttl(&storage_key, TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    /// Read a value from temporary storage.
    pub fn get_temporary(env: Env, key: Symbol) -> Option<u32> {
        env.storage().temporary().get(&DataKey::Temporary(key))
    }

    /// Remove a value from temporary storage.
    pub fn remove_temporary(env: Env, key: Symbol) {
        env.storage().temporary().remove(&DataKey::Temporary(key));
    }

    /// Extend a temporary entry when it falls below the configured threshold.
    pub fn extend_temporary_ttl(env: Env, key: Symbol) {
        env.storage().temporary().extend_ttl(
            &DataKey::Temporary(key),
            TTL_THRESHOLD,
            TTL_EXTEND_TO,
        );
    }
}

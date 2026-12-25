//! Sample Soroban contract demonstrating proper TTL extensions across
//! temporary, persistent (direct, aliased, and via in-file helper), and
//! instance storage, plus get_extended (fixture for AP-STORAGE-001).

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum VaultKey {
    TempNonce(Address),
    PersistentBalance(Address),
    InstanceNonce(Address),
}

#[contract]
pub struct StorageTtlExtended;

#[contractimpl]
impl StorageTtlExtended {
    /// Writes to temporary storage and extends its TTL on a direct chain.
    pub fn set_temp_nonce(env: Env, user: Address, nonce: u64) {
        user.require_auth();
        let key = VaultKey::TempNonce(user);
        env.storage().temporary().set(&key, &nonce);
        env.storage().temporary().extend_ttl(&key, 100, 500);
    }

    /// Reads persistent storage through an aliased handle and extends it.
    pub fn bump_balance(env: Env, user: Address) -> i128 {
        user.require_auth();
        let key = VaultKey::PersistentBalance(user);
        let store = env.storage().persistent();
        let current: i128 = store.get(&key).unwrap_or(0);
        store.extend_ttl(&key, 1_000, 10_000);
        current
    }

    /// Extends persistent storage through an in-file helper.
    pub fn extend_persistent(env: Env, user: Address) {
        user.require_auth();
        let key = VaultKey::PersistentBalance(user);
        extend_ttl_to_threshold(&env, &key);
    }

    /// Touches instance storage and extends via get_extended.
    pub fn touch_instance(env: Env, user: Address) {
        user.require_auth();
        let key = VaultKey::InstanceNonce(user);
        env.storage().instance().get_extended(&key, 100, 200);
    }
}

fn extend_ttl_to_threshold(env: &Env, key: &VaultKey) {
    env.storage().persistent().extend_ttl(key, 1_000, 10_000);
}

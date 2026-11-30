//! Sample Soroban contract demonstrating proper TTL extensions across
//! temporary, persistent, and instance storage.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum VaultKey {
    TempNonce(Address),
    PersistentBalance(Address),
}

#[contract]
pub struct StorageTtlExtended;

#[contractimpl]
impl StorageTtlExtended {
    /// Writes to temporary storage and extends its TTL.
    pub fn set_temp_nonce(env: Env, user: Address, nonce: u64) {
        user.require_auth();
        let key = VaultKey::TempNonce(user);
        env.storage().temporary().set(&key, &nonce);
        env.storage().temporary().extend_ttl(&key, 100, 500);
    }

    /// Reads and extends persistent storage via extend_ttl_to_threshold.
    pub fn bump_balance(env: Env, user: Address) -> i128 {
        user.require_auth();
        let key = VaultKey::PersistentBalance(user);
        let current: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        extend_ttl_to_threshold(&env, &key);
        current
    }
}

fn extend_ttl_to_threshold(env: &Env, key: &VaultKey) {
    env.storage().persistent().extend_ttl(key, 1_000, 10_000);
}

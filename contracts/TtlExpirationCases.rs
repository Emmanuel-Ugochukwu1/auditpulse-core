//! Sample Soroban contract exercising storage expiration edge cases across
//! temporary, instance, and persistent storage tiers.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, Symbol};

#[contracttype]
#[derive(Clone)]
pub enum ExpirationKey {
    TempNonce(Address),
    InstanceConfig,
    PersistentDeposit(Address),
}

#[contract]
pub struct TtlExpirationCases;

#[contractimpl]
impl TtlExpirationCases {
    /// Writes a temporary nonce without extending TTL; once expired, reads
    /// return `None` and `.unwrap()` panics.
    pub fn write_expiring_nonce(env: Env, user: Address, nonce: u64) {
        user.require_auth();
        let key = ExpirationKey::TempNonce(user);
        env.storage().temporary().set(&key, &nonce);
    }

    /// Reads an expiring temporary nonce safely with `unwrap_or` fallback.
    pub fn read_nonce_or_zero(env: Env, user: Address) -> u64 {
        let key = ExpirationKey::TempNonce(user);
        env.storage().temporary().get(&key).unwrap_or(0)
    }

    /// Reads persistent deposit without bumping TTL.
    pub fn read_persistent_deposit(env: Env, user: Address) -> i128 {
        let key = ExpirationKey::PersistentDeposit(user);
        env.storage().persistent().get(&key).unwrap_or(0)
    }

    /// Reads instance config key without bumping instance TTL.
    pub fn read_instance_config(env: Env) -> Symbol {
        env.storage()
            .instance()
            .get(&ExpirationKey::InstanceConfig)
            .unwrap_or_else(|| Symbol::new(&env, "default"))
    }
}

//! Sample Soroban contract exercising temporary vs. persistent storage TTL
//! edge cases and producing rich SARIF 2.1.0 CI/CD metadata.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, Symbol};

#[contracttype]
pub enum StorageKey {
    TempSession(Address),
    PersistentBalance(Address),
}

#[contract]
pub struct SarifTtlEdgeVault;

#[contractimpl]
impl SarifTtlEdgeVault {
    /// Stores a short-lived session value in temporary storage without calling
    /// extend_ttl while persistent storage is also accessed without TTL renewal.
    pub fn record_session(env: Env, user: Address, nonce: u64) {
        env.require_auth(&user);
        env.storage()
            .temporary()
            .set(&StorageKey::TempSession(user.clone()), &nonce);
        let _balance: i128 = env
            .storage()
            .persistent()
            .get(&StorageKey::PersistentBalance(user))
            .unwrap();
    }

    /// Reads persistent storage without any authorization check when updating.
    pub fn unsafe_set_marker(env: Env, key: Symbol, marker: i128) {
        env.storage().persistent().set(&key, &marker);
    }
}

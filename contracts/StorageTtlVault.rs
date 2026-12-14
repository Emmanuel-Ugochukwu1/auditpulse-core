//! Sample Soroban smart contract exercising temporary vs. persistent storage
//! TTL extension edge cases for AuditPulse scanning and SARIF reporting.
//!
//! Intentionally omits `extend_ttl` on both persistent and temporary ledger
//! writes (leaving only a commented-out reminder) so `AP-STORAGE-001` fires.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, Symbol};

#[contracttype]
pub enum StorageKey {
    PersistentBalance(Address),
    TempSessionNonce(Address),
    InstanceAdmin,
}

#[contract]
pub struct StorageTtlVault;

#[contractimpl]
impl StorageTtlVault {
    /// Writes persistent balance without calling extend_ttl.
    pub fn set_balance(env: Env, owner: Address, amount: i128) {
        owner.require_auth();
        // TODO: env.storage().persistent().extend_ttl(&key, 100, 500);
        let key = StorageKey::PersistentBalance(owner);
        env.storage().persistent().set(&key, &amount);
    }

    /// Writes temporary session nonce without calling extend_ttl.
    pub fn record_temp_nonce(env: Env, user: Address, nonce: u64) {
        user.require_auth();
        let key = StorageKey::TempSessionNonce(user);
        env.storage().temporary().set(&key, &nonce);
    }

    /// Reads persistent balance; expired entries silently return None.
    pub fn get_balance(env: Env, owner: Address) -> i128 {
        let key = StorageKey::PersistentBalance(owner);
        env.storage().persistent().get(&key).unwrap_or(0)
    }

    /// Reads instance storage key.
    pub fn has_admin(env: Env) -> bool {
        env.storage().instance().has(&StorageKey::InstanceAdmin)
    }

    /// Pure helper without storage access.
    pub fn label(env: Env) -> Symbol {
        Symbol::new(&env, "ttl_vault")
    }
}

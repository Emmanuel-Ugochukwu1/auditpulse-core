//! Sample Soroban contract exercising temporary vs. persistent storage TTL
//! edge cases where `extend_ttl` is missing or only appears in comments.
//!
//! Expected scanner behavior: flags `AP-STORAGE-001` on the first storage
//! access because commented-out `extend_ttl` calls do not extend ledger TTL.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, Symbol};

#[contracttype]
#[derive(Clone)]
pub enum StorageKey {
    TempSession(Address),
    PersistentBalance(Address),
}

#[contract]
pub struct TtlEdgeCases;

#[contractimpl]
impl TtlEdgeCases {
    /// Writes a temporary session entry without calling `extend_ttl`.
    /// The commented-out call below must not suppress AP-STORAGE-001.
    pub fn set_temp_session(env: Env, user: Address, nonce: u64) {
        user.require_auth();
        let key = StorageKey::TempSession(user);
        env.storage().temporary().set(&key, &nonce);
        // env.storage().temporary().extend_ttl(&key, 100, 200);
    }

    /// Reads persistent balance without bumping TTL.
    pub fn get_persistent_balance(env: Env, user: Address) -> i128 {
        let key = StorageKey::PersistentBalance(user);
        env.storage().persistent().get(&key).unwrap_or(0)
    }

    /// Writes persistent balance using checked arithmetic, still missing TTL bump.
    pub fn credit_persistent_balance(
        env: Env,
        user: Address,
        delta: i128,
    ) -> Result<i128, Symbol> {
        user.require_auth();
        let key = StorageKey::PersistentBalance(user);
        let current: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        let updated = current
            .checked_add(delta)
            .ok_or_else(|| Symbol::new(&env, "overflow"))?;
        env.storage().persistent().set(&key, &updated);
        Ok(updated)
    }
}

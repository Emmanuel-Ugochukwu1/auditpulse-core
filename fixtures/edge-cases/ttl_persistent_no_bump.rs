//! Edge-case fixture: persistent storage is written and read but never
//! bumped with `extend_ttl`, so the entry silently expires once its TTL
//! drops to zero and reads come back as `None`.
//!
//! Expected: AP-STORAGE-001 fires exactly once (file-level rule), located
//! on the first storage access.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Balance(Address),
}

#[contract]
pub struct PersistentNoBump;

#[contractimpl]
impl PersistentNoBump {
    /// Writes a persistent balance and never extends its TTL.
    pub fn set_balance(env: Env, who: Address, amount: i128) {
        who.require_auth();
        env.storage().persistent().set(&DataKey::Balance(who), &amount);
    }

    /// Reads a persistent balance and never extends its TTL.
    pub fn balance_of(env: Env, who: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::Balance(who))
            .unwrap_or(0)
    }
}

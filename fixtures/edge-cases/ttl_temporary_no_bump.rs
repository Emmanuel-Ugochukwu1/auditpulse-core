//! Edge-case fixture: temporary storage is written and read but never
//! bumped. Temporary entries have the tightest TTL budget, so this is the
//! most aggressive form of the silent-expiry bug.
//!
//! Expected: AP-STORAGE-001 fires exactly once (file-level rule), located
//! on the first storage access.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Nonce(Address),
}

#[contract]
pub struct TemporaryNoBump;

#[contractimpl]
impl TemporaryNoBump {
    /// Writes a temporary nonce and never extends its TTL.
    pub fn set_nonce(env: Env, who: Address, nonce: u64) {
        who.require_auth();
        env.storage().temporary().set(&DataKey::Nonce(who), &nonce);
    }

    /// Reads a temporary nonce and never extends its TTL.
    pub fn nonce_of(env: Env, who: Address) -> u64 {
        env.storage()
            .temporary()
            .get(&DataKey::Nonce(who))
            .unwrap_or(0)
    }
}

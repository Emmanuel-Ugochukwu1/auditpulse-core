//! Storage TTL reference contract for AuditPulse (AP-STORAGE-001).
//!
//! Exercises both Soroban storage classes and both supported TTL extension
//! APIs, so the scanner's temporary-vs-persistent handling is covered by a
//! realistic, correctly-extended contract:
//!
//!   * persistent entries: `extend_ttl` and `extend_ttl_to_threshold`
//!   * temporary entries:  `extend_ttl`
//!
//! Scanning this file must produce zero findings. Vulnerable variants and the
//! mixed-storage edge cases are exercised in `tests/storageTtl.test.ts`.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Balance(Address),
    Nonce(Address),
    Config,
}

const PERSISTENT_BUMP: u32 = 100;
const PERSISTENT_EXTEND: u32 = 5_000;
const TEMPORARY_BUMP: u32 = 50;
const TEMPORARY_EXTEND: u32 = 1_000;
const PERSISTENT_THRESHOLD: u32 = 5_000;

#[contract]
pub struct StorageTtlVault;

#[contractimpl]
impl StorageTtlVault {
    /// Persistent write followed by an explicit TTL bump.
    pub fn set_balance(env: Env, who: Address, amount: i128) {
        env.require_auth(&who);
        let key = DataKey::Balance(who);
        env.storage().persistent().set(&key, &amount);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_BUMP, PERSISTENT_EXTEND);
    }

    /// Temporary write followed by an explicit TTL bump.
    pub fn set_nonce(env: Env, who: Address, nonce: u64) {
        env.require_auth(&who);
        let key = DataKey::Nonce(who);
        env.storage().temporary().set(&key, &nonce);
        env.storage()
            .temporary()
            .extend_ttl(&key, TEMPORARY_BUMP, TEMPORARY_EXTEND);
    }

    /// Persistent read refreshed up to the persistence threshold.
    pub fn balance(env: Env, who: Address) -> i128 {
        let key = DataKey::Balance(who);
        let value = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage()
            .persistent()
            .extend_ttl_to_threshold(&key, PERSISTENT_THRESHOLD);
        value
    }

    /// Temporary read followed by an explicit TTL bump.
    pub fn nonce(env: Env, who: Address) -> u64 {
        let key = DataKey::Nonce(who);
        let value = env.storage().temporary().get(&key).unwrap_or(0);
        env.storage()
            .temporary()
            .extend_ttl(&key, TEMPORARY_BUMP, TEMPORARY_EXTEND);
        value
    }

    /// Instance storage is contract-level and has no per-key TTL.
    pub fn config(env: Env) -> u32 {
        env.storage().instance().get(&DataKey::Config).unwrap_or(0)
    }
}

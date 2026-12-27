//! Sample Soroban smart contract with missing TTL extensions across
//! temporary and persistent storage (including commented-out calls).
//!
//! Expected AuditPulse scan result: AP-STORAGE-001 (severity: high).

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct TtlExpiredVulnerable;

#[contractimpl]
impl TtlExpiredVulnerable {
    /// Writes to temporary storage with no extend_ttl call.
    pub fn stale_temporary(env: Env, caller: Address, key: Symbol) {
        caller.require_auth();
        let val: u32 = env.storage().temporary().get(&key).unwrap_or(0);
        env.storage().temporary().set(&key, &(val + 1));
    }

    /// Writes to persistent storage with no extend_ttl call.
    pub fn stale_persistent(env: Env, caller: Address, key: Symbol) {
        caller.require_auth();
        let val: u32 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().set(&key, &(val + 1));
    }

    /// Commented-out extensions (line and block) must not silence AP-STORAGE-001.
    pub fn stale_commented_extension(env: Env, caller: Address, key: Symbol) {
        caller.require_auth();
        // env.storage().temporary().extend_ttl(&key, 100, 200);
        /* env.storage().persistent().extend_ttl_to_threshold(&key, 100); */
        let val: u32 = env.storage().temporary().get(&key).unwrap_or(0);
        env.storage().temporary().set(&key, &(val + 1));
    }
}

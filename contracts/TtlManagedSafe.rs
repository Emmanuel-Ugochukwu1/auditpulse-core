//! Sample Soroban smart contract with properly managed TTL extensions
//! across temporary and persistent ledger storage.
//!
//! Expected AuditPulse scan result: 0 findings (AP-STORAGE-001 stays silent).

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct TtlManagedSafe;

#[contractimpl]
impl TtlManagedSafe {
    /// Extends temporary storage TTL after updating a session entry.
    pub fn refresh_temporary(env: Env, caller: Address, key: Symbol) {
        caller.require_auth();
        let val: u32 = env.storage().temporary().get(&key).unwrap_or(0);
        env.storage().temporary().set(&key, &(val + 1));
        env.storage().temporary().extend_ttl(&key, 100, 200);
    }

    /// Extends persistent storage TTL using extend_ttl_to_threshold.
    pub fn refresh_persistent(env: Env, caller: Address, key: Symbol) {
        caller.require_auth();
        let val: u32 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().set(&key, &(val + 1));
        env.storage().persistent().extend_ttl_to_threshold(&key, 100);
    }

    /// Reads ledger data while extending TTL via get_extended.
    pub fn read_extended(env: Env, key: Symbol) -> u32 {
        env.storage().temporary().get_extended(&key).unwrap_or(0)
    }
}

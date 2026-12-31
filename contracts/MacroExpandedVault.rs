//! Sample Soroban smart contract demonstrating macro expansions and complex
//! storage TTL extensions under temporary vs persistent storage transitions.
//! Used to test AuditPulse detection coverage for macro-expanded logic and TTL rules.

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct MacroExpandedVault;

#[contractimpl]
impl MacroExpandedVault {
    /// Temporary storage access without extend_ttl should be flagged by AP-STORAGE-001.
    pub fn read_temp(env: Env, key: Symbol) -> i128 {
        env.storage().temporary().get(&key).unwrap_or(0)
    }

    /// Persistent storage access with proper extend_ttl should remain clean.
    pub fn update_persistent(env: Env, admin: Address, key: Symbol, value: i128) {
        admin.require_auth();
        env.storage().persistent().set(&key, &value);
        env.storage().persistent().extend_ttl(&key, 100, 200);
    }
}

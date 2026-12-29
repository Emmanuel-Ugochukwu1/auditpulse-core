//! Safe fixture: temporary, persistent, and instance entries are extended.
//!
//! Expected findings: none. Each writer is auth-gated before its storage
//! write, every tier receives an explicit TTL extension, and reads use
//! unwrap_or instead of panicking accessors.

use soroban_sdk::{contract, contractimpl, symbol_short, Address, Env, Symbol};

const PROFILE: Symbol = symbol_short!("PROFILE");
const SESSION: Symbol = symbol_short!("SESSION");
const CONFIG: Symbol = symbol_short!("CONFIG");

#[contract]
pub struct ManagedTtl;

#[contractimpl]
impl ManagedTtl {
    /// Persistent data is extended beyond a low-water threshold.
    pub fn save_profile(env: Env, owner: Address, value: u32) {
        owner.require_auth();
        let storage = env.storage().persistent();
        storage.set(&PROFILE, &value);
        storage.extend_ttl(&PROFILE, 100, 1_000);
    }

    /// Temporary data gets a shorter, explicit lifetime.
    pub fn save_session(env: Env, owner: Address, value: u32) {
        owner.require_auth();
        let storage = env.storage().temporary();
        storage.set(&SESSION, &value);
        storage.extend_ttl(&SESSION, 20, 200);
    }

    /// Instance storage uses its threshold/extend-to form.
    pub fn save_config(env: Env, owner: Address, value: u32) {
        owner.require_auth();
        let storage = env.storage().instance();
        storage.set(&CONFIG, &value);
        storage.extend_ttl(100, 1_000);
    }

    /// Expired temporary data is handled as an ordinary missing value.
    pub fn session_value(env: Env) -> u32 {
        env.storage().temporary().get(&SESSION).unwrap_or(0)
    }
}

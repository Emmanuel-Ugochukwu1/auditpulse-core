//! Sample contract for AP-STORAGE-001 per-kind TTL coverage.
//!
//! Temporary entries are extended, persistent and instance entries are
//! not. Extending one storage kind does not keep another kind alive, so
//! the scanner is expected to report exactly two findings for this file:
//! one for `persistent`, one for `instance`, and none for `temporary`.

use soroban_sdk::{contract, contractimpl, Env, Symbol};

#[contract]
pub struct TtlStorageKinds;

#[contractimpl]
impl TtlStorageKinds {
    /// Persistent write with no extend_ttl: flagged.
    pub fn save_balance(env: Env, user: Symbol, amount: i128) {
        env.storage().persistent().set(&user, &amount);
    }

    /// Temporary write, extended: not flagged.
    pub fn save_session(env: Env, user: Symbol, amount: i128) {
        env.storage().temporary().set(&user, &amount);
        env.storage().temporary().extend_ttl(&user, 100, 200);
    }

    /// Instance write with no extend_ttl: flagged.
    pub fn save_admin(env: Env, admin: Symbol) {
        env.storage().instance().set(&admin, &admin);
    }
}

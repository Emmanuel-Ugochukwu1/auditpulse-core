//! Edge-case scan target for the TTL / storage-expiration rule (AP-STORAGE-001).
//!
//! The rule is file-level: any ledger storage access in a file that never
//! bumps a TTL (`extend_ttl`, `extend_ttl_to_threshold`, `get_extended`) is
//! reported once, at the first storage access. This contract exercises the
//! persistent / temporary / instance variants without any TTL bump, so the
//! scanner reports exactly one finding, anchored in `save_balance`.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
    Balance(Address),
    Nonce,
}

#[contract]
pub struct TtlEdgeCases;

#[contractimpl]
impl TtlEdgeCases {
    /// Persistent entry written without bumping its TTL.
    pub fn save_balance(env: Env, who: Address, amount: i128) {
        who.require_auth();
        env.storage().persistent().set(&DataKey::Balance(who), &amount);
    }

    /// Temporary entry (a replay nonce) written without a TTL bump.
    pub fn save_nonce(env: Env, caller: Address, nonce: u64) {
        caller.require_auth();
        env.storage().temporary().set(&DataKey::Nonce, &nonce);
    }

    /// Instance state written without a TTL bump.
    pub fn set_admin(env: Env, admin: Address) {
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
    }
}

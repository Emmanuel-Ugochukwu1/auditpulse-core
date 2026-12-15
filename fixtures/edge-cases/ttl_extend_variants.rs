//! Edge-case fixture: storage is bumped through the *alternate* primitives
//! (`extend_ttl_to_threshold`, `get_extended`) rather than the classic
//! `extend_ttl(key, threshold, extend_to)` form.
//!
//! Expected: AP-STORAGE-001 stays silent — the rule must recognise every
//! documented bump primitive, not only `extend_ttl`.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Balance(Address),
    Config,
}

#[contract]
pub struct TtlExtendVariants;

#[contractimpl]
impl TtlExtendVariants {
    /// Persistent read via `get_extended`: fetch + bump in one call.
    pub fn balance_of(env: Env, who: Address) -> i128 {
        env.storage()
            .persistent()
            .get_extended(&DataKey::Balance(who))
            .and_then(|entry| entry.val)
            .unwrap_or(0)
    }

    /// Instance write followed by the threshold-based bump helper.
    pub fn set_config(env: Env, admin: Address, value: u32) {
        admin.require_auth();
        env.storage().instance().set(&DataKey::Config, &value);
        env.storage().instance().extend_ttl_to_threshold(&DataKey::Config, 16, 4096);
    }
}

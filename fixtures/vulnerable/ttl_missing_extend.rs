//! Vulnerable fixture (issue #3): temporary and persistent entries are
//! written and read back, but no entry's TTL is ever extended. Both tiers
//! can expire silently, after which reads return None.
//! Expected findings: AP-STORAGE-001 (file-level, reported once).

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct TtlMissingExtend;

#[contractimpl]
impl TtlMissingExtend {
    pub fn save_profile(env: Env, owner: Address, name: Symbol) {
        owner.require_auth();
        env.storage().persistent().set(&owner, &name);
    }

    pub fn cache_session(env: Env, owner: Address, nonce: u64) {
        owner.require_auth();
        env.storage().temporary().set(&owner, &nonce);
    }

    pub fn load_profile(env: Env, owner: Address) -> Option<Symbol> {
        env.storage().persistent().get(&owner)
    }
}

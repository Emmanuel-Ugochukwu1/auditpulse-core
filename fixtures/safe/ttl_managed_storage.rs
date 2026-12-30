//! Safe fixture (issue #3): every temporary/persistent entry that is
//! written also has its TTL extended past a threshold, so neither tier
//! expires silently. Expected findings: none.

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct TtlManagedStorage;

#[contractimpl]
impl TtlManagedStorage {
    pub fn save_profile(env: Env, owner: Address, name: Symbol) {
        owner.require_auth();
        let storage = env.storage().persistent();
        storage.set(&owner, &name);
        storage.extend_ttl(&owner, 100, 500);
    }

    pub fn cache_session(env: Env, owner: Address, nonce: u64) {
        owner.require_auth();
        let storage = env.storage().temporary();
        storage.set(&owner, &nonce);
        storage.extend_ttl(&owner, 50, 200);
    }

    pub fn load_profile(env: Env, owner: Address) -> Option<Symbol> {
        let storage = env.storage().persistent();
        let name = storage.get(&owner);
        if name.is_some() {
            storage.extend_ttl(&owner, 100, 500);
        }
        name
    }
}

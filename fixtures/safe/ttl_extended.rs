//! Safe fixture: every storage type that is written also has its TTL
//! extended, covering the persistent, temporary, and instance forms of
//! the call. Expected findings: none.

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct ManagedStore;

#[contractimpl]
impl ManagedStore {
    pub fn save_profile(env: Env, owner: Address, value: u32) {
        owner.require_auth();
        env.storage().persistent().set(&owner, &value);
        env.storage().persistent().extend_ttl(&owner, 100, 200);
        env.storage().temporary().set(&owner, &value);
        env.storage().temporary().extend_ttl(&owner, 100, 200);
    }

    pub fn save_setting(env: Env, admin: Address, value: u32) {
        admin.require_auth();
        let key = Symbol::new(&env, "setting");
        env.storage().instance().set(&key, &value);
        env.storage().instance().extend_ttl(100, 200);
    }
}

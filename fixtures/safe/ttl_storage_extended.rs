//! Safe fixture: temporary, persistent, and instance storage entries
//! properly extended with extend_ttl and extend_ttl_to_threshold.
//! Expected findings: none.

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol, Threshold};

#[contract]
pub struct SafeTtlVault;

#[contractimpl]
impl SafeTtlVault {
    pub fn set_temp_session(env: Env, user: Address, session_id: u64) {
        env.require_auth(&user);
        env.storage().temporary().set(&user, &session_id);
        env.storage().temporary().extend_ttl(&user, 50, 120);
    }

    pub fn save_persistent_quota(env: Env, user: Address, quota: i128) {
        env.require_auth(&user);
        env.storage().persistent().set(&user, &quota);
        env.storage()
            .persistent()
            .extend_ttl_to_threshold(&user, Threshold::Persistent);
    }

    pub fn touch_instance(env: Env, admin: Address) {
        env.require_auth(&admin);
        env.storage()
            .instance()
            .set(&Symbol::new(&env, "admin"), &admin);
        env.storage()
            .instance()
            .extend_ttl(&Symbol::new(&env, "admin"), 100, 200);
    }
}

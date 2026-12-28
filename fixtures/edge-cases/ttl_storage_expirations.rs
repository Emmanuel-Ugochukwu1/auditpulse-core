//! Edge-case fixture: persistent, temporary and instance storage are
//! read and written, but no entry is ever bumped with extend_ttl.
//! Expected findings: AP-STORAGE-001 exactly once (file-level rule),
//! reported at the first storage access.

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct TtlExpirations;

#[contractimpl]
impl TtlExpirations {
    pub fn save(env: Env, admin: Address, value: u32) {
        admin.require_auth();
        let key = Symbol::new(&env, "config");
        env.storage().persistent().set(&key, &value);
        env.storage().temporary().set(&key, &value);
        env.storage().instance().set(&key, &value);
    }

    pub fn load(env: Env) -> u32 {
        let key = Symbol::new(&env, "config");
        env.storage().persistent().get(&key).unwrap_or_default()
    }
}

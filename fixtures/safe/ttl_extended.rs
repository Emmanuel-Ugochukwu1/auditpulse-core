//! Safe fixture: storage entries are kept alive with extend_ttl after
//! every write. Expected findings: none.

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct TtlExtended;

#[contractimpl]
impl TtlExtended {
    pub fn save(env: Env, admin: Address, value: u32) {
        admin.require_auth();
        let key = Symbol::new(&env, "config");
        env.storage().persistent().set(&key, &value);
        env.storage().persistent().extend_ttl(&key, 100, 200);
        env.storage().temporary().set(&key, &value);
        env.storage().temporary().extend_ttl(&key, 100, 200);
    }
}

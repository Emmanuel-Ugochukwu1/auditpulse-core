//! Edge-case fixture: extend_ttl appears only in a comment and a string
//! literal, never as a real call. Expected findings: AP-STORAGE-001.

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct TtlCommentOnly;

#[contractimpl]
impl TtlCommentOnly {
    pub fn save(env: Env, admin: Address, value: u32) {
        admin.require_auth();
        // TODO: call env.storage().persistent().extend_ttl(&key, 100, 200);
        let _note = "extend_ttl is planned but not implemented";
        let key = Symbol::new(&env, "config");
        env.storage().persistent().set(&key, &value);
    }
}

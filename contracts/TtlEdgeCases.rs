//! Sample Soroban contract: temporary vs. persistent TTL edge cases
//! (issue #3).
//!
//! Covered edges:
//! - temporary entry extended with threshold == extend_to (bump only
//!   when the entry is about to expire, to exactly the threshold);
//! - persistent entry extended far beyond its threshold;
//! - instance storage, which has no per-entry TTL to extend;
//! - read paths that re-extend before returning, so a hot entry never
//!   lapses between calls.
//!
//! Every temporary/persistent write is paired with extend_ttl, so this
//! file is expected to scan clean for AP-STORAGE-001. The companion
//! tests mutate it (dropping each extend_ttl, moving it into a comment)
//! and assert the rule fires.

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

const TEMP_THRESHOLD: u32 = 100;
const TEMP_EXTEND_TO: u32 = 100;
const PERSISTENT_THRESHOLD: u32 = 1_000;
const PERSISTENT_EXTEND_TO: u32 = 100_000;

#[contract]
pub struct TtlEdgeCases;

#[contractimpl]
impl TtlEdgeCases {
    pub fn put_temporary(env: Env, owner: Address, value: u64) {
        owner.require_auth();
        let key = Symbol::new(&env, "session");
        env.storage().temporary().set(&key, &value);
        env.storage()
            .temporary()
            .extend_ttl(&key, TEMP_THRESHOLD, TEMP_EXTEND_TO);
    }

    pub fn put_persistent(env: Env, owner: Address, value: u64) {
        owner.require_auth();
        let key = Symbol::new(&env, "balance");
        env.storage().persistent().set(&key, &value);
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_THRESHOLD,
            PERSISTENT_EXTEND_TO,
        );
    }

    pub fn touch_instance(env: Env, owner: Address) {
        owner.require_auth();
        // Instance storage lives and dies with the contract instance;
        // there is no per-entry extend_ttl for it.
        env.storage()
            .instance()
            .set(&Symbol::new(&env, "admin"), &owner);
    }

    pub fn get_persistent(env: Env) -> u64 {
        let key = Symbol::new(&env, "balance");
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_THRESHOLD,
            PERSISTENT_EXTEND_TO,
        );
        env.storage().persistent().get(&key).unwrap_or(0)
    }
}

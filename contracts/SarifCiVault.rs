//! Sample Soroban contract used as the SARIF CI scan target (issue #1).
//!
//! Exercises temporary vs. persistent storage TTL extension at the edges:
//! a temporary entry bumped exactly at its threshold, and a persistent
//! entry extended well past it. Both writes are auth-gated and followed
//! by extend_ttl, so this file is expected to scan clean; the SARIF test
//! asserts that, and separately asserts that a deliberately unextended
//! variant produces a fingerprinted SARIF result for Code Scanning.

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

const TEMP_THRESHOLD: u32 = 100;
const TEMP_EXTEND_TO: u32 = 100; // edge: extend_to == threshold
const PERSISTENT_THRESHOLD: u32 = 1_000;
const PERSISTENT_EXTEND_TO: u32 = 100_000;

#[contract]
pub struct SarifCiVault;

#[contractimpl]
impl SarifCiVault {
    pub fn put_temporary(env: Env, owner: Address, value: u64) {
        owner.require_auth();
        let key = Symbol::new(&env, "temp_entry");
        env.storage().temporary().set(&key, &value);
        env.storage()
            .temporary()
            .extend_ttl(&key, TEMP_THRESHOLD, TEMP_EXTEND_TO);
    }

    pub fn put_persistent(env: Env, owner: Address, value: u64) {
        owner.require_auth();
        let key = Symbol::new(&env, "persistent_entry");
        env.storage().persistent().set(&key, &value);
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_THRESHOLD,
            PERSISTENT_EXTEND_TO,
        );
    }
}

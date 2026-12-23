//! Issue #3 fixture: edge cases for storage TTL extension.
//!
//! Expected AP-STORAGE-001 findings:
//! - temporary storage is written in `record_session` but only persistent
//!   storage has its TTL extended (line of the temporary `set`);
//! Functions whose persistent entries are extended through a local handle
//! (`let entry = env.storage().persistent()`) stay covered.
#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct TtlStorageEdgeCases;

#[contractimpl]
impl TtlStorageEdgeCases {
    pub fn record_session(env: Env, user: Address) {
        env.storage().temporary().set(&user, &1u32);
    }

    pub fn deposit(env: Env, user: Address, amount: i128) {
        env.storage().persistent().set(&user, &amount);
        let entry = env.storage().persistent();
        entry.extend_ttl(&user, 100, 200);
    }
}

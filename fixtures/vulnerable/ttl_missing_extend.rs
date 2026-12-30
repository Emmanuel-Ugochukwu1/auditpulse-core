//! Vulnerable fixture: persistent and temporary entries are written and
//! read back, but nothing in the file ever extends their TTL, so both
//! entries can expire silently and later reads return the default.
//!
//! Expected findings: exactly one AP-STORAGE-001. The rule is file-level,
//! so the two unmanaged storage types still produce a single finding.
//! Writes are auth-gated and reads use a default, so no other rule fires.

use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct ProfileStore;

#[contractimpl]
impl ProfileStore {
    pub fn save_profile(env: Env, owner: Address, value: u32) {
        owner.require_auth();
        env.storage().persistent().set(&owner, &value);
        env.storage().temporary().set(&owner, &value);
    }

    pub fn read_profile(env: Env, owner: Address) -> u32 {
        env.storage()
            .persistent()
            .get(&owner)
            .unwrap_or_default()
    }
}

//! Edge-case fixture (issue #3): the persistent entry's TTL is extended,
//! but the temporary entry's is not. AP-STORAGE-001 is currently a
//! file-level rule — a single extend_ttl anywhere silences it — so this
//! fixture pins that known limitation: the unmanaged temporary entry is
//! NOT reported yet. Expected findings: none (documented false negative;
//! tighten this test when the rule becomes per-entry/per-function).

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct TtlPartialExtension;

#[contractimpl]
impl TtlPartialExtension {
    pub fn save_profile(env: Env, owner: Address, name: Symbol) {
        owner.require_auth();
        let storage = env.storage().persistent();
        storage.set(&owner, &name);
        storage.extend_ttl(&owner, 100, 500);
    }

    pub fn cache_session(env: Env, owner: Address, nonce: u64) {
        owner.require_auth();
        // No extend_ttl for this temporary entry: it can expire silently,
        // but the file-level rule does not see it (see header).
        env.storage().temporary().set(&owner, &nonce);
    }
}

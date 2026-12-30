//! Edge-case fixture: an entry that may already have expired is read with
//! a default, and stale entries are removed as cleanup. Cleanup is not a
//! substitute for extending TTL on entries that must survive, and nothing
//! here extends TTL.
//!
//! Expected findings: exactly one AP-STORAGE-001. The read handles the
//! expired case without panicking, so AP-ERROR-001 stays silent, and the
//! removal is auth-gated, so AP-AUTH-001 stays silent.

use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct SessionStore;

#[contractimpl]
impl SessionStore {
    /// An expired temporary entry reads back as the default value.
    pub fn read_session(env: Env, owner: Address) -> u32 {
        env.storage()
            .temporary()
            .get(&owner)
            .unwrap_or_default()
    }

    /// Removing stale entries does not keep live entries from expiring.
    pub fn clear_session(env: Env, owner: Address) {
        owner.require_auth();
        env.storage().temporary().remove(&owner);
        env.storage().persistent().remove(&owner);
    }
}

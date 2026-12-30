//! Edge-case fixture: TTL boundary values and a managed entry sitting
//! beside an unmanaged one in the same file.
//!
//! Expected findings under current AP-STORAGE-001 behavior: none. That
//! pins two known limitations of the rule rather than endorsing this
//! contract as safe:
//!
//! 1. The rule is value-blind. Soroban TTL arguments are unsigned, so a
//!    negative TTL cannot be expressed; the lowest boundaries are a zero
//!    threshold with a zero extension, and a threshold equal to the
//!    extension target. Neither is validated, so both pass silently even
//!    though neither keeps an entry alive any longer.
//! 2. The rule is file-level. One extend_ttl call anywhere suppresses the
//!    finding for the whole file, so the unmanaged temporary entry in
//!    save_session is masked by the managed persistent entry.
//!
//! If the rule becomes per-entry or value-aware, this fixture should start
//! reporting AP-STORAGE-001 and its expectation must be updated with it.

use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct BoundaryStore;

#[contractimpl]
impl BoundaryStore {
    /// Zero threshold and zero extension: the lowest expressible boundary.
    pub fn extend_at_zero(env: Env, owner: Address) {
        env.storage().persistent().extend_ttl(&owner, 0, 0);
    }

    /// Threshold equal to the extension target: extends by nothing.
    pub fn extend_to_threshold(env: Env, owner: Address) {
        env.storage().persistent().extend_ttl(&owner, 100, 100);
    }

    /// Managed persistent entry beside an unmanaged temporary entry. The
    /// file-level rule sees the extend_ttl above and stays silent about
    /// the temporary entry, which is the limitation pinned here.
    pub fn save_session(env: Env, owner: Address, value: u32) {
        owner.require_auth();
        env.storage().persistent().set(&owner, &value);
        env.storage().temporary().set(&owner, &value);
    }
}

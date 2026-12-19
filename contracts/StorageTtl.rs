//! Static scan sample only. This repository has no Soroban runtime.
//! The tests do not verify the Host behavior described below.

use soroban_sdk::{contract, contractimpl, Env, Symbol};

#[contract]
pub struct StorageTtl;

#[contractimpl]
impl StorageTtl {
    /// Zero remaining ledgers still includes the current ledger.
    /// An expired temporary key is absent and cannot be bumped.
    pub fn last_ledger(env: Env, key: Symbol) {
        let entry = env.storage().temporary();
        if entry.has(&key) {
            entry.extend_ttl(&key, 0, 100);
        }
    }

    /// With a sufficient network limit, a remaining TTL of 100 qualifies for 200.
    /// Repeating it in the same ledger does not add another 200.
    pub fn repeat(env: Env, key: Symbol) {
        let entry = env.storage().persistent();
        if entry.has(&key) {
            entry.extend_ttl(&key, 100, 200);
            entry.extend_ttl(&key, 100, 200);
        }
    }

    /// Use max_ttl(), the maximum TTL allowed for temporary storage.
    /// The Host rejects a target for exceeding this limit only if it is
    /// greater than max_ttl(). This static sample does not run that check.
    pub fn cap_temporary(env: Env, key: Symbol) {
        let entry = env.storage().temporary();
        if entry.has(&key) {
            let limit = env.storage().max_ttl();
            entry.extend_ttl(&key, limit, limit);
        }
    }

    /// With u32::MAX, current_ledger + extend_to overflows at any nonzero ledger.
    /// Before protocol 29, this overflow raises a Host error. From protocol 29,
    /// the sum saturates and an eligible persistent extension can be capped
    /// at the network's maximum TTL.
    pub fn cap_persistent(env: Env, key: Symbol) {
        let entry = env.storage().persistent();
        if entry.has(&key) {
            entry.extend_ttl(&key, 100, u32::MAX);
        }
    }
}

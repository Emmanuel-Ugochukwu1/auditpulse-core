//! Sample Soroban contract used as a scan target for AuditPulse.
//!
//! Every function here is an edge case for storage TTL handling: what happens
//! when an entry is written but never bumped, when only one of several keys is
//! bumped, when the bump is written for the wrong storage duration, and when a
//! read happens after expiry. The scanner should flag the file-level gap
//! (AP-STORAGE-001) and leave the correctly bumped function alone.

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

const DAY_IN_LEDGERS: u32 = 17_280;
const PERSISTENT_THRESHOLD: u32 = DAY_IN_LEDGERS * 30;
const PERSISTENT_EXTEND: u32 = DAY_IN_LEDGERS * 120;

#[contract]
pub struct TtlEdgeCases;

#[contractimpl]
impl TtlEdgeCases {
    /// Writes a persistent entry and never bumps it: it expires silently.
    pub fn write_without_bump(env: Env, who: Address, amount: i128) {
        let key = Symbol::new(&env, "balance");
        env.storage().persistent().set(&key, &amount);
        let _ = who;
    }

    /// Bumps the persistent entry it just wrote: this is the correct shape and
    /// must not be reported.
    pub fn write_and_bump(env: Env, amount: i128) {
        let key = Symbol::new(&env, "balance");
        env.storage().persistent().set(&key, &amount);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND);
    }

    /// Touches two keys but bumps only one of them: the other still expires.
    pub fn bump_one_of_two(env: Env, a: i128, b: i128) {
        let key_a = Symbol::new(&env, "alpha");
        let key_b = Symbol::new(&env, "beta");
        env.storage().persistent().set(&key_a, &a);
        env.storage().persistent().set(&key_b, &b);
        env.storage()
            .persistent()
            .extend_ttl(&key_a, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND);
    }

    /// Temporary storage with the threshold above the extension: the entry
    /// expires before the bump can matter.
    pub fn temporary_threshold_above_extend(env: Env, amount: i128) {
        let key = Symbol::new(&env, "nonce");
        env.storage().temporary().set(&key, &amount);
        env.storage()
            .temporary()
            .extend_ttl(&key, PERSISTENT_EXTEND, PERSISTENT_THRESHOLD);
    }

    /// Reads an entry that may already have expired; the caller has to cope
    /// with None, which is the failure mode AP-STORAGE-001 is about.
    pub fn read_after_expiry(env: Env) -> i128 {
        let key = Symbol::new(&env, "balance");
        env.storage().persistent().get(&key).unwrap_or(0)
    }
}

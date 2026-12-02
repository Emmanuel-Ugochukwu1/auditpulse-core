//! Sample Soroban contract used as a scan target for AuditPulse issue #3.
//!
//! It exercises temporary vs. persistent vs. instance storage TTL extensions
//! under edge-case logic:
//!
//! - Persistent entries are written and then bumped (safe for that kind).
//! - Temporary cache entries are written but never extended (vulnerable).
//! - Instance config is read/written without an instance TTL bump (vulnerable).
//! - A commented-out temporary extend_ttl must not count as a real bump.
//!
//! Temporary and instance TTLs expire independently of persistent bumps, so a
//! scanner that treats any extend_ttl in the file as covering every storage
//! kind will miss the temporary/instance gaps this contract demonstrates.
//!
//! Scan with:
//!   npx tsx src/index.ts contracts/TtlStorageEdgeCases.rs
//!   npx auditpulse scan contracts/TtlStorageEdgeCases.rs

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

const CONFIG: Symbol = Symbol::short("config");
const POSITION: Symbol = Symbol::short("pos");
const QUOTE: Symbol = Symbol::short("quote");

#[contract]
pub struct TtlStorageEdgeCases;

#[contractimpl]
impl TtlStorageEdgeCases {
    /// Persistent position is written and then explicitly extended. This path
    /// alone must not be treated as covering other storage kinds.
    pub fn record_position(env: Env, owner: Address, shares: i128) {
        owner.require_auth();
        env.storage().persistent().set(&POSITION, &shares);
        env.storage().persistent().extend_ttl(&POSITION, 100, 200);
    }

    /// Temporary quotes expire faster than persistent entries. This write has
    /// no matching temporary extend_ttl (the line below is commented out),
    /// so the cached quote can vanish while the persistent position remains.
    pub fn cache_quote(env: Env, keeper: Address, price: i128) {
        keeper.require_auth();
        env.storage().temporary().set(&QUOTE, &price);
        // env.storage().temporary().extend_ttl(&QUOTE, 20, 40);
    }

    /// Instance storage also has a TTL. Reading/writing config without
    /// `instance().extend_ttl` is a separate expiration edge case from
    /// persistent/temporary keys.
    pub fn set_config(env: Env, admin: Address) {
        admin.require_auth();
        env.storage().instance().set(&CONFIG, &admin);
    }

    pub fn config(env: Env) -> Option<Address> {
        env.storage().instance().get(&CONFIG)
    }
}

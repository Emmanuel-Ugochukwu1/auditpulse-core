//! Sample Soroban contract exercising ledger-storage TTL behaviour.
//!
//! This target exists so the scanner has a *realistic* file in which every
//! storage flavour (instance / persistent / temporary) coexists with the
//! available TTL-bumping primitives. It is the "clean" counterweight to the
//! `fixtures/edge-cases/ttl_*.rs` targets, which deliberately omit bumps.
//!
//! Expected behaviour for AP-STORAGE-001 (file-level rule):
//!   - this file performs storage access **and** calls `extend_ttl` /
//!     `extend_ttl_to_threshold` / `get_extended`, therefore the rule stays
//!     silent.
//!   - the per-flavour smells are covered separately by the dedicated
//!     fixtures, because the rule is intentionally file-level.
//!
//! Scan with: `npx tsx src/index.ts contracts/TtlEdgeCases.rs`

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, Symbol};

/// Storage keys for the three ledger namespaces.
#[contracttype]
pub enum DataKey {
    /// Instance-storage key holding the admin address.
    Admin,
    /// Persistent-storage key holding a balance.
    Balance(Address),
    /// Temporary-storage key holding a one-shot nonce.
    Nonce(Address),
}

#[contract]
pub struct TtlEdgeCases;

#[contractimpl]
impl TtlEdgeCases {
    /// Instance storage: read the admin and keep the instance entry alive.
    ///
    /// `env.storage().instance()` itself is bumped implicitly by any
    /// contract invocation, but this fixture still calls the explicit
    /// `extend_ttl` form to mirror what production contracts do once the
    /// instance TTL starts drifting toward its minimum.
    pub fn admin(env: Env) -> Address {
        let admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic!("admin not set"));
        env.storage().instance().extend_ttl(50, 4096);
        admin
    }

    /// Persistent storage: write then bump with the (threshold, extend_to)
    /// pair. This is the canonical persistent-TTL pattern.
    pub fn set_balance(env: Env, who: Address, amount: i128) {
        who.require_auth();
        env.storage().persistent().set(&DataKey::Balance(who.clone()), &amount);
        env.storage()
            .persistent()
            .extend_ttl(&DataKey::Balance(who), 100, 200);
    }

    /// Persistent storage: read with `get_extended`, which both fetches the
    /// entry and extends it in one call. A file using only this primitive
    /// must not trip AP-STORAGE-001.
    pub fn balance_of(env: Env, who: Address) -> i128 {
        let key = DataKey::Balance(who);
        env.storage()
            .persistent()
            .get_extended(&key)
            .and_then(|entry| entry.val)
            .unwrap_or(0)
    }

    /// Temporary storage: write a nonce and bump it with the newer
    /// threshold-based helper. Temporary entries expire aggressively, so a
    /// missing bump here is the classic silent-expiry bug the rule targets.
    pub fn bump_nonce(env: Env, who: Address) -> u64 {
        who.require_auth();
        let key = DataKey::Nonce(who.clone());
        let next: u64 = env
            .storage()
            .temporary()
            .get(&key)
            .unwrap_or(0)
            .saturating_add(1);
        env.storage().temporary().set(&key, &next);
        env.storage()
            .temporary()
            .extend_ttl_to_threshold(&key, 16, 1024);
        next
    }

    /// Edge case: a helper that performs no storage access at all. It must
    /// stay invisible to AP-STORAGE-001 even though the file as a whole
    /// touches storage elsewhere.
    pub fn version() -> Symbol {
        Symbol::short("v1")
    }
}

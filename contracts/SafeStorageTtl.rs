//! Sample Soroban smart contract demonstrating properly extended temporary,
//! persistent, and instance storage TTLs for AuditPulse.
//!
//! Run directly with:
//!   `npx tsx src/index.ts contracts/SafeStorageTtl.rs`

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum VaultKey {
    TempQuote(Address),
    PersistentDeposit(Address),
    InstanceMeta,
}

#[contract]
pub struct SafeStorageTtl;

#[contractimpl]
impl SafeStorageTtl {
    pub fn cache_quote(env: Env, user: Address, quote: i128) {
        user.require_auth();
        let key = VaultKey::TempQuote(user);
        env.storage().temporary().set(&key, &quote);
        env.storage().temporary().extend_ttl(&key, 50, 120);
    }

    pub fn save_deposit(env: Env, user: Address, amount: i128) {
        user.require_auth();
        let key = VaultKey::PersistentDeposit(user);
        let current: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        let next = current.saturating_add(amount);
        env.storage().persistent().set(&key, &next);
        env.storage().persistent().extend_ttl(&key, 500, 5000);
        env.storage().instance().extend_ttl(500, 5000);
    }
}

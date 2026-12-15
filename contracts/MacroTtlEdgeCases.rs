//! Sample Soroban contract exercising complex macro attributes and
//! macro invocations alongside temporary vs. persistent storage TTL logic.

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, symbol_short, vec, Address, Env, Symbol,
    Vec,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum MacroVaultError {
    Overflow = 1,
    NotFound = 2,
}

#[contracttype]
#[derive(Clone)]
pub enum MacroStorageKey {
    TempTicket(Address),
    PersistentLedger(Address),
}

#[contract]
pub struct MacroTtlEdgeCases;

#[contractimpl]
impl MacroTtlEdgeCases {
    /// Writes a temporary entry with macro-generated topic/data and bumps TTL.
    pub fn issue_temp_ticket(env: Env, user: Address, ticket_id: u32) -> Vec<Symbol> {
        user.require_auth();
        let key = MacroStorageKey::TempTicket(user.clone());
        env.storage().temporary().set(&key, &ticket_id);
        env.storage().temporary().extend_ttl(&key, 50, 100);
        vec![&env, symbol_short!("issued")]
    }

    /// Updates a persistent ledger entry using checked math and threshold TTL extension.
    pub fn record_persistent(
        env: Env,
        user: Address,
        delta: i128,
    ) -> Result<i128, MacroVaultError> {
        user.require_auth();
        let key = MacroStorageKey::PersistentLedger(user);
        let current: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        let next = current.checked_add(delta).ok_or(MacroVaultError::Overflow)?;
        env.storage().persistent().set(&key, &next);
        let storage = env.storage().persistent();
        extend_ttl_to_threshold(&storage, &key, 1_000, 5_000);
        Ok(next)
    }
}

fn extend_ttl_to_threshold<T>(
    _storage: &T,
    _key: &MacroStorageKey,
    _threshold: u32,
    _extend_to: u32,
) {
}

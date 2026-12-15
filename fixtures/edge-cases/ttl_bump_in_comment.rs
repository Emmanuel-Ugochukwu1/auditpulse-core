//! Edge-case fixture: the *only* `extend_ttl` occurrence lives inside a
//! comment and a string literal, neither of which is executable. The rule
//! strips comments and must therefore still report the missing bump.
//!
//! Expected: AP-STORAGE-001 fires exactly once.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Balance(Address),
}

#[contract]
pub struct TtlBumpInComment;

#[contractimpl]
impl TtlBumpInComment {
    /// TODO: add `env.storage().persistent().extend_ttl(&key, 100, 200)`
    /// before shipping, otherwise the balance entry expires silently.
    pub fn set_balance(env: Env, who: Address, amount: i128) {
        who.require_auth();
        // env.storage().persistent().extend_ttl(&DataKey::Balance(who), 100, 200);
        env.storage().persistent().set(&DataKey::Balance(who), &amount);
        let _reminder = "call extend_ttl after this write";
    }
}

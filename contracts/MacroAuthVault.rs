//! Sample Soroban smart contract exercising macro-based authorization checks
//! for `AP-AUTH-001` detection.

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct MacroAuthVault;

#[contractimpl]
impl MacroAuthVault {
    /// Protected by an authorization macro before the storage write: safe.
    pub fn set_fee_with_macro(env: Env, admin: Address, fee: u32) {
        only_admin!(env, admin);
        env.storage().instance().set(&Symbol::new(&env, "fee"), &fee);
    }

    /// Protected by `only_owner!` before the write: safe.
    pub fn pause_with_macro(env: Env, owner: Address) {
        only_owner!(env, owner);
        env.storage().instance().set(&Symbol::new(&env, "paused"), &true);
    }

    /// Macro appears after the write: must still be flagged by AP-AUTH-001.
    pub fn late_macro(env: Env, admin: Address, fee: u32) {
        env.storage().instance().set(&Symbol::new(&env, "fee"), &fee);
        only_admin!(env, admin);
    }

    /// Macro is commented out: must still be flagged by AP-AUTH-001.
    pub fn commented_macro(env: Env, admin: Address, fee: u32) {
        // only_admin!(env, admin);
        env.storage().instance().set(&Symbol::new(&env, "fee"), &fee);
    }

    /// No authorization check at all: must be flagged by AP-AUTH-001.
    pub fn unguarded_write(env: Env, fee: u32) {
        env.storage().instance().set(&Symbol::new(&env, "fee"), &fee);
    }
}

//! Sample Soroban contract for macro-expansion detection (issue #2).
//!
//! The guard and the TTL bump hide behind local macros, including a
//! nested macro (guarded_bump! -> require_admin! + bump_ttl!). The
//! scanner must expand these before judging: `withdraw` is auth-gated
//! and its temporary entry is TTL-extended, so no AP-AUTH-001 /
//! AP-STORAGE-001 finding is expected for this file. The temporary vs.
//! persistent edge case from the issue body is covered too: temporary
//! storage is bumped at threshold == extend_to, persistent storage is
//! extended far past its threshold.

use soroban_sdk::{contract, contractimpl, token, Address, Env, Symbol};

macro_rules! require_admin {
    ($env:expr, $admin:expr) => {
        $admin.require_auth();
    };
}

macro_rules! bump_ttl {
    ($env:expr, $key:expr) => {
        $env.storage().temporary().extend_ttl($key, 100, 100);
        $env.storage()
            .persistent()
            .extend_ttl($key, 1_000, 100_000);
    };
}

macro_rules! guarded_bump {
    ($env:expr, $admin:expr, $key:expr) => {
        require_admin!($env, $admin);
        bump_ttl!($env, $key);
    };
}

#[contract]
pub struct MacroExpansionVault;

#[contractimpl]
impl MacroExpansionVault {
    pub fn withdraw(env: Env, admin: Address, to: Address, amount: i128) {
        let key = Symbol::new(&env, "session");
        guarded_bump!(&env, &admin, &key);
        env.storage().temporary().set(&key, &amount);
        let client = token::Client::new(&env, &to);
        client.transfer(&env.current_contract_address(), &to, &amount);
    }
}

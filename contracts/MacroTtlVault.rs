//! Sample Soroban contract exercising complex macro_rules! expansions,
//! macro invocation blocks, and temporary vs. persistent storage TTL edge cases.

use soroban_sdk::{contract, contractimpl, token, Address, Env, Symbol};

macro_rules! define_vault_payout {
    ($token_key:expr) => {
        pub fn emergency_withdraw(env: Env, to: Address, amount: i128) {
            let token_addr: Address = env.storage().persistent().get(&$token_key).unwrap();
            let client = token::Client::new(&env, &token_addr);
            client.transfer(&env.current_contract_address(), &to, &amount);
        }
    };
}

macro_rules! define_guarded_setter {
    ($fn_name:ident, $key:expr) => {
        pub fn $fn_name(env: Env, admin: Address, value: i128) {
            env.require_auth(&admin);
            env.storage().temporary().set(&$key, &value);
            env.storage().temporary().extend_ttl(&$key, 50, 100);
        }
    };
}

#[contract]
pub struct MacroTtlVault;

#[contractimpl]
impl MacroTtlVault {
    define_vault_payout!(Symbol::new(&env, "token"));

    pub fn set_temp_note(env: Env, user: Address, key: Symbol, note: i128) {
        env.require_auth(&user);
        env.storage().temporary().set(&key, &note);
    }
}

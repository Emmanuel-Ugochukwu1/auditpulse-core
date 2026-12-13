//! Sample Soroban contract demonstrating temporary vs. persistent storage
//! TTL expiration edge cases for AuditPulse scanning.

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct TtlEdgeCases;

#[contractimpl]
impl TtlEdgeCases {
    pub fn write_temporary(env: Env, user: Address, ticket: u64) {
        env.require_auth(&user);
        env.storage().temporary().set(&user, &ticket);
    }

    pub fn write_persistent(env: Env, user: Address, balance: i128) {
        env.require_auth(&user);
        env.storage().persistent().set(&user, &balance);
    }

    pub fn get_config(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&Symbol::new(&env, "version"))
            .unwrap_or(1)
    }
}

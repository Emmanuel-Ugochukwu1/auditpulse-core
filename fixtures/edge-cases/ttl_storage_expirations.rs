//! Edge-case fixture: temporary vs. persistent storage TTL expirations.
//!
//! Expected findings: AP-STORAGE-001 (file-level: temporary and persistent
//! storage are accessed, and the only extend_ttl mention is commented out).
//! Every function calls require_auth and uses checked math so AP-AUTH-001
//! and AP-ARITH-001 stay silent.

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct TtlExpiryVault;

#[contractimpl]
impl TtlExpiryVault {
    pub fn set_temp_nonce(env: Env, user: Address, nonce: u64) {
        env.require_auth(&user);
        env.storage().temporary().set(&user, &nonce);
        // env.storage().temporary().extend_ttl(&user, 50, 100);
    }

    pub fn bump_persistent(env: Env, user: Address, delta: i128) -> Result<i128, Error> {
        env.require_auth(&user);
        let current: i128 = env.storage().persistent().get(&user).unwrap_or(0);
        let next = current.checked_add(delta).ok_or(Error::Overflow)?;
        env.storage().persistent().set(&user, &next);
        Ok(next)
    }

    pub fn read_instance_flag(env: Env) -> bool {
        env.storage()
            .instance()
            .get(&Symbol::new(&env, "paused"))
            .unwrap_or(false)
    }
}

pub enum Error {
    Overflow,
}

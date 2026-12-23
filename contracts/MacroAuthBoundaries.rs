//! Issue #2 fixture: authorization expressed through macros.
//!
//! Expected AP-AUTH-001 findings: `inline_only`, `late_guard`, `unguarded`, `upgrade`.
//! Expected AP-UPG-001 findings: `upgrade` (no authorization at all).
//! Functions gated by `#[only_owner]`, a path-qualified role attribute, a
//! multi-line attribute, the local `require_owner!` wrapper and the
//! transitive `guard!` wrapper must stay silent.
#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct MacroAuthBoundaries;

#[contractimpl]
impl MacroAuthBoundaries {
    #[only_owner]
    pub fn set_fee(env: Env, fee: u32) {
        env.storage().instance().set(&Symbol::new(&env, "fee"), &fee);
    }

    #[openzeppelin_access::access_control::only_role(ADMIN)]
    pub fn set_admin_role(env: Env, who: Address) {
        env.storage().instance().set(&Symbol::new(&env, "role"), &who);
    }

    #[only_admin(
        env,
        admin
    )]
    pub fn pause(env: Env) {
        env.storage().instance().set(&Symbol::new(&env, "paused"), &true);
    }

    #[inline(always)]
    pub fn inline_only(env: Env, to: Address) {
        env.storage().persistent().set(&to, &1u32);
    }

    pub fn guarded(env: Env, to: Address) {
        require_owner!(env);
        env.storage().persistent().set(&to, &1u32);
    }

    pub fn transitive_guard(env: Env, to: Address) {
        guard!(env);
        env.storage().persistent().set(&to, &1u32);
    }

    pub fn late_guard(env: Env, to: Address) {
        env.storage().persistent().set(&to, &1u32);
        require_owner!(env);
    }

    pub fn unguarded(env: Env, to: Address) {
        env.storage().persistent().set(&to, &1u32);
    }

    #[only_owner]
    pub fn set_owner_upgrade(env: Env) {
        env.storage().instance().set(&Symbol::new(&env, "v"), &2u32);
    }

    pub fn upgrade(env: Env) {
        env.storage().instance().set(&Symbol::new(&env, "v"), &3u32);
    }
}

macro_rules! require_owner {
    ($env:expr) => {
        $env.storage()
            .instance()
            .get::<_, Address>(&Symbol::new($env, "owner"))
            .unwrap()
            .require_auth();
    };
}

macro_rules! guard {
    ($env:expr) => {
        require_owner!($env);
    };
}

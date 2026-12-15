//! Edge-case fixture: instance storage is read and written without any
//! explicit `extend_ttl`. Instance TTL is bumped implicitly by invocation,
//! but a contract that keeps state in instance storage across long gaps can
//! still fall behind — the rule reports the missing explicit bump.
//!
//! Expected: AP-STORAGE-001 fires exactly once (file-level rule).

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
}

#[contract]
pub struct InstanceNoBump;

#[contractimpl]
impl InstanceNoBump {
    /// Reads the instance-stored admin with no explicit TTL extension.
    pub fn admin(env: Env) -> Address {
        env.storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic!("admin not set"))
    }

    /// Writes the instance-stored admin with no explicit TTL extension.
    pub fn set_admin(env: Env, admin: Address) {
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
    }
}

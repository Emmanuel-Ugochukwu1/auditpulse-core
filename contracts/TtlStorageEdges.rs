//! Storage TTL examples for scanner regression tests.

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Balance(Address),
    Session(Address),
}

#[contract]
pub struct TtlStorageEdges;

#[contractimpl]
impl TtlStorageEdges {
    // A persistent write followed by a bump for the same key.
    pub fn save_balance(env: Env, owner: Address, amount: i128) {
        owner.require_auth();
        let key = DataKey::Balance(owner);
        let storage = env.storage().persistent();
        storage.set(&key, &amount);
        storage.extend_ttl(&key, 100, 200);
    }

    // The bump is nested in the branch that writes the temporary entry.
    pub fn save_session(env: Env, owner: Address, active: bool) {
        owner.require_auth();
        if active {
            let key = DataKey::Session(owner);
            let storage = env.storage().temporary();
            storage.set(&key, &true);
            storage.extend_ttl(&key, 10, 20);
        }
    }

    // A conditional temporary write with no TTL extension.
    pub fn save_unextended_session(env: Env, owner: Address, active: bool) {
        owner.require_auth();
        if active {
            env.storage().temporary().set(&DataKey::Session(owner), &true);
        }
    }

    // A persistent read also needs a TTL extension when the entry must survive.
    pub fn read_unextended_balance(env: Env, owner: Address) -> Option<i128> {
        env.storage().persistent().get(&DataKey::Balance(owner))
    }
}

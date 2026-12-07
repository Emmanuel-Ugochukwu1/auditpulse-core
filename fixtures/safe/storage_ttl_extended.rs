pub fn extended_persistent(env: Env, admin: Address) {
    admin.require_auth();
    let key = DataKey::Admin;
    let _stored: Address = env.storage().persistent().get(&key).unwrap_or_else(|| admin.clone());
    env.storage().persistent().extend_ttl(&key, 500, 5000);
}

pub fn extended_temporary(env: Env, user: Address) {
    user.require_auth();
    let key = DataKey::Counter;
    env.storage().temporary().set(&key, &1u32);
    env.storage().temporary().extend_ttl(&key, 100, 1000);
}

pub fn extended_via_threshold(env: Env, admin: Address) {
    admin.require_auth();
    let key = DataKey::Config;
    env.storage().instance().extend_ttl_to_threshold(100, 1000);
}

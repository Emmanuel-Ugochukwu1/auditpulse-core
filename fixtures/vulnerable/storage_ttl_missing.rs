pub fn missing_persistent_ttl(env: Env) {
    let key = DataKey::Admin;
    let admin: Address = env.storage().persistent().get(&key).unwrap();
}

pub fn missing_temporary_ttl(env: Env) {
    let key = DataKey::Counter;
    env.storage().temporary().set(&key, &1u32);
}

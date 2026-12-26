#![no_std]

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractevent, contractimpl, contractmeta, contracttype,
    crypto::Hash,
    Bytes, BytesN, Env, Vec,
};

contractmeta!(
    key = "source_repo",
    val = "github:boowenchen/stellar-orbitguard"
);

/// Unified domain separation context shared by Rust contract, tests, and JS `@noble/post-quantum`.
pub const PQ_CONTEXT: &[u8] = b"orbitguard.pq.v3";

const INSTANCE_TTL_THRESHOLD: u32 = 17_280;
const INSTANCE_TTL_EXTEND_TO: u32 = 518_400;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum PqOwnerError {
    NotInitialized = 1,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    PublicKey,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqKeyRotatedEvent {
    pub new_pk_hash: BytesN<32>,
}

#[contract]
pub struct OrbitGuardPqOwner;

#[contractimpl]
impl OrbitGuardPqOwner {
    /// Atomically binds the 1,952-byte NIST FIPS-204 ML-DSA-65 verifying key at deployment.
    pub fn __constructor(env: Env, public_key: BytesN<1952>) {
        env.storage()
            .instance()
            .set(&DataKey::PublicKey, &public_key);
        extend_instance(&env);
    }

    /// Post-quantum self-authorized key rotation (distance-0 self-auth permitted by Soroban host).
    pub fn rotate_key(env: Env, new_public_key: BytesN<1952>) {
        env.current_contract_address().require_auth();
        env.storage()
            .instance()
            .set(&DataKey::PublicKey, &new_public_key);
        extend_instance(&env);

        let pk_bytes: Bytes = new_public_key.into();
        let new_pk_hash: BytesN<32> = env.crypto().sha256(&pk_bytes).into();
        PqKeyRotatedEvent { new_pk_hash }.publish(&env);
    }

    pub fn bump_ttl(env: Env) {
        extend_instance(&env);
    }

    pub fn get_public_key(env: Env) -> Result<BytesN<1952>, PqOwnerError> {
        env.storage()
            .instance()
            .get(&DataKey::PublicKey)
            .ok_or(PqOwnerError::NotInitialized)
    }
}

#[contractimpl]
impl CustomAccountInterface for OrbitGuardPqOwner {
    type Signature = BytesN<3309>;
    type Error = PqOwnerError;

    /// Verifies a 3,309-byte FIPS-204 ML-DSA-65 signature over Soroban's host-computed
    /// `signature_payload` using Protocol 30 CAP-87 `ml_dsa_65_verify`.
    /// Nonce consumption and replay protection are handled natively by the Soroban host.
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: BytesN<3309>,
        _auth_contexts: Vec<Context>,
    ) -> Result<(), PqOwnerError> {
        let pk: BytesN<1952> = env
            .storage()
            .instance()
            .get(&DataKey::PublicKey)
            .ok_or(PqOwnerError::NotInitialized)?;

        let msg: Bytes = signature_payload.into();
        let ctx = Bytes::from_slice(&env, PQ_CONTEXT);
        env.crypto().ml_dsa_65_verify(&pk, &msg, &signature, &ctx);
        Ok(())
    }
}

fn extend_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
}

#[cfg(test)]
mod test;

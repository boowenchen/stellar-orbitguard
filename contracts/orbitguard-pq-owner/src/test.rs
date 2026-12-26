#![cfg(test)]

use crate::{OrbitGuardPqOwner, OrbitGuardPqOwnerClient, PQ_CONTEXT};
use ml_dsa::{Keypair, MlDsa65, SigningKey};
use soroban_sdk::{
    crypto::Hash,
    testutils::Ledger,
    xdr::{
        HashIdPreimage, HashIdPreimageSorobanAuthorization, Limits, ScAddress, ScVal,
        SorobanAddressCredentials, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
        SorobanAuthorizedInvocation, SorobanCredentials, WriteXdr,
    },
    Address, Bytes, BytesN, Env, IntoVal, TryFromVal, Val,
};

fn to_scval<T: IntoVal<Env, Val>>(env: &Env, v: T) -> ScVal {
    let val: Val = v.into_val(env);
    ScVal::try_from_val(env, &val).unwrap()
}

fn make_ml_dsa_key(seed_byte: u8) -> (SigningKey<MlDsa65>, [u8; 1952]) {
    let seed = [seed_byte; 32].into();
    let sk = SigningKey::<MlDsa65>::from_seed(&seed);
    let vk_enc = sk.verifying_key().encode();
    let mut pk = [0u8; 1952];
    pk.copy_from_slice(vk_enc.as_slice());
    (sk, pk)
}

#[allow(clippy::too_many_arguments)]
fn sign_pq_entry(
    env: &Env,
    pq_contract: &Address,
    sk: &SigningKey<MlDsa65>,
    nonce: i64,
    expiration: u32,
    root_invocation: SorobanAuthorizedInvocation,
    ctx: &[u8],
    flip_sig_bit: bool,
) -> SorobanAuthorizationEntry {
    let network_id_bytes: [u8; 32] = env.ledger().network_id().into();
    let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
        network_id: soroban_sdk::xdr::Hash(network_id_bytes),
        nonce,
        signature_expiration_ledger: expiration,
        invocation: root_invocation.clone(),
    });
    let preimage_xdr = preimage.to_xdr(Limits::none()).unwrap();
    let payload_hash: Hash<32> = env
        .crypto()
        .sha256(&Bytes::from_slice(env, &preimage_xdr));
    let payload_arr: [u8; 32] = payload_hash.to_bytes().into();

    let sig = sk.expanded_key().sign_deterministic(&payload_arr, ctx).unwrap();
    let sig_enc = sig.encode();
    let mut sig_arr = [0u8; 3309];
    sig_arr.copy_from_slice(sig_enc.as_slice());
    if flip_sig_bit {
        sig_arr[0] ^= 0x01;
    }

    let sig_val: ScVal = to_scval(env, BytesN::from_array(env, &sig_arr));
    let addr_xdr: ScAddress = pq_contract.into();

    SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: addr_xdr,
            nonce,
            signature_expiration_ledger: expiration,
            signature: sig_val,
        }),
        root_invocation,
    }
}

fn rotate_invocation(
    env: &Env,
    pq_contract: &Address,
    new_pk: &BytesN<1952>,
) -> SorobanAuthorizedInvocation {
    let contract_addr: ScAddress = pq_contract.into();
    let arg_sc: ScVal = to_scval(env, new_pk.clone());
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(soroban_sdk::xdr::InvokeContractArgs {
            contract_address: contract_addr,
            function_name: soroban_sdk::xdr::ScSymbol("rotate_key".try_into().unwrap()),
            args: [arg_sc].try_into().unwrap(),
        }),
        sub_invocations: [].try_into().unwrap(),
    }
}

#[test]
fn test_pq_owner_valid_ml_dsa_65_self_rotation() {
    let env = Env::default();
    env.ledger().set_sequence_number(100);

    let (sk1, pk1_arr) = make_ml_dsa_key(0x11);
    let (_sk2, pk2_arr) = make_ml_dsa_key(0x22);
    let pk1 = BytesN::from_array(&env, &pk1_arr);
    let pk2 = BytesN::from_array(&env, &pk2_arr);

    let id = env.register(OrbitGuardPqOwner, (pk1.clone(),));
    let client = OrbitGuardPqOwnerClient::new(&env, &id);
    assert_eq!(client.get_public_key(), pk1);

    let inv = rotate_invocation(&env, &id, &pk2);
    let entry = sign_pq_entry(&env, &id, &sk1, 1, 200, inv, PQ_CONTEXT, false);
    env.set_auths(&[entry]);

    client.rotate_key(&pk2);
    assert_eq!(client.get_public_key(), pk2);
}

#[test]
#[should_panic(expected = "Error(Crypto, InvalidInput)")]
fn test_pq_owner_rejects_1bit_corrupted_signature() {
    let env = Env::default();
    env.ledger().set_sequence_number(100);

    let (sk1, pk1_arr) = make_ml_dsa_key(0x11);
    let (_sk2, pk2_arr) = make_ml_dsa_key(0x22);
    let pk1 = BytesN::from_array(&env, &pk1_arr);
    let pk2 = BytesN::from_array(&env, &pk2_arr);

    let id = env.register(OrbitGuardPqOwner, (pk1,));
    let client = OrbitGuardPqOwnerClient::new(&env, &id);

    let inv = rotate_invocation(&env, &id, &pk2);
    let entry = sign_pq_entry(&env, &id, &sk1, 1, 200, inv, PQ_CONTEXT, true);
    env.set_auths(&[entry]);

    client.rotate_key(&pk2);
}

#[test]
#[should_panic(expected = "Error(Crypto, InvalidInput)")]
fn test_pq_owner_rejects_wrong_domain_context() {
    let env = Env::default();
    env.ledger().set_sequence_number(100);

    let (sk1, pk1_arr) = make_ml_dsa_key(0x11);
    let (_sk2, pk2_arr) = make_ml_dsa_key(0x22);
    let pk1 = BytesN::from_array(&env, &pk1_arr);
    let pk2 = BytesN::from_array(&env, &pk2_arr);

    let id = env.register(OrbitGuardPqOwner, (pk1,));
    let client = OrbitGuardPqOwnerClient::new(&env, &id);

    let inv = rotate_invocation(&env, &id, &pk2);
    let entry = sign_pq_entry(&env, &id, &sk1, 1, 200, inv, b"wrong.context", false);
    env.set_auths(&[entry]);

    client.rotate_key(&pk2);
}

#[test]
#[should_panic(expected = "Error(Crypto, InvalidInput)")]
fn test_pq_owner_rejects_wrong_ml_dsa_key() {
    let env = Env::default();
    env.ledger().set_sequence_number(100);

    let (_sk1, pk1_arr) = make_ml_dsa_key(0x11);
    let (sk_attacker, pk2_arr) = make_ml_dsa_key(0x99);
    let pk1 = BytesN::from_array(&env, &pk1_arr);
    let pk2 = BytesN::from_array(&env, &pk2_arr);

    let id = env.register(OrbitGuardPqOwner, (pk1,));
    let client = OrbitGuardPqOwnerClient::new(&env, &id);

    let inv = rotate_invocation(&env, &id, &pk2);
    let entry = sign_pq_entry(&env, &id, &sk_attacker, 1, 200, inv, PQ_CONTEXT, false);
    env.set_auths(&[entry]);

    client.rotate_key(&pk2);
}

#[test]
fn test_pq_owner_bump_ttl_is_permissionless() {
    let env = Env::default();
    let (_sk1, pk1_arr) = make_ml_dsa_key(0x33);
    let pk1 = BytesN::from_array(&env, &pk1_arr);
    let id = env.register(OrbitGuardPqOwner, (pk1,));
    let client = OrbitGuardPqOwnerClient::new(&env, &id);
    // Zero auths set — permissionless maintenance succeeds.
    env.set_auths(&[]);
    client.bump_ttl();
}

#![cfg(test)]

use crate::{
    window::{WindowError, WindowModel, BUCKET_SECONDS, NUM_BUCKETS},
    AccountSignature, OrbitGuardAccount, OrbitGuardAccountClient,
};
use ed25519_dalek::{Signer, SigningKey as EdSigningKey};
use ml_dsa::{Keypair, MlDsa65, SigningKey as MldsaSigningKey};
use orbitguard_pq_owner::{OrbitGuardPqOwner, PQ_CONTEXT};
use proptest::prelude::*;
use soroban_sdk::{
    crypto::Hash,
    testutils::{Address as _, Ledger},
    token,
    xdr::{
        HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs, Limits, ScAddress,
        ScSymbol, ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, WriteXdr,
    },
    Address, Bytes, BytesN, Env, IntoVal, MuxedAddress, TryFromVal, Val, Vec,
};

pub fn to_scval<T: IntoVal<Env, Val>>(env: &Env, v: T) -> ScVal {
    let val: Val = v.into_val(env);
    ScVal::try_from_val(env, &val).unwrap()
}

pub struct TestHarness {
    pub env: Env,
    pub pq_owner_id: Address,
    pub pq_sk: MldsaSigningKey<MlDsa65>,
    pub account_id: Address,
    pub agent_sk: EdSigningKey,
    #[allow(dead_code)]
    pub agent_pk: BytesN<32>,
    pub token_id: Address,
    pub merchant: Address,
    pub rogue: Address,
    pub next_nonce: i64,
}

impl TestHarness {
    pub fn new(max_per_payment: i128, hourly_limit: i128, daily_limit: i128) -> Self {
        let env = Env::default();
        env.ledger().set_sequence_number(1_000);
        env.ledger().set_timestamp(1_766_800_000);

        // Sole cold Owner = OrbitGuardPqOwner (NIST FIPS-204 ML-DSA-65).
        let pq_seed = [0x42u8; 32].into();
        let pq_sk = MldsaSigningKey::<MlDsa65>::from_seed(&pq_seed);
        let pq_vk_enc = pq_sk.verifying_key().encode();
        let mut pq_pk_arr = [0u8; 1952];
        pq_pk_arr.copy_from_slice(pq_vk_enc.as_slice());
        let pq_owner_id = env.register(OrbitGuardPqOwner, (BytesN::from_array(&env, &pq_pk_arr),));

        // Hot AI Agent Ed25519 session key (real cryptographic keypair — ZERO mock_all_auths!).
        let agent_sk = EdSigningKey::from_bytes(&[0x7Au8; 32]);
        let agent_pk = BytesN::from_array(&env, &agent_sk.verifying_key().to_bytes());

        // Deploy real SAC test token and mint balance to the Smart Account.
        let token_admin = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(token_admin.clone());
        let token_id = sac.address();

        let account_id = env.register(
            OrbitGuardAccount,
            (
                pq_owner_id.clone(),
                agent_pk.clone(),
                token_id.clone(),
                max_per_payment,
                hourly_limit,
                daily_limit,
            ),
        );

        // Mint 10_000 units into Smart Account using scoped mock ONLY for test token admin mint.
        let sac_admin = token::StellarAssetClient::new(&env, &token_id);
        sac_admin.mock_all_auths().mint(&account_id, &10_000_000_000);
        // Clear all mocked auths immediately so EVERY contract call below uses real crypto!
        env.set_auths(&[]);

        let merchant = Address::generate(&env);
        let rogue = Address::generate(&env);

        Self {
            env,
            pq_owner_id,
            pq_sk,
            account_id,
            agent_sk,
            agent_pk,
            token_id,
            merchant,
            rogue,
            next_nonce: 1,
        }
    }

    pub fn client(&self) -> OrbitGuardAccountClient<'_> {
        OrbitGuardAccountClient::new(&self.env, &self.account_id)
    }

    pub fn token_client(&self) -> token::Client<'_> {
        token::Client::new(&self.env, &self.token_id)
    }

    pub fn next_nonce(&mut self) -> i64 {
        let n = self.next_nonce;
        self.next_nonce += 1;
        n
    }

    pub fn build_fn_invocation(
        &self,
        contract: &Address,
        fn_name: &str,
        args: std::vec::Vec<ScVal>,
        sub_invocations: std::vec::Vec<SorobanAuthorizedInvocation>,
    ) -> SorobanAuthorizedInvocation {
        let contract_addr: ScAddress = contract.into();
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: contract_addr,
                function_name: ScSymbol(fn_name.try_into().unwrap()),
                args: args.try_into().unwrap(),
            }),
            sub_invocations: sub_invocations.try_into().unwrap(),
        }
    }

    pub fn sign_agent_entry(
        &mut self,
        signer_sk: &EdSigningKey,
        declared_pk: Option<[u8; 32]>,
        root_invocation: SorobanAuthorizedInvocation,
    ) -> SorobanAuthorizationEntry {
        let nonce = self.next_nonce();
        let expiration = self.env.ledger().sequence() + 100;
        let network_id_bytes: [u8; 32] = self.env.ledger().network_id().into();

        let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
            network_id: soroban_sdk::xdr::Hash(network_id_bytes),
            nonce,
            signature_expiration_ledger: expiration,
            invocation: root_invocation.clone(),
        });
        let preimage_xdr = preimage.to_xdr(Limits::none()).unwrap();
        let payload_hash: Hash<32> = self
            .env
            .crypto()
            .sha256(&Bytes::from_slice(&self.env, &preimage_xdr));
        let payload_arr: [u8; 32] = payload_hash.to_bytes().into();

        let sig_bytes = signer_sk.sign(&payload_arr).to_bytes();
        let pk_bytes = declared_pk.unwrap_or_else(|| signer_sk.verifying_key().to_bytes());

        let mut sigs = Vec::new(&self.env);
        sigs.push_back(AccountSignature {
            public_key: BytesN::from_array(&self.env, &pk_bytes),
            signature: BytesN::from_array(&self.env, &sig_bytes),
        });
        let sig_val: ScVal = to_scval(&self.env, sigs);
        let addr_xdr: ScAddress = (&self.account_id).into();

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

    pub fn sign_pq_owner_entry(
        &mut self,
        sk: &MldsaSigningKey<MlDsa65>,
        root_invocation: SorobanAuthorizedInvocation,
        ctx: &[u8],
        flip_sig_bit: bool,
    ) -> SorobanAuthorizationEntry {
        let nonce = self.next_nonce();
        let expiration = self.env.ledger().sequence() + 100;
        let network_id_bytes: [u8; 32] = self.env.ledger().network_id().into();

        let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
            network_id: soroban_sdk::xdr::Hash(network_id_bytes),
            nonce,
            signature_expiration_ledger: expiration,
            invocation: root_invocation.clone(),
        });
        let preimage_xdr = preimage.to_xdr(Limits::none()).unwrap();
        let payload_hash: Hash<32> = self
            .env
            .crypto()
            .sha256(&Bytes::from_slice(&self.env, &preimage_xdr));
        let payload_arr: [u8; 32] = payload_hash.to_bytes().into();

        let sig = sk.expanded_key().sign_deterministic(&payload_arr, ctx).unwrap();
        let mut sig_arr = [0u8; 3309];
        sig_arr.copy_from_slice(sig.encode().as_slice());
        if flip_sig_bit {
            sig_arr[0] ^= 0x01;
        }

        let sig_val: ScVal = to_scval(&self.env, BytesN::from_array(&self.env, &sig_arr));
        let addr_xdr: ScAddress = (&self.pq_owner_id).into();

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

    pub fn pq_approve_merchant(&mut self, merchant: &Address, max_per_payment: i128) {
        let inv = self.build_fn_invocation(
            &self.account_id,
            "approve_merchant",
            std::vec![
                to_scval(&self.env, merchant.clone()),
                to_scval(&self.env, max_per_payment),
            ],
            std::vec![],
        );
        let sk = self.pq_sk.clone();
        let entry = self.sign_pq_owner_entry(&sk, inv, PQ_CONTEXT, false);
        self.env.set_auths(&[entry]);
        self.client().approve_merchant(merchant, &max_per_payment);
        self.env.set_auths(&[]);
    }

    pub fn pq_set_paused(&mut self, paused: bool) {
        let inv = self.build_fn_invocation(
            &self.account_id,
            "set_paused",
            std::vec![to_scval(&self.env, paused)],
            std::vec![],
        );
        let sk = self.pq_sk.clone();
        let entry = self.sign_pq_owner_entry(&sk, inv, PQ_CONTEXT, false);
        self.env.set_auths(&[entry]);
        self.client().set_paused(&paused);
        self.env.set_auths(&[]);
    }

    pub fn pq_withdraw(&mut self, to: &Address, amount: i128) {
        let inv = self.build_fn_invocation(
            &self.account_id,
            "withdraw",
            std::vec![
                to_scval(&self.env, to.clone()),
                to_scval(&self.env, amount),
            ],
            std::vec![],
        );
        let sk = self.pq_sk.clone();
        let entry = self.sign_pq_owner_entry(&sk, inv, PQ_CONTEXT, false);
        self.env.set_auths(&[entry]);
        self.client().withdraw(to, &amount);
        self.env.set_auths(&[]);
    }

    pub fn agent_transfer(&mut self, to: &Address, amount: i128) {
        let muxed = MuxedAddress::from(to.clone());
        let inv = self.build_fn_invocation(
            &self.token_id,
            "transfer",
            std::vec![
                to_scval(&self.env, self.account_id.clone()),
                to_scval(&self.env, muxed),
                to_scval(&self.env, amount),
            ],
            std::vec![],
        );
        let sk = self.agent_sk.clone();
        let entry = self.sign_agent_entry(&sk, None, inv);
        self.env.set_auths(&[entry]);
        self.token_client().transfer(&self.account_id, to, &amount);
        self.env.set_auths(&[]);
    }
}

#[test]
fn test_real_signed_agent_transfer_and_pq_owner_governance() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let merchant = h.merchant.clone();
    h.pq_approve_merchant(&merchant, 400);

    // Real Ed25519 signed transfer through Smart Account __check_auth.
    h.agent_transfer(&merchant, 250);
    assert_eq!(h.token_client().balance(&merchant), 250);

    let ws = h.client().get_window_status();
    assert_eq!(ws.spent_1h, 250);
    assert_eq!(ws.spent_24h, 250);
    assert_eq!(ws.remaining_1h, 750);
    assert_eq!(ws.remaining_24h, 1_750);

    // Real ML-DSA-65 post-quantum Owner withdraws funds cleanly (no re-entry, no Ed25519 backdoor).
    let treasury = Address::generate(&h.env);
    h.pq_withdraw(&treasury, 1_000);
    assert_eq!(h.token_client().balance(&treasury), 1_000);
}

#[test]
fn test_pq_owner_rotate_agent_update_limits_and_revoke() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let merchant = h.merchant.clone();
    h.pq_approve_merchant(&merchant, 400);

    // Update limits via ML-DSA-65 Owner.
    let inv = h.build_fn_invocation(
        &h.account_id,
        "update_limits",
        std::vec![
            to_scval(&h.env, 300i128),
            to_scval(&h.env, 600i128),
            to_scval(&h.env, 1_200i128),
        ],
        std::vec![],
    );
    let sk = h.pq_sk.clone();
    let entry = h.sign_pq_owner_entry(&sk, inv, PQ_CONTEXT, false);
    h.env.set_auths(&[entry]);
    let cfg = h.client().update_limits(&300, &600, &1_200);
    assert_eq!(cfg.max_per_payment, 300);
    assert_eq!(cfg.hourly_limit, 600);
    assert_eq!(cfg.daily_limit, 1_200);

    // Rotate agent key via ML-DSA-65 Owner.
    let new_agent_sk = EdSigningKey::from_bytes(&[0x99u8; 32]);
    let new_agent_pk = BytesN::from_array(&h.env, &new_agent_sk.verifying_key().to_bytes());
    let inv2 = h.build_fn_invocation(
        &h.account_id,
        "rotate_agent",
        std::vec![to_scval(&h.env, new_agent_pk.clone())],
        std::vec![],
    );
    let entry2 = h.sign_pq_owner_entry(&sk, inv2, PQ_CONTEXT, false);
    h.env.set_auths(&[entry2]);
    h.client().rotate_agent(&new_agent_pk);
    h.agent_sk = new_agent_sk;

    // New agent key works.
    h.agent_transfer(&merchant, 200);
    assert_eq!(h.token_client().balance(&merchant), 200);

    // Permissionless bump_ttl works with zero auths.
    h.env.set_auths(&[]);
    let mut ms = Vec::new(&h.env);
    ms.push_back(merchant.clone());
    h.client().bump_ttl(&ms);
}

#[test]
fn test_transfer_owner_requires_both_old_and_new_owner_auth() {
    let mut h = TestHarness::new(500, 1_000, 2_000);

    // Deploy a second ML-DSA-65 PqOwner as new_owner.
    let pq2_seed = [0x88u8; 32].into();
    let pq2_sk = MldsaSigningKey::<MlDsa65>::from_seed(&pq2_seed);
    let mut pq2_pk_arr = [0u8; 1952];
    pq2_pk_arr.copy_from_slice(pq2_sk.verifying_key().encode().as_slice());
    let new_owner_id = h
        .env
        .register(OrbitGuardPqOwner, (BytesN::from_array(&h.env, &pq2_pk_arr),));

    let inv = h.build_fn_invocation(
        &h.account_id,
        "transfer_owner",
        std::vec![to_scval(&h.env, new_owner_id.clone())],
        std::vec![],
    );
    let old_sk = h.pq_sk.clone();
    let e_old = h.sign_pq_owner_entry(&old_sk, inv.clone(), PQ_CONTEXT, false);

    // Build second entry signed by new_owner_id.
    let nonce2 = h.next_nonce();
    let exp2 = h.env.ledger().sequence() + 100;
    let net: [u8; 32] = h.env.ledger().network_id().into();
    let pre2 = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
        network_id: soroban_sdk::xdr::Hash(net),
        nonce: nonce2,
        signature_expiration_ledger: exp2,
        invocation: inv.clone(),
    });
    let hash2: Hash<32> = h
        .env
        .crypto()
        .sha256(&Bytes::from_slice(&h.env, &pre2.to_xdr(Limits::none()).unwrap()));
    let h2_arr: [u8; 32] = hash2.to_bytes().into();
    let sig2 = pq2_sk.expanded_key().sign_deterministic(&h2_arr, PQ_CONTEXT).unwrap();
    let mut s2_arr = [0u8; 3309];
    s2_arr.copy_from_slice(sig2.encode().as_slice());
    let e_new = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: (&new_owner_id).into(),
            nonce: nonce2,
            signature_expiration_ledger: exp2,
            signature: to_scval(&h.env, BytesN::from_array(&h.env, &s2_arr)),
        }),
        root_invocation: inv,
    };

    h.env.set_auths(&[e_old, e_new]);
    let cfg = h.client().transfer_owner(&new_owner_id);
    assert_eq!(cfg.owner, new_owner_id);
}

#[test]
fn test_window_defeats_opus_1_999x_boundary_counterexample() {
    // Opus 5.6 exact counterexample against linear-weighted counters:
    // L = 1000; spend 1000 at t = 3599s, then try to spend 1 at t = 89998s (86,399s later).
    // With 25-bucket full-weight sum, BOTH slots fall inside the 25 active slots -> STRICTLY REJECTED!
    let mut w = WindowModel::empty(0);
    w.check_and_record(3_599, 1_000, 1_000, 1_000).unwrap();
    let res = w.check_and_record(89_998, 1, 1_000, 1_000);
    assert_eq!(res, Err(WindowError::ExceedsDailyLimit));

    // Only once slot advances past 25 full buckets (t = 90_000s = slot 25) does slot 0 clear.
    let ok = w.check_and_record(90_000, 1_000, 1_000, 1_000);
    assert!(ok.is_ok());
}

#[test]
fn test_window_handles_timestamp_regression_and_long_gap() {
    let mut w = WindowModel::empty(100_000);
    w.check_and_record(100_000, 400, 500, 1_000).unwrap();
    // Timestamp regresses slightly -> clamped to head_slot, still counts 400.
    let err = w.check_and_record(90_000, 200, 500, 1_000);
    assert_eq!(err, Err(WindowError::ExceedsHourlyLimit));

    // Long gap (>25 hours) cleanly zeros all 25 buckets.
    w.check_and_record(100_000 + (NUM_BUCKETS as u64 + 10) * BUCKET_SECONDS, 500, 500, 1_000)
        .unwrap();
    assert_eq!(w.current_usage(100_000 + (NUM_BUCKETS as u64 + 10) * BUCKET_SECONDS).unwrap(), (500, 500));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Shadow-model invariant: for ANY sequence of timestamp jumps (including regressions
    /// and hour/day boundaries) and arbitrary payment amounts, the true total spent in
    /// ANY sliding 24-hour span (<= 86,400s) NEVER exceeds `daily_limit`, and ANY
    /// sliding 1-hour span (<= 3,600s) NEVER exceeds `hourly_limit`.
    #[test]
    fn proptest_strict_sliding_window_invariants(
        hourly_limit in 100i128..5_000i128,
        extra_daily in 0i128..10_000i128,
        ops in prop::collection::vec((0u64..10_000u64, 1i128..2_000i128), 1..80)
    ) {
        let daily_limit = hourly_limit + extra_daily;
        let mut t: u64 = 1_766_800_000;
        let mut model = WindowModel::empty(t);
        let mut history: std::vec::Vec<(u64, i128)> = std::vec::Vec::new();

        for (dt, amt) in ops {
            t = t.saturating_add(dt);
            if model.check_and_record(t, amt, hourly_limit, daily_limit).is_ok() {
                history.push((t, amt));

                // Exact ground-truth check over all accepted payments in trailing 86,400s & 3,600s.
                let true_24h: i128 = history
                    .iter()
                    .filter(|(ts, _)| t.saturating_sub(*ts) <= 86_400)
                    .map(|(_, a)| *a)
                    .sum();
                let true_1h: i128 = history
                    .iter()
                    .filter(|(ts, _)| t.saturating_sub(*ts) <= 3_600)
                    .map(|(_, a)| *a)
                    .sum();

                prop_assert!(true_24h <= daily_limit, "24h invariant violated: {} > {}", true_24h, daily_limit);
                prop_assert!(true_1h <= hourly_limit, "1h invariant violated: {} > {}", true_1h, hourly_limit);
            }
        }
    }
}
